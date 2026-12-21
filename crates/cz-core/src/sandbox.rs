//! Per-request read-only scoped SQLite handle (`SBX-01`, `SBX-05`, `CON-03`) and the armed
//! caller-SQL handle with its default-deny authorizer (`SBX-02`..`SBX-04`, ADR-0004).

use std::path::Path;
use std::sync::Arc;

use rusqlite::config::DbConfig;
use rusqlite::fallible_iterator::FallibleIterator;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::limits::Limit;
use rusqlite::{Batch, Connection, OpenFlags, OptionalExtension, Statement, Transaction, params};

use crate::error::KernelError;
use crate::scopes::resolve_and_validate_narrowing;
use crate::seams::Entropy;
use crate::types::{EpochMs, ScopeChainRequest, ScopeId, SessionId};

/// Compile-time-constant SQL executed only by internal `cz-core` read helpers (`SBX-01`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct TrustedSql(pub(crate) &'static str);

/// Name of a TEMP relation `(scope_id TEXT PRIMARY KEY, depth INTEGER)` that every visibility
/// predicate joins against. Only compile-time constants exist, so the generator never sees caller text.
#[derive(Clone, Copy, Debug)]
struct ScopeDepthTable(&'static str);

/// Scope-depth table materialized on every `SandboxedReadHandle` (`CON-03`).
const READ_SCOPES: ScopeDepthTable = ScopeDepthTable("_ctx_scopes");

/// Scope-depth table materialized inside a writer transaction for commit-time revalidation (`CON-06`).
const WRITER_SCOPES: ScopeDepthTable = ScopeDepthTable("_cz_writer_scopes");

/// The ONE SQL source of `Event` visibility (`CON-03`, `SBX-01`): scope chain, Tombstones, Trust Tier.
fn visible_events_select(scopes: ScopeDepthTable) -> String {
    let t = scopes.0;
    format!(
        "SELECT e.*, s.depth AS scope_depth\n\
         FROM events e\n\
         JOIN {t} s ON s.scope_id = e.scope_id\n\
         LEFT JOIN tombstones t ON t.target_id = e.id\n\
         WHERE t.target_id IS NULL\n\
           AND e.trust_tier != 'tainted'"
    )
}

/// Bi-Temporal read time baked into `_cz_it_<nonce>` / writer revalidation (`STO-11`, `CON-03`).
///
/// Timestamps are `i64` epoch ms rendered as SQL integer literals: the generator never sees caller
/// text, and a handle's views are fixed for its single request (`SBX-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ItemTemporalFilter {
    /// Default current truth: drop Items whose validity window closed at or before `now_ms`.
    Current { now_ms: EpochMs },
    /// Historical truth at `ts`: the validity window must cover `ts`, and only Corrections or
    /// Supersessions already valid at `ts` shadow.
    AsOf(EpochMs),
    /// Current shadowing without any validity cutoff (the exact `v3` Item view).
    IncludeHistorical,
}

impl ItemTemporalFilter {
    /// Map a request's `as_of` / `include_historical` onto a filter; `as_of` wins.
    pub(crate) fn for_request(
        as_of: Option<EpochMs>,
        include_historical: bool,
        now_ms: EpochMs,
    ) -> Self {
        match (as_of, include_historical) {
            (Some(ts), _) => Self::AsOf(ts),
            (None, true) => Self::IncludeHistorical,
            (None, false) => Self::Current { now_ms },
        }
    }

    /// Extra outer `WHERE` terms restricting `i` to its validity window.
    fn validity_terms(self) -> String {
        match self {
            Self::Current { now_ms } => format!(
                "\n           AND (i.valid_to IS NULL OR i.valid_to > {})",
                now_ms.0
            ),
            Self::AsOf(ts) => format!(
                "\n           AND (i.valid_from IS NULL OR i.valid_from <= {ts})\
                 \n           AND (i.valid_to IS NULL OR {ts} < i.valid_to)",
                ts = ts.0
            ),
            Self::IncludeHistorical => String::new(),
        }
    }

    /// The successor relation `c` → `i` that shadows `i` (`STO-08` item 5, `STO-11`).
    fn shadow_term(self) -> String {
        match self {
            Self::AsOf(ts) => format!(
                "(c.corrects_id = i.id OR (c.supersedes_id = i.id AND \
                 (c.valid_from IS NULL OR c.valid_from <= {})))",
                ts.0
            ),
            Self::Current { .. } | Self::IncludeHistorical => {
                "(c.supersedes_id = i.id OR c.corrects_id = i.id)".to_owned()
            }
        }
    }
}

/// The ONE SQL source of `Item` visibility (`CON-03`, `SBX-01`): scope chain, Tombstones, Trust Tier,
/// Quarantine/status, Bi-Temporal validity, and Supersession/Correction shadowing by a
/// visible-depth successor.
fn visible_items_select(scopes: ScopeDepthTable, temporal: ItemTemporalFilter) -> String {
    let t = scopes.0;
    let validity = temporal.validity_terms();
    let shadow = temporal.shadow_term();
    format!(
        "SELECT i.*, s.depth AS scope_depth\n\
         FROM items i\n\
         JOIN {t} s ON s.scope_id = i.scope_id\n\
         LEFT JOIN tombstones t ON t.target_id = i.id\n\
         WHERE t.target_id IS NULL\n\
           AND i.trust_tier != 'tainted'\n\
           AND i.status = 'active'{validity}\n\
           AND NOT EXISTS (\n\
             SELECT 1\n\
             FROM items c\n\
             JOIN {t} s2 ON s2.scope_id = c.scope_id\n\
             LEFT JOIN tombstones t2 ON t2.target_id = c.id\n\
             WHERE c.id != i.id\n\
               AND c.trust_tier != 'tainted'\n\
               AND (c.status = 'active' OR (c.status = 'retired' AND t2.target_id IS NOT NULL))\n\
               AND s2.depth <= s.depth\n\
               AND (c.trust_tier = 'trusted' OR i.trust_tier != 'trusted')\n\
               AND {shadow}\n\
           )"
    )
}

/// Double-layer nonce TEMP VIEW DDL for a read handle, generated from the shared visibility source.
fn scoped_views_sql(nonce: &str, temporal: ItemTemporalFilter) -> String {
    let ev = visible_events_select(READ_SCOPES);
    let it = visible_items_select(READ_SCOPES, temporal);
    format!(
        "CREATE TEMP VIEW _cz_ev_{nonce} AS\n{ev};\n\n\
         CREATE TEMP VIEW scoped_events AS\nSELECT * FROM _cz_ev_{nonce};\n\n\
         CREATE TEMP VIEW _cz_it_{nonce} AS\n{it};\n\n\
         CREATE TEMP VIEW scoped_items AS\nSELECT * FROM _cz_it_{nonce};"
    )
}

/// `_cz_lk_<nonce>` / `scoped_links` DDL, verbatim `CON-03` (`STO-12`, `M4b`): scope chain, Trust
/// Tier, Tombstones on the link and both endpoints, endpoint visibility through the same handle's
/// `_cz_it_<nonce>` / `_cz_ev_<nonce>` (`RT-47`), and trust-preserving CoW shadowing.
fn scoped_links_sql(nonce: &str) -> String {
    format!(
        "CREATE TEMP VIEW _cz_lk_{nonce} AS\n\
         SELECT l.*, s.depth AS scope_depth\n\
         FROM links l\n\
         JOIN _ctx_scopes s ON s.scope_id = l.scope_id\n\
         LEFT JOIN tombstones tl ON tl.target_id = l.id\n\
         LEFT JOIN tombstones ts ON ts.target_id = l.src_id\n\
         LEFT JOIN tombstones td ON td.target_id = l.dst_id\n\
         WHERE tl.target_id IS NULL\n\
           AND ts.target_id IS NULL\n\
           AND td.target_id IS NULL\n\
           AND l.trust_tier != 'tainted'\n\
           AND (\n\
             (l.src_id NOT LIKE 'it_%' AND l.src_id NOT LIKE 'ev_%')\n\
             OR EXISTS (SELECT 1 FROM _cz_it_{nonce} vi WHERE vi.id = l.src_id)\n\
             OR EXISTS (SELECT 1 FROM _cz_ev_{nonce} ve WHERE ve.id = l.src_id)\n\
           )\n\
           AND (\n\
             (l.dst_id NOT LIKE 'it_%' AND l.dst_id NOT LIKE 'ev_%')\n\
             OR EXISTS (SELECT 1 FROM _cz_it_{nonce} vi WHERE vi.id = l.dst_id)\n\
             OR EXISTS (SELECT 1 FROM _cz_ev_{nonce} ve WHERE ve.id = l.dst_id)\n\
           )\n\
           AND NOT EXISTS (\n\
             SELECT 1 FROM links l2\n\
             JOIN _ctx_scopes s2 ON s2.scope_id = l2.scope_id\n\
             LEFT JOIN tombstones tl2 ON tl2.target_id = l2.id\n\
             WHERE l2.id != l.id\n\
               AND tl2.target_id IS NULL\n\
               AND l2.trust_tier != 'tainted'\n\
               AND l2.src_id = l.src_id AND l2.rel = l.rel AND l2.dst_id = l.dst_id\n\
               AND s2.depth < s.depth\n\
               AND (l2.trust_tier = 'trusted' OR l.trust_tier != 'trusted')\n\
           );\n\n\
         CREATE TEMP VIEW scoped_links AS\nSELECT * FROM _cz_lk_{nonce};"
    )
}

/// Visible `Event` row as seen by the writer-side revalidation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WriterVisibleEvent {
    pub session_id: Option<String>,
}

/// Visible `Item` row as seen by the writer-side revalidation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WriterVisibleItem {
    pub pinned: bool,
}

/// Writer-transaction binding of the SAME visibility SQL the read views use (`CON-06`, `RT-36`, `RT-40`).
///
/// Materializes the resolved Scope Chain into a TEMP scope-depth table on the writer connection inside
/// the caller's `BEGIN IMMEDIATE` transaction, so commit-time verdicts see exactly the rows a
/// `SandboxedReadHandle` for the same chain would expose in `scoped_events` / `scoped_items`.
pub(crate) struct WriterVisibility<'t> {
    conn: &'t Connection,
    event_stmt: rusqlite::Statement<'t>,
    item_stmt: rusqlite::Statement<'t>,
}

impl<'t> WriterVisibility<'t> {
    /// Bind `resolved_scopes` into the writer-side scope-depth table (replacing any previous binding).
    ///
    /// Item verdicts use the default current-truth filter at `now_ms`, exactly like a default
    /// read handle opened at the same instant (`STO-11`).
    pub(crate) fn bind(
        tx: &'t Transaction<'_>,
        resolved_scopes: &[(ScopeId, usize)],
        now_ms: EpochMs,
    ) -> Result<Self, KernelError> {
        let t = WRITER_SCOPES.0;
        tx.execute_batch(&format!(
            "CREATE TEMP TABLE IF NOT EXISTS {t} (\n\
               scope_id TEXT PRIMARY KEY,\n\
               depth    INTEGER NOT NULL CHECK (depth >= 0)\n\
             );\n\
             DELETE FROM {t};"
        ))?;
        {
            let mut stmt =
                tx.prepare(&format!("INSERT INTO {t}(scope_id, depth) VALUES (?1, ?2)"))?;
            for (scope_id, depth) in resolved_scopes {
                let depth_i64 = i64::try_from(*depth).unwrap_or(i64::MAX);
                stmt.execute(params![scope_id.as_str(), depth_i64])?;
            }
        }
        let conn: &'t Connection = tx;
        Ok(Self {
            conn,
            event_stmt: conn.prepare(&format!(
                "SELECT v.session_id FROM ({}) v WHERE v.id = ?1",
                visible_events_select(WRITER_SCOPES)
            ))?,
            item_stmt: conn.prepare(&format!(
                "SELECT v.pinned FROM ({}) v WHERE v.id = ?1",
                visible_items_select(WRITER_SCOPES, ItemTemporalFilter::Current { now_ms })
            ))?,
        })
    }

    /// `Some` iff `id` is a visible `Event` for the bound Scope Chain.
    pub(crate) fn event(&mut self, id: &str) -> Result<Option<WriterVisibleEvent>, KernelError> {
        Ok(self
            .event_stmt
            .query_row(params![id], |r| {
                Ok(WriterVisibleEvent {
                    session_id: r.get(0)?,
                })
            })
            .optional()?)
    }

    /// `Some` iff `id` is a visible `Item` for the bound Scope Chain.
    pub(crate) fn item(&mut self, id: &str) -> Result<Option<WriterVisibleItem>, KernelError> {
        Ok(self
            .item_stmt
            .query_row(params![id], |r| {
                Ok(WriterVisibleItem {
                    pinned: r.get::<_, i64>(0)? != 0,
                })
            })
            .optional()?)
    }

    /// `true` iff `id` is a visible `Event` not authored in `excluded_session` (when given).
    pub(crate) fn event_outside_session(
        &mut self,
        id: &str,
        excluded_session: Option<&SessionId>,
    ) -> Result<bool, KernelError> {
        Ok(match self.event(id)? {
            None => false,
            Some(ev) => match (excluded_session, ev.session_id.as_deref()) {
                (Some(sid), Some(ev_sid)) => sid.as_str() != ev_sid,
                _ => true,
            },
        })
    }

    /// Clear the writer-side binding so no scope rows outlive the transaction.
    pub(crate) fn release(self) -> Result<(), KernelError> {
        let Self {
            conn,
            event_stmt,
            item_stmt,
        } = self;
        drop(event_stmt);
        drop(item_stmt);
        conn.execute_batch(&format!("DELETE FROM {};", WRITER_SCOPES.0))?;
        Ok(())
    }
}

/// Nonce-named TEMP `fts5vocab(..., 'instance')` tables over `items_fts` / `events_fts` (`SRC-06`,
/// `M4a`): per-instance `(term, doc, col, offset)` index rows without reading any content column.
///
/// Created only by [`SandboxedReadHandle::open_scoped_for_search`], so `query_sql`, `reads` and
/// `slice` handles never carry them. A vocab row is unscoped: every query joins it to
/// `scoped_items` / `scoped_events` before it contributes, so sibling-Scope rows never leak.
pub(crate) struct SearchVocab {
    items: String,
    events: String,
}

/// Which FTS5 index a vocab query reads.
#[derive(Clone, Copy, Debug)]
pub(crate) enum VocabTable {
    Items,
    Events,
}

impl SearchVocab {
    /// Both TEMP tables, created while the connection can still write its TEMP schema.
    fn create(conn: &Connection, nonce: &str) -> Result<Self, KernelError> {
        let vocab = Self {
            items: format!("_cz_fv_it_{nonce}"),
            events: format!("_cz_fv_ev_{nonce}"),
        };
        conn.execute_batch(&format!(
            "CREATE VIRTUAL TABLE temp.{} USING fts5vocab(main, items_fts, 'instance');\n\
             CREATE VIRTUAL TABLE temp.{} USING fts5vocab(main, events_fts, 'instance');",
            vocab.items, vocab.events
        ))?;
        Ok(vocab)
    }

    fn name(&self, table: VocabTable) -> &str {
        match table {
            VocabTable::Items => &self.items,
            VocabTable::Events => &self.events,
        }
    }
}

/// Private single-use read-only connection with materialized `_ctx_scopes` and double-layer nonce views.
pub(crate) struct SandboxedReadHandle {
    conn: Connection,
    /// 128-bit lowercase hex view nonce (`SBX-01` step 4). Never leaves this module.
    nonce: String,
    vocab: Option<SearchVocab>,
}

/// `SQLITE_LIMIT_VARIABLE_NUMBER` on every sandboxed read connection (`SBX-01` step 3).
pub(crate) const MAX_BIND_PARAMS: i32 = 64;

impl SandboxedReadHandle {
    /// Steps 1–3 of `SBX-01`: read-only open, per-connection pragmas, 4 `DbConfig` locks, 6 `Limit` caps.
    fn open_base(db_path: &Path, busy_timeout_ms: u32) -> Result<Connection, KernelError> {
        // 1. Open strictly read-only.
        let conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;

        // Per-connection pragmas (STO-01 / STO-02) before query_only.
        conn.execute_batch(&format!(
            "PRAGMA foreign_keys = ON;\nPRAGMA busy_timeout = {busy_timeout_ms};"
        ))?;

        // 2. Disable dangerous DB configs (SBX-01 step 2).
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false)?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER, false)?;

        // 3. Apply SQLite resource limits (SBX-01 step 3).
        conn.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 16_384)?;
        conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, 1_048_576)?;
        conn.set_limit(Limit::SQLITE_LIMIT_EXPR_DEPTH, 64)?;
        conn.set_limit(Limit::SQLITE_LIMIT_COMPOUND_SELECT, 10)?;
        conn.set_limit(Limit::SQLITE_LIMIT_VARIABLE_NUMBER, MAX_BIND_PARAMS)?;
        conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;

        Ok(conn)
    }

    /// Steps 4–6 of `SBX-01`: nonce, `_ctx_scopes`, double-layer TEMP VIEWs, `query_only = ON`.
    fn finalize_with_scopes(
        conn: Connection,
        resolved_scopes: &[(ScopeId, usize)],
        temporal: ItemTemporalFilter,
        entropy: &dyn Entropy,
        with_search_vocab: bool,
    ) -> Result<Self, KernelError> {
        // 4. Generate 128-bit lowercase hex nonce from the Entropy seam (32 chars).
        let mut nonce_bytes = [0u8; 16];
        entropy.fill(&mut nonce_bytes);
        let nonce = hex_lower(&nonce_bytes);

        // 5. Materialize _ctx_scopes and double-layer nonce TEMP VIEWs (CON-03).
        conn.execute_batch(
            "CREATE TEMP TABLE _ctx_scopes (\n\
               scope_id TEXT PRIMARY KEY,\n\
               depth    INTEGER NOT NULL CHECK (depth >= 0)\n\
             );",
        )?;
        {
            let mut stmt =
                conn.prepare("INSERT INTO _ctx_scopes(scope_id, depth) VALUES (?1, ?2)")?;
            for (scope_id, depth) in resolved_scopes {
                let depth_i64 = i64::try_from(*depth).unwrap_or(i64::MAX);
                stmt.execute(params![scope_id.as_str(), depth_i64])?;
            }
        }

        conn.execute_batch(&scoped_views_sql(&nonce, temporal))?;
        conn.execute_batch(&scoped_links_sql(&nonce))?;
        // Search-only TEMP `fts5vocab` tables (`SRC-06`); no other handle ever has them.
        let vocab = if with_search_vocab {
            Some(SearchVocab::create(&conn, &nonce)?)
        } else {
            None
        };

        // 6. Lock connection read-only (blocks writes even to TEMP tables like _ctx_scopes).
        conn.execute_batch("PRAGMA query_only = ON;")?;

        Ok(Self { conn, nonce, vocab })
    }

    /// Open a fresh per-request read-only handle for a pre-resolved scope list (`SBX-01`).
    pub(crate) fn open(
        db_path: &Path,
        resolved_scopes: &[(ScopeId, usize)],
        temporal: ItemTemporalFilter,
        busy_timeout_ms: u32,
        entropy: &dyn Entropy,
    ) -> Result<Self, KernelError> {
        let conn = Self::open_base(db_path, busy_timeout_ms)?;
        Self::finalize_with_scopes(conn, resolved_scopes, temporal, entropy, false)
    }

    /// Resolve `scope_chain` against `binding` (`CON-08`, `STO-06`) on a fresh `SBX-01` read-only
    /// connection WITHOUT materializing `_ctx_scopes` or TEMP VIEWs: the same resolver and
    /// narrowing check `open_scoped` runs, for callers that only need the chain.
    pub(crate) fn resolve_chain_only(
        db_path: &Path,
        scope_chain: &ScopeChainRequest,
        binding: &ScopeChainRequest,
        busy_timeout_ms: u32,
    ) -> Result<Vec<(ScopeId, usize)>, KernelError> {
        let conn = Self::open_base(db_path, busy_timeout_ms)?;
        resolve_and_validate_narrowing(&conn, scope_chain, binding)
    }

    /// Resolve `scope_chain` against `binding` and bind TEMP VIEWs on a single read-only connection (`SBX-01`, `STO-02`).
    pub(crate) fn open_scoped(
        db_path: &Path,
        scope_chain: &ScopeChainRequest,
        binding: &ScopeChainRequest,
        temporal: ItemTemporalFilter,
        busy_timeout_ms: u32,
        entropy: &dyn Entropy,
    ) -> Result<(Self, Vec<(ScopeId, usize)>), KernelError> {
        let conn = Self::open_base(db_path, busy_timeout_ms)?;
        let resolved = resolve_and_validate_narrowing(&conn, scope_chain, binding)?;
        let handle = Self::finalize_with_scopes(conn, &resolved, temporal, entropy, false)?;
        Ok((handle, resolved))
    }

    /// [`Self::open_scoped`] plus the nonce-named TEMP `fts5vocab` tables scope-local BM25 reads
    /// (`SRC-06`). Used only by `Kernel::search` / `Kernel::retrieve_recall_candidates`.
    pub(crate) fn open_scoped_for_search(
        db_path: &Path,
        scope_chain: &ScopeChainRequest,
        binding: &ScopeChainRequest,
        temporal: ItemTemporalFilter,
        busy_timeout_ms: u32,
        entropy: &dyn Entropy,
    ) -> Result<(Self, Vec<(ScopeId, usize)>), KernelError> {
        let conn = Self::open_base(db_path, busy_timeout_ms)?;
        let resolved = resolve_and_validate_narrowing(&conn, scope_chain, binding)?;
        let handle = Self::finalize_with_scopes(conn, &resolved, temporal, entropy, true)?;
        Ok((handle, resolved))
    }

    /// Prepare a compile-time-constant query over one `fts5vocab` TEMP table: every `{vocab}` in
    /// `template` becomes that table's nonce-generated name (hex only, never caller text).
    ///
    /// # Errors
    ///
    /// `InvariantViolation` when the handle was not opened by `open_scoped_for_search`.
    pub(crate) fn prepare_vocab(
        &self,
        table: VocabTable,
        template: TrustedSql,
    ) -> Result<rusqlite::Statement<'_>, KernelError> {
        let vocab = self.vocab.as_ref().ok_or_else(|| {
            KernelError::InvariantViolation(
                "scope-local BM25 needs a handle opened with open_scoped_for_search".to_owned(),
            )
        })?;
        let sql = template
            .0
            .replace("{vocab}", &format!("temp.{}", vocab.name(table)));
        Ok(self.conn.prepare(&sql)?)
    }

    /// Run `f` inside one deferred read transaction so every statement it issues sees the same WAL
    /// snapshot; concurrent commits cannot change visibility between the statements.
    pub(crate) fn read_snapshot<T>(
        &self,
        f: impl FnOnce() -> Result<T, KernelError>,
    ) -> Result<T, KernelError> {
        let tx = self.conn.unchecked_transaction()?;
        let out = f()?;
        tx.commit()?;
        Ok(out)
    }

    /// Prepare a compile-time-constant internal query against scoped views.
    pub(crate) fn prepare_trusted(
        &self,
        sql: TrustedSql,
    ) -> Result<rusqlite::Statement<'_>, KernelError> {
        Ok(self.conn.prepare(sql.0)?)
    }
}

/// `'static` monotonic-ms reader driving the `query_sql` progress handler (`SBX-01` step 7).
pub(crate) type MonotonicReader = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Virtual-machine instructions between progress-handler timeout checks (`SBX-01` step 7).
const PROGRESS_HANDLER_OPS: i32 = 1_000;

/// `SBX-03` `ALLOWED_SQL_FUNCS`: the only SQL functions caller SQL may invoke (ASCII lowercase).
///
/// Everything else is denied, including `load_extension`, `fts5`, `bm25`, `highlight`, `snippet`,
/// `randomblob`, `zeroblob`, `sqlite_*`, `changes`, `last_insert_rowid`, and `total_changes`.
pub(crate) const ALLOWED_SQL_FUNCS: &[&str] = &[
    // Pure scalar / string.
    "abs",
    "coalesce",
    "concat",
    "concat_ws",
    "format",
    "glob",
    "hex",
    "ifnull",
    "iif",
    "instr",
    "length",
    "like",
    "lower",
    "ltrim",
    "nullif",
    "octet_length",
    "printf",
    "quote",
    "replace",
    "round",
    "rtrim",
    "sign",
    "substr",
    "substring",
    "trim",
    "typeof",
    "unicode",
    "upper",
    // Numeric / aggregate.
    "avg",
    "count",
    "group_concat",
    "max",
    "min",
    "string_agg",
    "sum",
    "total",
    // Date / time.
    "date",
    "datetime",
    "julianday",
    "strftime",
    "time",
    "timediff",
    "unixepoch",
    // JSON.
    "json",
    "json_array",
    "json_array_length",
    "json_error_position",
    "json_extract",
    "json_group_array",
    "json_group_object",
    "json_insert",
    "json_object",
    "json_patch",
    "json_pretty",
    "json_quote",
    "json_remove",
    "json_replace",
    "json_set",
    "json_type",
    "json_valid",
    "jsonb",
    "jsonb_array",
    "jsonb_extract",
    "jsonb_group_array",
    "jsonb_group_object",
    "jsonb_insert",
    "jsonb_object",
    "jsonb_patch",
    "jsonb_remove",
    "jsonb_replace",
    "jsonb_set",
    "jsonb_type",
    "jsonb_valid",
    "->",
    "->>",
    // Window.
    "row_number",
    "rank",
    "dense_rank",
    "percent_rank",
    "cume_dist",
    "ntile",
    "lag",
    "lead",
    "first_value",
    "last_value",
    "nth_value",
];

/// Eponymous table-valued functions caller SQL may read (`SBX-02`). SQLite reports them as
/// `SQLITE_READ` on `main.<name>`, or with no schema when no column is referenced (verified on
/// SQLite 3.54.1); the schema has no table by either name.
const ALLOWED_TABLE_VALUED_FUNCS: &[&str] = &["json_each", "json_tree"];

/// Public scoped views caller SQL may name directly (`SBX-02`, `temp` schema).
const PUBLIC_SCOPED_VIEWS: &[&str] = &["scoped_events", "scoped_items", "scoped_links"];

/// Base tables the private Event / Item nonce views may read (`SBX-02`, `main` schema).
const PRIVATE_VIEW_BASE_TABLES: &[&str] = &["events", "items", "tombstones"];

/// Base tables the private Link nonce view may read (`SBX-02`, `M4b`, `main` schema).
const PRIVATE_LINK_VIEW_BASE_TABLES: &[&str] = &["links", "tombstones"];

fn eq_any(name: &str, candidates: &[&str]) -> bool {
    candidates.iter().any(|c| c.eq_ignore_ascii_case(name))
}

/// The private nonce view names of one armed handle (`SBX-02`).
struct PrivateViews {
    /// `_cz_ev_<nonce>`.
    ev: String,
    /// `_cz_it_<nonce>`.
    it: String,
    /// `_cz_lk_<nonce>` (`M4b`).
    lk: String,
}

/// The `SBX-02` default-deny truth table for one authorizer callback.
///
/// Base tables and `_ctx_scopes` are readable only when the innermost accessor is one of the
/// private nonce views, which defeats CTE masquerading (`RT-03`): a caller CTE named
/// `scoped_events` / `scoped_links` is reported as the accessor, never the nonce view. Every
/// other relation (`item_utility`, `traces`, FTS tables, `sqlite_master`, ...) is denied.
fn authorize_query_sql(ctx: &AuthContext<'_>, views: &PrivateViews) -> Authorization {
    let allowed = match ctx.action {
        AuthAction::Select => true,
        AuthAction::Function { function_name } => eq_any(function_name, ALLOWED_SQL_FUNCS),
        AuthAction::Read { table_name, .. } => {
            authorize_read(ctx.database_name, table_name, ctx.accessor, views)
        }
        _ => false,
    };
    if allowed {
        Authorization::Allow
    } else {
        Authorization::Deny
    }
}

fn authorize_read(
    database: Option<&str>,
    table: &str,
    accessor: Option<&str>,
    views: &PrivateViews,
) -> bool {
    let Some(db) = database else {
        // A table-valued function whose columns are never referenced (`count(*)`) is reported
        // with no schema name (verified on SQLite 3.54.1).
        return eq_any(table, ALLOWED_TABLE_VALUED_FUNCS);
    };
    let accessed_by = |names: &[&str]| accessor.is_some_and(|acc| eq_any(acc, names));
    let from_item_or_event_view = accessed_by(&[&views.ev, &views.it]);
    let from_link_view = accessed_by(&[&views.lk]);
    if db.eq_ignore_ascii_case("temp") {
        eq_any(table, PUBLIC_SCOPED_VIEWS)
            // Endpoint visibility subqueries of `_cz_lk_<nonce>` read the Event / Item views.
            || (table.eq_ignore_ascii_case(&views.ev)
                && accessed_by(&["scoped_events", &views.lk]))
            || (table.eq_ignore_ascii_case(&views.it)
                && accessed_by(&["scoped_items", &views.lk]))
            || (table.eq_ignore_ascii_case(&views.lk) && accessed_by(&["scoped_links"]))
            || (table.eq_ignore_ascii_case(READ_SCOPES.0)
                && (from_item_or_event_view || from_link_view))
    } else if db.eq_ignore_ascii_case("main") {
        (eq_any(table, PRIVATE_VIEW_BASE_TABLES) && from_item_or_event_view)
            || (eq_any(table, PRIVATE_LINK_VIEW_BASE_TABLES) && from_link_view)
            || eq_any(table, ALLOWED_TABLE_VALUED_FUNCS)
    } else {
        false
    }
}

/// A `SandboxedReadHandle` armed for caller-supplied SQL (`SBX-01` step 7, `SBX-02`..`SBX-04`).
///
/// Only this type can prepare untrusted SQL, so an unarmed handle can never run it.
pub(crate) struct QuerySqlHandle {
    conn: Connection,
    nonce: String,
}

impl SandboxedReadHandle {
    /// Complete `SBX-01` step 7 after `PRAGMA query_only = ON`: attach the `SBX-02` default-deny
    /// authorizer and a progress handler that interrupts once `timeout_ms` of `monotonic` time pass.
    pub(crate) fn arm_for_query_sql(
        self,
        monotonic: MonotonicReader,
        timeout_ms: u64,
    ) -> Result<QuerySqlHandle, KernelError> {
        let Self {
            mut conn,
            nonce,
            vocab,
        } = self;
        crate::verify_invariant!(
            vocab.is_none(),
            "query_sql sandbox must never attach fts5vocab tables"
        );
        let views = PrivateViews {
            ev: format!("_cz_ev_{nonce}"),
            it: format!("_cz_it_{nonce}"),
            lk: format!("_cz_lk_{nonce}"),
        };
        conn.authorizer(Some(move |ctx: AuthContext<'_>| {
            authorize_query_sql(&ctx, &views)
        }))?;
        let start_ms = monotonic();
        conn.progress_handler(
            PROGRESS_HANDLER_OPS,
            Some(move || monotonic().saturating_sub(start_ms) >= timeout_ms),
        )?;
        Ok(QuerySqlHandle { conn, nonce })
    }
}

impl QuerySqlHandle {
    /// Prepare exactly one caller statement under the armed authorizer.
    ///
    /// Any non-empty text after the first statement (even text that fails to prepare) is reported
    /// as `rusqlite::Error::MultipleStatement`, so the caller can map it to `ERR_SANDBOX_DENIED`.
    pub(crate) fn prepare_untrusted(&self, sql: &str) -> Result<Statement<'_>, rusqlite::Error> {
        let mut batch = Batch::new(&self.conn, sql);
        let Some(stmt) = batch.next()? else {
            return Err(rusqlite::Error::Empty);
        };
        match batch.next() {
            Ok(None) => Ok(stmt),
            Ok(Some(_)) | Err(_) => Err(rusqlite::Error::MultipleStatement),
        }
    }

    /// Replace every case-insensitive occurrence of the view nonce in `msg` (`SBX-04`).
    pub(crate) fn scrub(&self, msg: &str) -> String {
        let needle = self.nonce.as_bytes();
        let hay = msg.as_bytes();
        let mut out = String::with_capacity(msg.len());
        let mut last = 0;
        let mut i = 0;
        while i + needle.len() <= hay.len() {
            let matched = hay
                .get(i..i + needle.len())
                .is_some_and(|w| w.eq_ignore_ascii_case(needle));
            if matched {
                // The nonce is ASCII, so both match edges fall on UTF-8 char boundaries.
                out.push_str(msg.get(last..i).unwrap_or_default());
                out.push_str("<nonce>");
                i += needle.len();
                last = i;
            } else {
                i += 1;
            }
        }
        out.push_str(msg.get(last..).unwrap_or_default());
        out
    }

    /// `true` iff `msg` contains the view nonce (any ASCII case).
    ///
    /// Also guards caller SQL: SQLite reports a CTE's name as the authorizer accessor, so a CTE
    /// named `_cz_it_<nonce>` would pass the private-view accessor check. SQLite identifiers match
    /// ASCII-case-insensitively with no escapes, so any such CTE spells the nonce in the SQL text.
    pub(crate) fn leaks_nonce(&self, msg: &str) -> bool {
        msg.to_ascii_lowercase().contains(&self.nonce)
    }
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_NONCE: &str = "abababababababababababababababab";

    /// An armed handle over an in-memory DB whose public `scoped_items` view is miswired onto the
    /// private Event view: the authorizer denies that read and SQLite's own message names
    /// `_cz_ev_<nonce>` without the caller ever typing it.
    fn armed_handle_with_miswired_public_view() -> QuerySqlHandle {
        let conn = Connection::open_in_memory().unwrap_or_else(|e| unreachable!("{e}"));
        conn.execute_batch(&format!(
            "CREATE TABLE events(id TEXT);\n\
             CREATE TEMP VIEW _cz_ev_{TEST_NONCE} AS SELECT id FROM events;\n\
             CREATE TEMP VIEW scoped_items AS SELECT * FROM _cz_ev_{TEST_NONCE};"
        ))
        .unwrap_or_else(|e| unreachable!("{e}"));
        let handle = SandboxedReadHandle {
            conn,
            nonce: TEST_NONCE.to_owned(),
            vocab: None,
        };
        handle
            .arm_for_query_sql(Arc::new(|| 0), 500)
            .unwrap_or_else(|e| unreachable!("{e}"))
    }

    #[test]
    fn sqlite_errors_naming_the_private_view_are_scrubbed() {
        let handle = armed_handle_with_miswired_public_view();
        let Err(err) = crate::query_sql::execute(&handle, "SELECT id FROM scoped_items") else {
            unreachable!("miswired private view read must be denied");
        };
        assert!(matches!(err, KernelError::SandboxDenied(_)), "{err}");
        let msg = err.to_string();
        assert!(msg.contains("_cz_ev_<nonce>"), "scrub must fire: {msg}");
        assert!(!handle.leaks_nonce(&msg), "{msg}");
    }

    #[test]
    fn scrub_replaces_the_nonce_in_any_ascii_case_next_to_multibyte_text() {
        let handle = armed_handle_with_miswired_public_view();
        let upper = TEST_NONCE.to_ascii_uppercase();
        let msg =
            format!("é_cz_ev_{TEST_NONCE}é and {upper}✓ and AbAbabababababababababababababab");
        assert_eq!(
            handle.scrub(&msg),
            "é_cz_ev_<nonce>é and <nonce>✓ and <nonce>"
        );
        assert_eq!(handle.scrub("no secret here"), "no secret here");
        assert!(handle.leaks_nonce(&upper));
    }

    #[test]
    fn allowlist_matches_sbx_03_and_excludes_dangerous_functions() {
        assert_eq!(ALLOWED_SQL_FUNCS.len(), 86);
        for denied in [
            "load_extension",
            "fts5",
            "bm25",
            "highlight",
            "snippet",
            "randomblob",
            "zeroblob",
            "sqlite_version",
            "sqlite_source_id",
            "changes",
            "last_insert_rowid",
            "total_changes",
            "random",
            "json_each",
            "json_tree",
        ] {
            assert!(
                !eq_any(denied, ALLOWED_SQL_FUNCS),
                "{denied} must not be allowlisted"
            );
        }
        assert!(eq_any("JSON_EXTRACT", ALLOWED_SQL_FUNCS));
    }

    /// The read views generated from the shared visibility source are byte-identical to the
    /// hand-written v3 DDL (frozen here as the oracle).
    #[test]
    fn generated_read_views_are_byte_identical_to_v3_ddl() {
        let nonce = "0123456789abcdef0123456789abcdef";
        let v3 = format!(
            "CREATE TEMP VIEW _cz_ev_{nonce} AS\n\
             SELECT e.*, s.depth AS scope_depth\n\
             FROM events e\n\
             JOIN _ctx_scopes s ON s.scope_id = e.scope_id\n\
             LEFT JOIN tombstones t ON t.target_id = e.id\n\
             WHERE t.target_id IS NULL\n\
               AND e.trust_tier != 'tainted';\n\
             \n\
             CREATE TEMP VIEW scoped_events AS\n\
             SELECT * FROM _cz_ev_{nonce};\n\
             \n\
             CREATE TEMP VIEW _cz_it_{nonce} AS\n\
             SELECT i.*, s.depth AS scope_depth\n\
             FROM items i\n\
             JOIN _ctx_scopes s ON s.scope_id = i.scope_id\n\
             LEFT JOIN tombstones t ON t.target_id = i.id\n\
             WHERE t.target_id IS NULL\n\
               AND i.trust_tier != 'tainted'\n\
               AND i.status = 'active'\n\
               AND NOT EXISTS (\n\
                 SELECT 1\n\
                 FROM items c\n\
                 JOIN _ctx_scopes s2 ON s2.scope_id = c.scope_id\n\
                 LEFT JOIN tombstones t2 ON t2.target_id = c.id\n\
                 WHERE c.id != i.id\n\
                   AND c.trust_tier != 'tainted'\n\
                   AND (c.status = 'active' OR (c.status = 'retired' AND t2.target_id IS NOT NULL))\n\
                   AND s2.depth <= s.depth\n\
                   AND (c.trust_tier = 'trusted' OR i.trust_tier != 'trusted')\n\
                   AND (c.supersedes_id = i.id OR c.corrects_id = i.id)\n\
               );\n\
             \n\
             CREATE TEMP VIEW scoped_items AS\n\
             SELECT * FROM _cz_it_{nonce};"
        );
        assert_eq!(
            scoped_views_sql(nonce, ItemTemporalFilter::IncludeHistorical),
            v3
        );
    }
}
