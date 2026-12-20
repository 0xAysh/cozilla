//! Per-request read-only scoped SQLite handle (`SBX-01`, `SBX-05`, `CON-03`).

use std::path::Path;

use rusqlite::config::DbConfig;
use rusqlite::limits::Limit;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, params};

use crate::error::KernelError;
use crate::scopes::resolve_and_validate_narrowing;
use crate::seams::Entropy;
use crate::types::{ScopeChainRequest, ScopeId, SessionId};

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

/// The ONE SQL source of `Item` visibility (`CON-03`, `SBX-01`): scope chain, Tombstones, Trust Tier,
/// Quarantine/status, and Supersession/Correction shadowing by a visible-depth successor.
fn visible_items_select(scopes: ScopeDepthTable) -> String {
    let t = scopes.0;
    format!(
        "SELECT i.*, s.depth AS scope_depth\n\
         FROM items i\n\
         JOIN {t} s ON s.scope_id = i.scope_id\n\
         LEFT JOIN tombstones t ON t.target_id = i.id\n\
         WHERE t.target_id IS NULL\n\
           AND i.trust_tier != 'tainted'\n\
           AND i.status = 'active'\n\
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
               AND (c.supersedes_id = i.id OR c.corrects_id = i.id)\n\
           )"
    )
}

/// Double-layer nonce TEMP VIEW DDL for a read handle, generated from the shared visibility source.
fn scoped_views_sql(nonce: &str) -> String {
    let ev = visible_events_select(READ_SCOPES);
    let it = visible_items_select(READ_SCOPES);
    format!(
        "CREATE TEMP VIEW _cz_ev_{nonce} AS\n{ev};\n\n\
         CREATE TEMP VIEW scoped_events AS\nSELECT * FROM _cz_ev_{nonce};\n\n\
         CREATE TEMP VIEW _cz_it_{nonce} AS\n{it};\n\n\
         CREATE TEMP VIEW scoped_items AS\nSELECT * FROM _cz_it_{nonce};"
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
    pub(crate) fn bind(
        tx: &'t Transaction<'_>,
        resolved_scopes: &[(ScopeId, usize)],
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
                visible_items_select(WRITER_SCOPES)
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

/// Private single-use read-only connection with materialized `_ctx_scopes` and double-layer nonce views.
pub(crate) struct SandboxedReadHandle {
    conn: Connection,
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
        entropy: &dyn Entropy,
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

        let views_sql = scoped_views_sql(&nonce);
        conn.execute_batch(&views_sql)?;

        // 6. Lock connection read-only (blocks writes even to TEMP tables like _ctx_scopes).
        conn.execute_batch("PRAGMA query_only = ON;")?;

        Ok(Self { conn })
    }

    /// Open a fresh per-request read-only handle for a pre-resolved scope list (`SBX-01`).
    pub(crate) fn open(
        db_path: &Path,
        resolved_scopes: &[(ScopeId, usize)],
        busy_timeout_ms: u32,
        entropy: &dyn Entropy,
    ) -> Result<Self, KernelError> {
        let conn = Self::open_base(db_path, busy_timeout_ms)?;
        Self::finalize_with_scopes(conn, resolved_scopes, entropy)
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
        busy_timeout_ms: u32,
        entropy: &dyn Entropy,
    ) -> Result<(Self, Vec<(ScopeId, usize)>), KernelError> {
        let conn = Self::open_base(db_path, busy_timeout_ms)?;
        let resolved = resolve_and_validate_narrowing(&conn, scope_chain, binding)?;
        let handle = Self::finalize_with_scopes(conn, &resolved, entropy)?;
        Ok((handle, resolved))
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
        assert_eq!(scoped_views_sql(nonce), v3);
    }
}
