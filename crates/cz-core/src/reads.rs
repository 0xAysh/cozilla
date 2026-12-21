//! Bounded scoped Event/Item reads and Scope statistics (`CON-06`, `PRV-06`, `RT-41`).
//!
//! Every method opens one per-request `SandboxedReadHandle`, so Scope narrowing violations
//! surface as `ERR_PRIVILEGE_VIOLATION` even when the request carries no IDs.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::types::Value as SqlValue;
use rusqlite::{OptionalExtension, params, params_from_iter};

use crate::Kernel;
use crate::diff::{row_to_event_record, row_to_item_record, scoped_events_sql};
use crate::error::KernelError;
use crate::kernel::validate_as_of;
use crate::sandbox::{ItemTemporalFilter, SandboxedReadHandle, TrustedSql};
use crate::scopes::scope_chain_hash;
use crate::seams::{Clock, Entropy, WorkspaceFs};
use crate::search::filter_visible_source_ids;
use crate::tokenizer::tokenize_identifiers;
use crate::types::{
    EpochMs, EventCursor, EventId, EventPage, EventRecord, GetEventsRequest, ItemCursor, ItemId,
    ItemPage, ItemRecord, ListEventsRequest, ListItemsRequest, RequestContext, ScopeChainRequest,
    ScopeId, ScopeStats, ScopeStatsReport, validate_kind,
};

const MAX_LIST_EVENTS_LIMIT: usize = 100;
const MAX_LIST_EVENT_KINDS: usize = 16;
const MAX_GET_EVENTS_IDS: usize = 128;
const MAX_LIST_ITEMS_LIMIT: usize = 500;
/// Bind parameters per `IN (...)` batch; the read handle caps `SQLITE_LIMIT_VARIABLE_NUMBER` at 64.
const IN_CHUNK: usize = 60;

/// `?1` cursor lamport (nullable), `?2` cursor id, `?3` kind-filter flag, `?4` limit, `?5..=?20` kinds
/// (NULL padded), `?21` primary scope filter (nullable).
const SQL_LIST_EVENTS: &str = scoped_events_sql!(
    "WHERE (?1 IS NULL OR lamport_ts < ?1 OR (lamport_ts = ?1 AND id < ?2)) \
       AND (?3 = 0 OR kind IN (?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)) \
       AND (?21 IS NULL OR scope_id = ?21) \
     ORDER BY lamport_ts DESC, id DESC LIMIT ?4"
);

/// `?1..=?60` event ids (NULL padded; NULL never matches).
const SQL_EVENTS_BY_IDS: &str = scoped_events_sql!(
    "WHERE id IN (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30,?31,?32,?33,?34,?35,?36,?37,?38,?39,?40,?41,?42,?43,?44,?45,?46,?47,?48,?49,?50,?51,?52,?53,?54,?55,?56,?57,?58,?59,?60)"
);

/// `?1` kind (nullable), `?2` pinned (nullable), `?3` limit, `?4..=?6` keyset cursor `(depth, updated_at, id)` (all NULL = first page).
const SQL_LIST_ITEMS: &str = "SELECT id, scope_id, kind, pinned, status, trust_tier, root_id,
        title, body, tags, supersedes_id, corrects_id, source_ids,
        meta_json, updated_at, valid_from, valid_to, scope_depth
 FROM scoped_items
 WHERE (?1 IS NULL OR kind = ?1) AND (?2 IS NULL OR pinned = ?2)
   AND (?4 IS NULL OR scope_depth > ?4
        OR (scope_depth = ?4 AND (updated_at < ?5 OR (updated_at = ?5 AND id > ?6))))
 ORDER BY scope_depth ASC, updated_at DESC, id ASC
 LIMIT ?3";

/// Visible Item rows citing `id`'s traces: `?1` since, scoped to the caller's resolved Scope Chain.
const SQL_CHAIN_CITATIONS: &str = "SELECT cited_ids_json FROM traces
 WHERE created_at >= ?1 AND cited_ids_json IS NOT NULL
   AND scope_id IN (SELECT scope_id FROM _ctx_scopes)";

fn invalid_limit(what: &str, max: usize, got: usize) -> KernelError {
    KernelError::InvalidInput(format!("{what} limit must be 1..={max}, got {got}"))
}

/// Per-Scope visible counts and top-5 tokens, shared by `Kernel::scope_stats` and the Zone 1 Memory Map (`ZON-01`).
///
/// The entity fallback intentionally reads the OLDEST 200 events (`ORDER BY id ASC`) and takes
/// five tokens per row, exactly as v3 does; do not "fix" without `VER-05` golden evidence.
pub(crate) fn collect_scope_stats(
    handle: &SandboxedReadHandle,
    resolved_scopes: &[(ScopeId, usize)],
) -> Result<Vec<ScopeStats>, KernelError> {
    let mut out = Vec::with_capacity(resolved_scopes.len());
    for (scope_id, depth) in resolved_scopes {
        let item_count: i64 = handle
            .prepare_trusted(TrustedSql(
                "SELECT COUNT(*) FROM scoped_items WHERE scope_id = ?1",
            ))?
            .query_row(params![scope_id.as_str()], |r| r.get(0))?;
        let event_count: i64 = handle
            .prepare_trusted(TrustedSql(
                "SELECT COUNT(*) FROM scoped_events WHERE scope_id = ?1",
            ))?
            .query_row(params![scope_id.as_str()], |r| r.get(0))?;

        let mut freq: BTreeMap<String, usize> = BTreeMap::new();
        {
            let mut stmt = handle.prepare_trusted(TrustedSql(
                "SELECT tags FROM scoped_items WHERE scope_id = ?1 AND tags != ''",
            ))?;
            let rows = stmt.query_map(params![scope_id.as_str()], |r| r.get::<_, String>(0))?;
            for row in rows {
                let tags = row?;
                for tok in tokenize_identifiers(&tags) {
                    let lower = tok.to_lowercase();
                    if lower.len() >= 2 {
                        *freq.entry(lower).or_insert(0) += 1;
                    }
                }
            }
        }
        if freq.is_empty() {
            let mut stmt = handle.prepare_trusted(TrustedSql(
                "SELECT entities FROM scoped_events WHERE scope_id = ?1 AND entities != '' ORDER BY id ASC LIMIT 200",
            ))?;
            let rows = stmt.query_map(params![scope_id.as_str()], |r| r.get::<_, String>(0))?;
            for row in rows {
                let ent = row?;
                for tok in tokenize_identifiers(&ent).into_iter().take(5) {
                    let lower = tok.to_lowercase();
                    if lower.len() >= 2 {
                        *freq.entry(lower).or_insert(0) += 1;
                    }
                }
            }
        }

        let mut ranked: Vec<(usize, String)> = freq.into_iter().map(|(tok, c)| (c, tok)).collect();
        ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        out.push(ScopeStats {
            scope_id: scope_id.clone(),
            depth: *depth,
            item_count: usize::try_from(item_count.max(0)).unwrap_or(0),
            event_count: usize::try_from(event_count.max(0)).unwrap_or(0),
            top_tokens: ranked.into_iter().take(5).map(|(_, t)| t).collect(),
        });
    }
    Ok(out)
}

impl<C: Clock, F: WorkspaceFs, E: Entropy> Kernel<C, F, E> {
    /// Paginated descending `(lamport_ts DESC, id DESC)` read of visible L2 Events (`CON-06`, `PRV-06`).
    ///
    /// `kinds` filters before `LIMIT`; `cursor` is exclusive. Tombstoned, tainted and out-of-scope
    /// Events are never returned.
    pub fn list_events(&self, req: ListEventsRequest) -> Result<EventPage, KernelError> {
        if req.limit == 0 || req.limit > MAX_LIST_EVENTS_LIMIT {
            return Err(invalid_limit(
                "list_events",
                MAX_LIST_EVENTS_LIMIT,
                req.limit,
            ));
        }
        if req.kinds.len() > MAX_LIST_EVENT_KINDS {
            return Err(KernelError::InvalidInput(format!(
                "list_events accepts at most {MAX_LIST_EVENT_KINDS} kinds"
            )));
        }
        for kind in &req.kinds {
            validate_kind(kind)?;
        }

        let (handle, _resolved) = self.open_read_handle(&req.scope_chain, req.ctx.binding())?;

        let mut binds: Vec<SqlValue> = Vec::with_capacity(5 + MAX_LIST_EVENT_KINDS);
        match &req.cursor {
            Some(c) => {
                binds.push(SqlValue::Integer(
                    i64::try_from(c.lamport_ts.0).unwrap_or(i64::MAX),
                ));
                binds.push(SqlValue::Text(c.event_id.as_str().to_owned()));
            }
            None => {
                binds.push(SqlValue::Null);
                binds.push(SqlValue::Null);
            }
        }
        binds.push(SqlValue::Integer(i64::from(!req.kinds.is_empty())));
        // Fetch one extra row to compute `has_more` without a second query.
        let fetch = i64::try_from(req.limit.saturating_add(1)).unwrap_or(i64::MAX);
        binds.push(SqlValue::Integer(fetch));
        for slot in 0..MAX_LIST_EVENT_KINDS {
            binds.push(
                req.kinds
                    .get(slot)
                    .map_or(SqlValue::Null, |k| SqlValue::Text(k.clone())),
            );
        }
        binds.push(if req.primary_scope_only {
            SqlValue::Text(req.scope_chain.primary.as_str().to_owned())
        } else {
            SqlValue::Null
        });

        let mut events: Vec<EventRecord> = Vec::with_capacity(req.limit + 1);
        {
            let mut stmt = handle.prepare_trusted(TrustedSql(SQL_LIST_EVENTS))?;
            let rows = stmt.query_map(params_from_iter(binds.iter()), row_to_event_record)?;
            for row in rows {
                events.push(row??);
            }
        }

        let has_more = events.len() > req.limit;
        events.truncate(req.limit);
        let next_cursor = if has_more {
            events.last().map(|ev| EventCursor {
                lamport_ts: ev.lamport_ts,
                event_id: ev.id.clone(),
            })
        } else {
            None
        };
        Ok(EventPage {
            events,
            next_cursor,
            has_more,
        })
    }

    /// Order-preserving bounded batch read (`<= 128`) of visible L2 Events by ID (`CON-06`, `PRV-06`).
    ///
    /// Duplicate IDs collapse to their first occurrence; invisible and nonexistent IDs are omitted identically.
    /// The scoped read handle is opened even for an empty ID list so narrowing violations always surface.
    pub fn get_events(&self, req: GetEventsRequest) -> Result<Vec<EventRecord>, KernelError> {
        if req.event_ids.len() > MAX_GET_EVENTS_IDS {
            return Err(KernelError::InvalidInput(format!(
                "get_events accepts at most {MAX_GET_EVENTS_IDS} event ids, got {}",
                req.event_ids.len()
            )));
        }
        let (handle, _resolved) = self.open_read_handle(&req.scope_chain, req.ctx.binding())?;

        let mut seen: BTreeSet<&EventId> = BTreeSet::new();
        let ordered: Vec<&EventId> = req.event_ids.iter().filter(|id| seen.insert(id)).collect();

        let mut found: BTreeMap<EventId, EventRecord> = BTreeMap::new();
        handle.read_snapshot(|| {
            for chunk in ordered.chunks(IN_CHUNK) {
                let mut stmt = handle.prepare_trusted(TrustedSql(SQL_EVENTS_BY_IDS))?;
                let binds: Vec<SqlValue> = (0..IN_CHUNK)
                    .map(|slot| {
                        chunk
                            .get(slot)
                            .map_or(SqlValue::Null, |id| SqlValue::Text(id.as_str().to_owned()))
                    })
                    .collect();
                let rows = stmt.query_map(params_from_iter(binds.iter()), row_to_event_record)?;
                for row in rows {
                    let ev = row??;
                    found.insert(ev.id.clone(), ev);
                }
            }
            Ok(())
        })?;

        Ok(ordered
            .into_iter()
            .filter_map(|id| found.remove(id))
            .collect())
    }

    /// Keyset-paginated scoped read of visible L0/L1 Items ordered `(scope_depth ASC, updated_at DESC, id ASC)` (`CON-06`, `PRV-06`).
    ///
    /// `kind` and `pinned` filters apply before `LIMIT`; `cursor` is exclusive. With `pinned = Some(true)`
    /// the concatenated pages equal the Zone 1 pin order. `source_ids` drop Event/Item ids the caller cannot see, as `search` does,
    /// but keep external references (`keep_external = true`; `search` drops them).
    pub fn list_items(&self, req: ListItemsRequest) -> Result<ItemPage, KernelError> {
        if req.limit == 0 || req.limit > MAX_LIST_ITEMS_LIMIT {
            return Err(invalid_limit("list_items", MAX_LIST_ITEMS_LIMIT, req.limit));
        }
        if let Some(kind) = &req.kind {
            validate_kind(kind)?;
        }
        validate_as_of(req.as_of)?;
        let temporal = ItemTemporalFilter::for_request(
            req.as_of,
            req.include_historical,
            self.clock().now_ms(),
        );
        let (handle, _resolved) =
            self.open_read_handle_at(&req.scope_chain, req.ctx.binding(), temporal)?;

        let (depth, updated_at, item_id) = match &req.cursor {
            Some(c) => (
                SqlValue::Integer(i64::try_from(c.scope_depth).unwrap_or(i64::MAX)),
                SqlValue::Integer(c.updated_at.0),
                SqlValue::Text(c.item_id.as_str().to_owned()),
            ),
            None => (SqlValue::Null, SqlValue::Null, SqlValue::Null),
        };
        // Fetch one extra row to compute `next_cursor` without a second query.
        let fetch = i64::try_from(req.limit.saturating_add(1)).unwrap_or(i64::MAX);

        handle.read_snapshot(|| {
            let mut stmt = handle.prepare_trusted(TrustedSql(SQL_LIST_ITEMS))?;
            let rows = stmt.query_map(
                params![
                    req.kind.as_deref(),
                    req.pinned.map(i64::from),
                    fetch,
                    depth,
                    updated_at,
                    item_id
                ],
                |row| Ok((row_to_item_record(row)?, row.get::<_, i64>(17)?)),
            )?;
            let mut items: Vec<(ItemRecord, i64)> = Vec::with_capacity(req.limit + 1);
            for row in rows {
                let (record, depth) = row?;
                items.push((record?, depth));
            }
            drop(stmt);

            let has_more = items.len() > req.limit;
            items.truncate(req.limit);
            let next_cursor = match items.last() {
                Some((last, depth)) if has_more => Some(ItemCursor {
                    scope_depth: usize::try_from(*depth).unwrap_or(0),
                    updated_at: last.updated_at,
                    item_id: last.id.clone(),
                }),
                _ => None,
            };
            let mut records = Vec::with_capacity(items.len());
            for (mut record, _) in items {
                record.source_ids = filter_visible_source_ids(
                    &handle,
                    std::mem::take(&mut record.source_ids),
                    None,
                    true,
                )?;
                records.push(record);
            }
            Ok(ItemPage {
                items: records,
                next_cursor,
            })
        })
    }

    /// Exact per-Scope visible counts and top-5 tokens, matching the v3 Zone 1 Memory Map data (`CON-06`, `PRV-06`).
    ///
    /// Bucketing and Markdown rendering belong to the caller.
    pub fn scope_stats(
        &self,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
    ) -> Result<ScopeStatsReport, KernelError> {
        let (handle, resolved) = self.open_read_handle(scope_chain, ctx.binding())?;
        Ok(ScopeStatsReport {
            scopes: handle.read_snapshot(|| collect_scope_stats(&handle, &resolved))?,
            scope_chain_hash: scope_chain_hash(&resolved),
        })
    }

    /// Count citations since `since` for the caller-visible subset of `item_ids` (`ZON-01`).
    ///
    /// Only Traces recorded in the caller's resolved Scope Chain count, so sibling-Scope activity never
    /// leaks. IDs are deduplicated and checked for visibility independently of citation history; IDs
    /// that are invisible, nonexistent or uncited get no entry.
    pub fn citation_counts_for_items(
        &self,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
        item_ids: &[ItemId],
        since: EpochMs,
    ) -> Result<BTreeMap<ItemId, usize>, KernelError> {
        let (handle, _resolved) = self.open_read_handle(scope_chain, ctx.binding())?;
        let unique: BTreeSet<&ItemId> = item_ids.iter().collect();

        handle.read_snapshot(|| {
            let mut visible: BTreeMap<&str, &ItemId> = BTreeMap::new();
            {
                let mut stmt = handle
                    .prepare_trusted(TrustedSql("SELECT 1 FROM scoped_items WHERE id = ?1"))?;
                for id in unique {
                    if stmt
                        .query_row(params![id.as_str()], |_| Ok(()))
                        .optional()?
                        .is_some()
                    {
                        visible.insert(id.as_str(), id);
                    }
                }
            }
            let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
            if !visible.is_empty() {
                let mut stmt = handle.prepare_trusted(TrustedSql(SQL_CHAIN_CITATIONS))?;
                let rows = stmt.query_map(params![since.0], |r| r.get::<_, String>(0))?;
                for row in rows {
                    let cited: Vec<String> = serde_json::from_str(&row?).unwrap_or_default();
                    for cited_id in &cited {
                        if let Some((&id, _)) = visible.get_key_value(cited_id.as_str()) {
                            *counts.entry(id).or_insert(0) += 1;
                        }
                    }
                }
            }
            Ok(visible
                .into_iter()
                .filter_map(|(key, id)| counts.get(key).map(|c| (id.clone(), *c)))
                .collect())
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use rusqlite::Connection;
    use tempfile::TempDir;

    use super::*;
    use crate::os_adapters::{OsClock, OsEntropy, OsWorkspaceFs};
    use crate::types::{
        AuthorId, ChannelName, EnsureScopeRequest, HumanApproval, KernelConfig, SaveItemRequest,
    };

    const DAY_MS: i64 = 86_400_000;

    type OsKernel = Kernel<OsClock, OsWorkspaceFs, OsEntropy>;

    fn save_pinned_fact(kernel: &OsKernel, scope: &ScopeId, title: &str) -> ItemId {
        let author = AuthorId::parse("alice:human").unwrap();
        let save_ctx = RequestContext::new(
            None,
            author.clone(),
            ChannelName::parse("cli").unwrap(),
            ScopeChainRequest::single(scope.clone()),
            None,
        );
        kernel
            .save_item(SaveItemRequest {
                ctx: save_ctx,
                scope: scope.clone(),
                kind: "fact".to_owned(),
                title: title.to_owned(),
                body: format!("{title} body"),
                tags: String::new(),
                pinned: true,
                supersedes_id: None,
                corrects_id: None,
                source_ids: Vec::new(),
                relies_on: Vec::new(),
                root_id: None,
                anchors: Vec::new(),
                meta: serde_json::json!({}),
                approval: Some(HumanApproval::from_explicit_human(author, "test").unwrap()),
                valid_from: None,
                valid_to: None,
            })
            .unwrap()
            .item
            .id
    }

    /// Inside `read_snapshot` a concurrent commit stays invisible to later statements; outside it the
    /// same handle sees the new row (the hazard the multi-statement reads must not have).
    #[test]
    fn read_snapshot_pins_one_wal_snapshot_across_statements() {
        let dir = TempDir::new().unwrap();
        let kernel = Kernel::open(
            KernelConfig::for_db(dir.path().join("store.db")),
            OsClock::new(),
            OsWorkspaceFs,
            OsEntropy,
        )
        .unwrap();
        let ws = ScopeId::parse("ws:a").unwrap();
        kernel
            .ensure_scope(EnsureScopeRequest {
                id: ws.clone(),
                parent_id: None,
                ephemeral: false,
                protected: false,
            })
            .unwrap();
        let ctx = RequestContext::new(
            None,
            AuthorId::parse("alice:human").unwrap(),
            ChannelName::parse("cli").unwrap(),
            ScopeChainRequest::single(ws.clone()),
            None,
        );
        let count = |handle: &SandboxedReadHandle| -> i64 {
            handle
                .prepare_trusted(TrustedSql("SELECT COUNT(*) FROM scoped_items"))
                .unwrap()
                .query_row([], |r| r.get(0))
                .unwrap()
        };
        let open = || {
            kernel
                .open_read_handle(&ScopeChainRequest::single(ws.clone()), ctx.binding())
                .unwrap()
                .0
        };

        let plain = open();
        assert_eq!(count(&plain), 0);
        save_pinned_fact(&kernel, &ws, "one");
        assert_eq!(
            count(&plain),
            1,
            "without a read transaction the handle drifts"
        );

        let snap = open();
        let (before, after) = snap
            .read_snapshot(|| {
                let before = count(&snap);
                save_pinned_fact(&kernel, &ws, "two");
                Ok((before, count(&snap)))
            })
            .unwrap();
        assert_eq!((before, after), (1, 1));
        assert_eq!(
            count(&snap),
            2,
            "the next statement outside the snapshot sees the commit"
        );
    }

    /// Scope-blind v3 reference for the differential citation test only.
    fn citation_counts_last_30_days(
        handle: &SandboxedReadHandle,
        now_ms: EpochMs,
    ) -> Result<BTreeMap<String, usize>, KernelError> {
        let cutoff = now_ms.0.saturating_sub(30 * DAY_MS);
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut stmt = handle.prepare_trusted(TrustedSql(
            "SELECT cited_ids_json FROM traces
             WHERE created_at >= ?1 AND cited_ids_json IS NOT NULL",
        ))?;
        let rows = stmt.query_map(params![cutoff], |r| r.get::<_, String>(0))?;
        for row in rows {
            let raw = row?;
            if let Ok(ids) = serde_json::from_str::<Vec<String>>(&raw) {
                for id in ids {
                    *counts.entry(id).or_insert(0) += 1;
                }
            }
        }
        Ok(counts)
    }

    /// `citation_counts_for_items` must return exactly the legacy `citation_counts_last_30_days`
    /// counts for every caller-visible id (the Zone 1 overflow ranking input), and nothing else.
    #[test]
    fn citation_counts_for_visible_ids_equal_legacy_last_30_days_counts() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("store.db");
        let kernel = Kernel::open(
            KernelConfig::for_db(db_path.clone()),
            OsClock::new(),
            OsWorkspaceFs,
            OsEntropy,
        )
        .unwrap();
        let ws = ScopeId::parse("ws:a").unwrap();
        let foreign = ScopeId::parse("user:secret").unwrap();
        for id in [&ws, &foreign] {
            kernel
                .ensure_scope(EnsureScopeRequest {
                    id: id.clone(),
                    parent_id: None,
                    ephemeral: false,
                    protected: false,
                })
                .unwrap();
        }
        let ctx = RequestContext::new(
            None,
            AuthorId::parse("alice:human").unwrap(),
            ChannelName::parse("cli").unwrap(),
            ScopeChainRequest::single(ws.clone()),
            None,
        );
        let save = |scope: &ScopeId, title: &str| save_pinned_fact(&kernel, scope, title);
        let visible: Vec<ItemId> = (0..4).map(|n| save(&ws, &format!("Visible {n}"))).collect();
        let foreign_id = save(&foreign, "Foreign");

        let now = kernel.clock().now_ms();
        let conn = Connection::open(&db_path).unwrap();
        let cite = |n: usize, age_days: i64, ids: &[&ItemId]| {
            let json =
                serde_json::to_string(&ids.iter().map(|i| i.as_str()).collect::<Vec<_>>()).unwrap();
            conn.execute(
                "INSERT INTO traces (trace_id, scope_id, channel, model_id, op_kind, latency_ms,
                                     gate_fired, injected_tokens, cited, cited_ids_json, created_at)
                 VALUES (?1, 'ws:a', 'cli', 'm', 'gate', 1.0, 0, 0, 1, ?2, ?3)",
                params![format!("tr_{n:026}"), json, now.0 - age_days * DAY_MS],
            )
            .unwrap();
        };
        cite(1, 1, &[&visible[0], &visible[1], &foreign_id]);
        cite(2, 5, &[&visible[0], &foreign_id]);
        cite(3, 29, &[&visible[0], &visible[2]]);
        cite(4, 31, &[&visible[0], &visible[3]]); // outside 30 days

        let (handle, _) = kernel
            .open_read_handle(&ScopeChainRequest::single(ws.clone()), ctx.binding())
            .unwrap();
        let legacy = citation_counts_last_30_days(&handle, now).unwrap();
        // The legacy function is scope-blind; it does count the foreign id.
        assert_eq!(legacy.get(foreign_id.as_str()), Some(&2));

        let mut request: Vec<ItemId> = visible.clone();
        request.push(foreign_id.clone());
        let counts = kernel
            .citation_counts_for_items(
                &ctx,
                &ScopeChainRequest::single(ws),
                &request,
                EpochMs(now.0 - 30 * DAY_MS),
            )
            .unwrap();

        let expected: BTreeMap<ItemId, usize> = visible
            .iter()
            .filter_map(|id| legacy.get(id.as_str()).map(|c| (id.clone(), *c)))
            .collect();
        assert_eq!(counts, expected);
        assert_eq!(counts.get(&visible[0]), Some(&3));
        assert!(!counts.contains_key(&foreign_id));
        assert!(!counts.contains_key(&visible[3]));
    }
}
