//! Typed recall seams for the coding vertical: Zone 1 inspection, trace-free candidate retrieval,
//! and atomic `BEGIN IMMEDIATE` Zone 1 / Gate commits with full visibility revalidation
//! (`CON-06`, `PRV-04`, `RT-36`, `RT-40`).

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::error::KernelError;
use crate::kernel::Kernel;
use crate::sandbox::{SandboxedReadHandle, TrustedSql, WriterVisibility};
use crate::scopes::{resolve_and_validate_narrowing, scope_chain_hash};
use crate::seams::{Clock, Entropy, WorkspaceFs};
use crate::search::{RetrieveOptions, retrieve_scored_candidates, validate_external_candidates};
use crate::sessions::{
    Zone1WriteUpdate, apply_zone1_update_in_tx, read_warm_zone1, start_session_turn_in_tx,
    touch_last_turn_at_in_tx, validate_turn_cursor, validate_turn_id,
};
use crate::traces::{NewTrace, insert_trace};
use crate::types::{
    CommitRecallReceipt, CommitRecallRequest, CommitZone1Request, EpochMs, HitSource, ItemId,
    RecallCandidate, RecallCandidatesRequest, RecallCandidatesResponse, RequestContext,
    ScopeChainRequest, ScopeId, SessionId, Sha256Hex, TraceOpKind, WarmZone1State,
    Zone1CommitUpdate, Zone1Status,
};
use crate::utility::record_shown_in_tx;

/// Short commit `busy_timeout` so writer contention never stalls a prompt (`<50 ms` Gate, `RT-36`).
const COMMIT_BUSY_TIMEOUT_MS: u32 = 25;
/// Upper bound on candidates retrieved or revalidated per call (`CON-06` limits).
const MAX_RECALL_CANDIDATES: usize = 50;
/// Upper bound on the serialized `candidates_json` of one Gate Trace: the 1 MiB `SQLITE_LIMIT_LENGTH`
/// row bound that read handles enforce (`CON-13`) minus 32 KiB for the rest of the `traces` row.
/// v3 had no cap, so any payload under this still commits as before; anything larger could never
/// be read back. Typical payloads are ~1 KiB per candidate.
const MAX_CANDIDATES_JSON_BYTES: usize = 1024 * 1024 - 32 * 1024;
/// Upper bound on rendered Zone 1 Pin IDs revalidated per commit.
const MAX_RENDERED_PINS: usize = 256;
/// Upper bound on referenced provenance source IDs revalidated per commit.
const MAX_REFERENCED_SOURCE_IDS: usize = 256;

impl<C: Clock, F: WorkspaceFs, E: Entropy> Kernel<C, F, E> {
    /// Read-only Zone 1 warm-cache inspection with pull-verification of rendered Pins (`ZON-02`, `RT-29`).
    pub fn inspect_zone1_state(
        &self,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
    ) -> Result<Zone1Status, KernelError> {
        let (handle, resolved) = self.open_read_handle(scope_chain, ctx.binding())?;
        let chain_hash = scope_chain_hash(&resolved);
        let mut observed_zone1_compiled_at = None;
        let mut warm = None;
        let mut any_missing = false;
        if let Some(sid) = ctx.session_id()
            && let Some(row) = read_warm_zone1(&handle, sid)?
        {
            observed_zone1_compiled_at = row.zone1_compiled_at.map(EpochMs);
            if let Some(hash_raw) = row.zone1_hash {
                // Expose only Pins this caller can see now: stored IDs may come from a wider chain
                // than the caller's, or name Items forgotten since (`PRV-06`, `ZON-02`).
                let stored_pins = parse_rendered_pins(&row.pins_json);
                let pinned_ids = visible_rendered_pins(&handle, &stored_pins)?;
                any_missing = pinned_ids.len() != stored_pins.len();
                warm = Some(WarmZone1State {
                    zone1_hash: Sha256Hex::parse(hash_raw)?,
                    pinned_ids,
                    scope_chain_hash: row.scope_chain_hash.and_then(|h| Sha256Hex::parse(h).ok()),
                    last_turn_at: row.last_turn_at.map(EpochMs),
                    zone1_compiled_at: observed_zone1_compiled_at,
                });
            }
        }
        Ok(Zone1Status {
            resolved_scopes: resolved,
            scope_chain_hash: chain_hash,
            observed_zone1_compiled_at,
            warm,
            any_rendered_pin_missing: any_missing,
        })
    }

    /// Trace-free scoped FTS5 + scoring + Origin-Root-dedup retrieval, the same code path the Gate
    /// uses, truncated to the top `limit` candidates in rank order (`CON-06`, `GAT-02`).
    pub fn retrieve_recall_candidates(
        &self,
        req: RecallCandidatesRequest,
    ) -> Result<RecallCandidatesResponse, KernelError> {
        if !(1..=MAX_RECALL_CANDIDATES).contains(&req.limit) {
            return Err(KernelError::InvalidInput(format!(
                "recall candidate limit must be in 1..={MAX_RECALL_CANDIDATES}"
            )));
        }
        validate_external_candidates(&req.external_candidates)?;
        // The Gate recalls current truth only (`STO-11` default; v3 parity for undated Items).
        let (handle, resolved) =
            self.open_search_handle(&req.scope_chain, req.ctx.binding(), self.current_truth())?;
        let exclude_session_id = if req.exclude_caller_session_events {
            req.ctx.session_id()
        } else {
            None
        };
        let mut scored = handle.read_snapshot(|| {
            retrieve_scored_candidates(
                &handle,
                &RetrieveOptions {
                    query: &req.query,
                    kind: req.kind.as_deref(),
                    include_events: req.include_events,
                    include_items: req.include_items,
                    compact: req.compact,
                    exclude_session_id,
                    exclude_pinned_items: req.exclude_pinned_items,
                    scoring: &self.config().scoring_profile,
                    external_candidates: &req.external_candidates,
                    since: None,
                    until: None,
                    // The Gate stays on the `v3` retrieval path (`VER-05`, `TRC-03` parity).
                    expand_links: false,
                    // No reranker ever rescores Gate candidates (`SRC-05b`).
                    lexical_exact_floor: true,
                },
            )
        })?;
        drop(handle);
        scored.truncate(req.limit);
        Ok(RecallCandidatesResponse {
            resolved_scopes: resolved,
            candidates: scored
                .into_iter()
                .map(|c| RecallCandidate {
                    hit: c.hit,
                    word_set: c.word_set,
                    citation_tokens: c.citation_tokens,
                })
                .collect(),
        })
    }

    /// Atomically revalidate rendered Pins and persist Zone 1 `session_state` (`ZON-02`, `RT-36`).
    pub fn commit_zone1(&self, req: CommitZone1Request) -> Result<(), KernelError> {
        let Some(sid) = req.ctx.session_id() else {
            return Err(KernelError::InvalidInput(
                "commit_zone1 requires a bound session".to_owned(),
            ));
        };
        validate_zone1_update_bounds(&req.update)?;

        let mut writer = self.lock_writer()?;
        let mut busy = CommitBusyTimeout::install(&mut writer, self.config().busy_timeout_ms)?;
        let tx = busy
            .conn()
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let resolved = resolve_and_validate_narrowing(&tx, &req.scope_chain, req.ctx.binding())?;

        let mut vis = WriterVisibility::bind(&tx, &resolved, self.clock().now_ms())?;
        revalidate_pins(&mut vis, req.update.pinned_ids.iter())?;
        vis.release()?;

        let update = zone1_write_update(&req.ctx, sid, &resolved, &req.update)?;
        apply_zone1_update_in_tx(&tx, &update)?;
        tx.commit()?;
        Ok(())
    }

    /// Single `BEGIN IMMEDIATE` atomic commit of one Gate turn (`CON-06`, `PRV-04`, `RT-36`, `RT-40`).
    ///
    /// Revalidates every payload candidate, rendered Pin, and referenced source ID through the same
    /// SQL source as the scoped read views; ANY invisible ID rolls back and returns `Conflict`.
    /// Otherwise persists the optional Zone 1 update, `last_turn_at`, the Gate Trace, and the v3
    /// `session_turns` row together.
    pub fn commit_recall(
        &self,
        req: CommitRecallRequest,
    ) -> Result<CommitRecallReceipt, KernelError> {
        let (validated_cursor_json, candidates_json) = validate_commit_recall(&req)?;
        let now_ms = self.clock().now_ms();

        let mut writer = self.lock_writer()?;
        let mut busy = CommitBusyTimeout::install(&mut writer, self.config().busy_timeout_ms)?;
        let tx = busy
            .conn()
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let resolved = resolve_and_validate_narrowing(&tx, &req.scope_chain, req.ctx.binding())?;

        let mut vis = WriterVisibility::bind(&tx, &resolved, now_ms)?;
        revalidate_recall(&mut vis, &req)?;
        vis.release()?;

        if let Some(ref update) = req.zone1_update {
            let sid = req.ctx.session_id().ok_or_else(|| {
                KernelError::InvalidInput("zone1_update requires a bound session".to_owned())
            })?;
            apply_zone1_update_in_tx(&tx, &zone1_write_update(&req.ctx, sid, &resolved, update)?)?;
        }
        let primary_scope = resolved
            .first()
            .map(|(s, _)| s.clone())
            .unwrap_or_else(|| req.scope_chain.primary.clone());
        touch_last_turn_at_in_tx(&tx, &req.ctx, &primary_scope, now_ms)?;

        let elapsed_ms = self.clock().monotonic_us().saturating_sub(req.start_us) as f64 / 1000.0;
        let trace_id = insert_trace(
            &tx,
            NewTrace {
                scope_id: &primary_scope,
                channel: req.ctx.channel(),
                model_id: &self.config().default_model_id,
                op_kind: TraceOpKind::Gate,
                latency_ms: elapsed_ms,
                zone1_hash: Some(req.zone1_hash.as_str()),
                gate_fired: req.gate_fired,
                injected_tokens: req.injected_tokens.0,
                emitted_ids: &req.emitted_ids,
                candidates_json: Some(candidates_json),
            },
            self.clock(),
            self.entropy(),
        )?;
        // TRC-02b: every emitted Item was shown once more, atomically with the Gate Trace.
        record_shown_in_tx(&tx, &req.emitted_ids, now_ms)?;
        let turn_id = if let Some(sid) = req.ctx.session_id() {
            let turn_id = req
                .turn_id
                .clone()
                .unwrap_or_else(|| format!("turn_{}", trace_id.as_str()));
            start_session_turn_in_tx(
                &tx,
                sid,
                &turn_id,
                &trace_id,
                validated_cursor_json.as_deref(),
                now_ms,
            )?;
            Some(turn_id)
        } else {
            None
        };
        tx.commit()?;

        Ok(CommitRecallReceipt {
            trace_id,
            turn_id,
            emitted_ids: req.emitted_ids,
        })
    }
}

/// RAII writer `busy_timeout` override for latency-bounded writes (recall/Zone 1 commits and anchor
/// cache persistence): sets `min(25, configured)` and restores `configured` on drop, so every exit path (`Ok`, `Busy`, `Conflict`, `Storage`, panic unwind) leaves the writer as configured.
pub(crate) struct CommitBusyTimeout<'c> {
    conn: &'c mut Connection,
    configured_ms: u32,
    overridden: bool,
}

impl<'c> CommitBusyTimeout<'c> {
    pub(crate) fn install(
        conn: &'c mut Connection,
        configured_ms: u32,
    ) -> Result<Self, KernelError> {
        let commit_ms = configured_ms.min(COMMIT_BUSY_TIMEOUT_MS);
        let overridden = commit_ms != configured_ms;
        if overridden {
            conn.execute_batch(&format!("PRAGMA busy_timeout = {commit_ms};"))?;
        }
        Ok(Self {
            conn,
            configured_ms,
            overridden,
        })
    }

    pub(crate) fn conn(&mut self) -> &mut Connection {
        self.conn
    }
}

impl Drop for CommitBusyTimeout<'_> {
    fn drop(&mut self) {
        if self.overridden {
            let _ = self
                .conn
                .execute_batch(&format!("PRAGMA busy_timeout = {};", self.configured_ms));
        }
    }
}

/// Pull-verify ONLY the previously rendered Zone 1 Pin IDs (`ZON-02`, `RT-29`): returns those still
/// visible with `pinned = 1` through the caller's scoped view, in stored order.
fn visible_rendered_pins(
    handle: &SandboxedReadHandle,
    rendered_pins: &[ItemId],
) -> Result<Vec<ItemId>, KernelError> {
    if rendered_pins.is_empty() {
        return Ok(Vec::new());
    }
    let mut stmt = handle.prepare_trusted(TrustedSql(
        "SELECT 1 FROM scoped_items WHERE id = ?1 AND pinned = 1",
    ))?;
    let mut visible = Vec::with_capacity(rendered_pins.len());
    for pid in rendered_pins {
        let present: bool = stmt
            .query_row(params![pid.as_str()], |_| Ok(true))
            .optional()?
            .unwrap_or(false);
        if present {
            visible.push(pid.clone());
        }
    }
    Ok(visible)
}

/// Parse stored `zone1_pinned_ids_json` exactly as v3 does (invalid JSON or IDs are dropped).
fn parse_rendered_pins(pins_json: &str) -> Vec<ItemId> {
    serde_json::from_str::<Vec<String>>(pins_json)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|s| ItemId::parse(s).ok())
        .collect()
}

fn validate_zone1_update_bounds(update: &Zone1CommitUpdate) -> Result<(), KernelError> {
    if update.pinned_ids.len() > MAX_RENDERED_PINS {
        return Err(KernelError::InvalidInput(format!(
            "zone1 update exceeds {MAX_RENDERED_PINS} pinned IDs"
        )));
    }
    Ok(())
}

/// Lock-free input validation for `commit_recall`; returns the serialized turn cursor and the
/// serialized candidates payload (`CON-06`, `CON-13`).
fn validate_commit_recall(
    req: &CommitRecallRequest,
) -> Result<(Option<String>, String), KernelError> {
    if let Some(ref tid) = req.turn_id {
        validate_turn_id(tid)?;
    }
    let cursor_json = req
        .turn_cursor
        .as_ref()
        .map(validate_turn_cursor)
        .transpose()?;

    let payload = &req.candidates_payload;
    if payload.candidates.len() > MAX_RECALL_CANDIDATES {
        return Err(KernelError::InvalidInput(format!(
            "candidates payload exceeds {MAX_RECALL_CANDIDATES} candidates"
        )));
    }
    if !payload.has_valid_pairwise_matrix() {
        return Err(KernelError::InvalidInput(
            "candidates payload pairwise_jaccard must be upper-triangular n*(n-1)/2".to_owned(),
        ));
    }
    if !payload.has_finite_floats() {
        return Err(KernelError::InvalidInput(
            "candidates payload floats must be finite".to_owned(),
        ));
    }
    let candidates_json = serde_json::to_string(payload)?;
    if candidates_json.len() > MAX_CANDIDATES_JSON_BYTES {
        return Err(KernelError::InvalidInput(format!(
            "candidates payload exceeds {MAX_CANDIDATES_JSON_BYTES} serialized bytes"
        )));
    }
    let mut candidate_ids: BTreeSet<&str> = BTreeSet::new();
    for cand in &payload.candidates {
        if !candidate_ids.insert(cand.id.as_str()) {
            return Err(KernelError::InvalidInput(format!(
                "duplicate candidate id '{}'",
                cand.id
            )));
        }
    }
    if let Some(trigger) = payload.trigger_candidate_id.as_deref()
        && !candidate_ids.contains(trigger)
    {
        return Err(KernelError::InvalidInput(format!(
            "trigger candidate id '{trigger}' is not a payload candidate"
        )));
    }
    let mut emitted: BTreeSet<&str> = BTreeSet::new();
    for id in &req.emitted_ids {
        if !candidate_ids.contains(id.as_str()) {
            return Err(KernelError::InvalidInput(format!(
                "emitted id '{id}' is not a payload candidate"
            )));
        }
        if !emitted.insert(id.as_str()) {
            return Err(KernelError::InvalidInput(format!(
                "duplicate emitted id '{id}'"
            )));
        }
    }
    if req.gate_fired == req.emitted_ids.is_empty() {
        return Err(KernelError::InvalidInput(
            "gate_fired must equal !emitted_ids.is_empty()".to_owned(),
        ));
    }
    if !req.gate_fired && req.injected_tokens.0 != 0 {
        return Err(KernelError::InvalidInput(
            "a silent Gate must report zero injected tokens".to_owned(),
        ));
    }
    if req.rendered_pin_ids.len() > MAX_RENDERED_PINS {
        return Err(KernelError::InvalidInput(format!(
            "rendered pins exceed {MAX_RENDERED_PINS} IDs"
        )));
    }
    if req.referenced_source_ids.len() > MAX_REFERENCED_SOURCE_IDS {
        return Err(KernelError::InvalidInput(format!(
            "referenced source IDs exceed {MAX_REFERENCED_SOURCE_IDS}"
        )));
    }
    if let Some(bad) = req
        .referenced_source_ids
        .iter()
        .find(|s| !s.starts_with("ev_") && !s.starts_with("it_"))
    {
        return Err(KernelError::InvalidInput(format!(
            "referenced source id '{bad}' must be an Event or Item id"
        )));
    }
    if let Some(ref update) = req.zone1_update {
        if req.ctx.session_id().is_none() {
            return Err(KernelError::InvalidInput(
                "zone1_update requires a bound session".to_owned(),
            ));
        }
        if update.zone1_hash != req.zone1_hash {
            return Err(KernelError::InvalidInput(
                "zone1_update.zone1_hash must equal zone1_hash".to_owned(),
            ));
        }
        validate_zone1_update_bounds(update)?;
    }
    Ok((cursor_json, candidates_json))
}

fn conflict(what: &str, id: &str) -> KernelError {
    KernelError::Conflict(format!(
        "{what} '{id}' is no longer visible; re-plan from fresh reads"
    ))
}

/// Every rendered Pin must still be visible, active, and `pinned = 1`.
fn revalidate_pins<'a>(
    vis: &mut WriterVisibility<'_>,
    pins: impl Iterator<Item = &'a ItemId>,
) -> Result<(), KernelError> {
    for pin in pins {
        if !vis.item(pin.as_str())?.is_some_and(|it| it.pinned) {
            return Err(conflict("rendered pin", pin.as_str()));
        }
    }
    Ok(())
}

/// Full writer-side revalidation of one Gate turn's candidate universe, Pins, and source pointers.
fn revalidate_recall(
    vis: &mut WriterVisibility<'_>,
    req: &CommitRecallRequest,
) -> Result<(), KernelError> {
    let excluded_session: Option<&SessionId> = if req.exclude_caller_session_events {
        req.ctx.session_id()
    } else {
        None
    };
    for cand in &req.candidates_payload.candidates {
        let visible = match cand.source {
            HitSource::Item => vis
                .item(&cand.id)?
                .is_some_and(|it| !(req.exclude_pinned_items && it.pinned)),
            HitSource::Event => vis.event_outside_session(&cand.id, excluded_session)?,
        };
        if !visible {
            return Err(conflict("recall candidate", &cand.id));
        }
    }
    let update_pins = req.zone1_update.iter().flat_map(|u| u.pinned_ids.iter());
    revalidate_pins(vis, req.rendered_pin_ids.iter().chain(update_pins))?;
    for src in &req.referenced_source_ids {
        let visible = if src.starts_with("ev_") {
            vis.event_outside_session(src, excluded_session)?
        } else {
            vis.item(src)?.is_some()
        };
        if !visible {
            return Err(conflict("referenced source", src));
        }
    }
    Ok(())
}

fn zone1_write_update(
    ctx: &RequestContext,
    session_id: &SessionId,
    resolved: &[(ScopeId, usize)],
    update: &Zone1CommitUpdate,
) -> Result<Zone1WriteUpdate, KernelError> {
    let primary_scope = resolved
        .first()
        .map(|(s, _)| s.clone())
        .unwrap_or_else(|| ctx.binding().primary.clone());
    let pins_json = serde_json::to_string(
        &update
            .pinned_ids
            .iter()
            .map(ItemId::as_str)
            .collect::<Vec<_>>(),
    )?;
    Ok(Zone1WriteUpdate {
        session_id: session_id.clone(),
        primary_scope,
        author_id: ctx.author_id().as_str().to_owned(),
        zone1_hash: update.zone1_hash.clone(),
        pins_json,
        scope_chain_hash: update.scope_chain_hash.clone(),
        expected_prev_compiled_at: update.expected_prev_compiled_at.map(|e| e.0),
        now_ms: update.compiled_at,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::*;
    use rusqlite::{Transaction, TransactionBehavior};

    use super::*;
    use crate::os_adapters::{OsClock, OsEntropy, OsWorkspaceFs};
    use crate::sandbox::ItemTemporalFilter;
    use crate::types::{
        AuthorId, ChannelName, GateCandidatesPayload, KernelConfig, TokenCount,
        TraceCandidateSummary,
    };

    type OsKernel = Kernel<OsClock, OsWorkspaceFs, OsEntropy>;

    fn open_kernel(dir: &tempfile::TempDir, busy_timeout_ms: u32) -> OsKernel {
        let mut config = KernelConfig::for_db(dir.path().join("store.db"));
        config.busy_timeout_ms = busy_timeout_ms;
        Kernel::open(config, OsClock::new(), OsWorkspaceFs, OsEntropy).unwrap()
    }

    // ------------------------------------------------------------------------
    // `RT-36` differential: writer-side verdict == read-handle view membership.
    // ------------------------------------------------------------------------

    const SCOPES: [(&str, Option<&str>); 4] = [
        ("s:root", None),
        ("s:mid", Some("s:root")),
        ("s:leaf", Some("s:mid")),
        ("s:side", Some("s:root")),
    ];
    const TRUST: [&str; 3] = ["trusted", "provisional", "tainted"];
    const STATUS: [&str; 3] = ["active", "quarantined", "retired"];
    const SESSIONS: [Option<&str>; 3] = [None, Some("sess_a"), Some("sess_b")];

    /// Scope chains exercised per store, including equal depths and secondary roots.
    fn chains() -> Vec<Vec<(ScopeId, usize)>> {
        let c = |pairs: &[(&str, usize)]| {
            pairs
                .iter()
                .map(|(s, d)| (ScopeId::parse(*s).unwrap(), *d))
                .collect::<Vec<_>>()
        };
        vec![
            c(&[("s:leaf", 0), ("s:mid", 1), ("s:root", 2)]),
            c(&[("s:mid", 0), ("s:root", 1)]),
            c(&[("s:side", 0), ("s:root", 1)]),
            c(&[("s:root", 0)]),
            c(&[("s:leaf", 0), ("s:side", 1), ("s:root", 2)]),
            c(&[("s:leaf", 0), ("s:mid", 0), ("s:root", 1)]),
            c(&[("s:root", 0), ("s:leaf", 1)]),
        ]
    }

    #[derive(Clone, Debug)]
    struct EventSpec {
        scope: usize,
        trust: usize,
        session: usize,
        tombstoned: bool,
    }

    #[derive(Clone, Debug)]
    struct ItemSpec {
        scope: usize,
        trust: usize,
        status: usize,
        pinned: bool,
        /// `(earlier item selector, true = supersedes / false = corrects)`.
        link: Option<(usize, bool)>,
        tombstoned: bool,
        /// Bi-Temporal `valid_to` around [`VALIDITY_NOW`] (`STO-11`): before, at, or after it.
        valid_to: Option<i64>,
    }

    /// The `now_ms` both sides of the parity check use for the default current-truth filter.
    const VALIDITY_NOW: i64 = 100;

    fn event_spec() -> impl Strategy<Value = EventSpec> {
        (
            0..4usize,
            0..3usize,
            0..3usize,
            proptest::bool::weighted(0.2),
        )
            .prop_map(|(scope, trust, session, tombstoned)| EventSpec {
                scope,
                trust,
                session,
                tombstoned,
            })
    }

    fn item_spec() -> impl Strategy<Value = ItemSpec> {
        (
            0..4usize,
            0..3usize,
            prop_oneof![4 => Just(0usize), 1 => Just(1usize), 1 => Just(2usize)],
            any::<bool>(),
            proptest::option::weighted(0.5, (0..64usize, any::<bool>())),
            proptest::bool::weighted(0.2),
            proptest::option::weighted(0.3, prop_oneof![Just(50i64), Just(100), Just(150)]),
        )
            .prop_map(
                |(scope, trust, status, pinned, link, tombstoned, valid_to)| ItemSpec {
                    scope,
                    trust,
                    status,
                    pinned,
                    link,
                    tombstoned,
                    valid_to,
                },
            )
    }

    fn seed_store(conn: &Connection, events: &[EventSpec], items: &[ItemSpec]) -> Vec<String> {
        for (id, parent) in SCOPES {
            conn.execute(
                "INSERT INTO scopes(id, parent_id, ephemeral, protected, created_at)
                 VALUES (?1, ?2, 0, 0, 1)",
                params![id, parent],
            )
            .unwrap();
        }
        let mut ids = Vec::new();
        for (i, ev) in events.iter().enumerate() {
            let id = format!("ev_{i:026}");
            conn.execute(
                "INSERT INTO events(id, scope_id, lamport_ts, root_id, author_id, session_id, channel,
                                    trust_tier, kind, title, event_time, ingested_at)
                 VALUES (?1, ?2, ?3, ?1, 'alice:human', ?4, 'cli', ?5, 'turn', 'title', 1, 1)",
                params![
                    id,
                    SCOPES[ev.scope].0,
                    i64::try_from(i).unwrap() + 1,
                    SESSIONS[ev.session],
                    TRUST[ev.trust]
                ],
            )
            .unwrap();
            if ev.tombstoned {
                conn.execute(
                    "INSERT INTO tombstones(target_id, deleted_at, reason) VALUES (?1, 1, 'x')",
                    params![id],
                )
                .unwrap();
            }
            ids.push(id);
        }
        for (i, it) in items.iter().enumerate() {
            let id = format!("it_{i:026}");
            let (supersedes, corrects) = match it.link {
                Some((sel, sup)) if i > 0 => {
                    let target = Some(format!("it_{:026}", sel % i));
                    if sup { (target, None) } else { (None, target) }
                }
                _ => (None, None),
            };
            conn.execute(
                "INSERT INTO items(id, scope_id, kind, pinned, status, trust_tier, root_id, title,
                                   body, supersedes_id, corrects_id, updated_at, valid_to)
                 VALUES (?1, ?2, 'rule', ?3, ?4, ?5, ?1, 'title', 'body', ?6, ?7, 1, ?8)",
                params![
                    id,
                    SCOPES[it.scope].0,
                    i64::from(it.pinned),
                    STATUS[it.status],
                    TRUST[it.trust],
                    supersedes,
                    corrects,
                    it.valid_to
                ],
            )
            .unwrap();
            if it.tombstoned {
                conn.execute(
                    "INSERT INTO tombstones(target_id, deleted_at, reason) VALUES (?1, 1, 'x')",
                    params![id],
                )
                .unwrap();
            }
            ids.push(id);
        }
        ids
    }

    type Verdicts = (BTreeMap<String, Option<String>>, BTreeMap<String, bool>);

    fn read_side(kernel: &OsKernel, chain: &[(ScopeId, usize)]) -> Verdicts {
        let handle = SandboxedReadHandle::open(
            &kernel.config().db_path,
            chain,
            ItemTemporalFilter::Current {
                now_ms: EpochMs(VALIDITY_NOW),
            },
            1_000,
            &OsEntropy,
        )
        .unwrap();
        let mut events = BTreeMap::new();
        let mut stmt = handle
            .prepare_trusted(TrustedSql("SELECT id, session_id FROM scoped_events"))
            .unwrap();
        for row in stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get(1)?)))
            .unwrap()
        {
            let (id, sid) = row.unwrap();
            events.insert(id, sid);
        }
        let mut items = BTreeMap::new();
        let mut stmt = handle
            .prepare_trusted(TrustedSql("SELECT id, pinned FROM scoped_items"))
            .unwrap();
        for row in stmt
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0))
            })
            .unwrap()
        {
            let (id, pinned) = row.unwrap();
            items.insert(id, pinned);
        }
        (events, items)
    }

    fn writer_side(tx: &Transaction<'_>, chain: &[(ScopeId, usize)], ids: &[String]) -> Verdicts {
        let mut vis = WriterVisibility::bind(tx, chain, EpochMs(VALIDITY_NOW)).unwrap();
        let mut events = BTreeMap::new();
        let mut items = BTreeMap::new();
        for id in ids {
            if let Some(ev) = vis.event(id).unwrap() {
                events.insert(id.clone(), ev.session_id);
            }
            if let Some(it) = vis.item(id).unwrap() {
                items.insert(id.clone(), it.pinned);
            }
        }
        vis.release().unwrap();
        (events, items)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        #[test]
        fn writer_visibility_matches_scoped_views_on_random_stores(
            events in proptest::collection::vec(event_spec(), 0..14),
            items in proptest::collection::vec(item_spec(), 0..18),
        ) {
            let dir = tempfile::TempDir::new().unwrap();
            let kernel = open_kernel(&dir, 1_000);
            let ids = {
                let conn = kernel.lock_writer().unwrap();
                seed_store(&conn, &events, &items)
            };
            for chain in chains() {
                let expected = read_side(&kernel, &chain);
                let mut conn = kernel.lock_writer().unwrap();
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();
                let actual = writer_side(&tx, &chain, &ids);
                drop(tx);
                prop_assert_eq!(&actual, &expected, "chain {:?}", chain);
            }
        }
    }

    // ------------------------------------------------------------------------
    // RT-36: busy_timeout RAII restore on every commit exit path.
    // ------------------------------------------------------------------------

    fn writer_busy_timeout(kernel: &OsKernel) -> u32 {
        let conn = kernel.lock_writer().unwrap();
        conn.query_row("PRAGMA busy_timeout", [], |r| r.get(0))
            .unwrap()
    }

    fn ctx(scope: &str) -> RequestContext {
        RequestContext::new(
            Some(SessionId::parse("sess_busy").unwrap()),
            AuthorId::parse("alice:human").unwrap(),
            ChannelName::parse("cli").unwrap(),
            ScopeChainRequest::single(ScopeId::parse(scope).unwrap()),
            None,
        )
    }

    fn silent_request(scope: &str, candidates: Vec<TraceCandidateSummary>) -> CommitRecallRequest {
        let n = candidates.len();
        CommitRecallRequest {
            ctx: ctx(scope),
            scope_chain: ScopeChainRequest::single(ScopeId::parse(scope).unwrap()),
            zone1_update: None,
            rendered_pin_ids: Vec::new(),
            zone1_hash: Sha256Hex::from_digest([7u8; 32]),
            candidates_payload: GateCandidatesPayload {
                candidates,
                pairwise_jaccard: vec![0.0; GateCandidatesPayload::expected_pair_count(n)],
                card_overhead_tokens: 0,
                card_overhead_bytes: None,
                decision_reason: None,
                trigger_candidate_id: None,
                zone1_recompiled: None,
                zone1_critical_invalidation: None,
                erasure_affected: false,
            },
            emitted_ids: Vec::new(),
            referenced_source_ids: Vec::new(),
            exclude_caller_session_events: true,
            exclude_pinned_items: true,
            gate_fired: false,
            injected_tokens: TokenCount(0),
            turn_id: None,
            turn_cursor: None,
            start_us: 0,
        }
    }

    fn missing_candidate() -> TraceCandidateSummary {
        TraceCandidateSummary {
            id: "it_00000000000000000000000000".to_owned(),
            source: HitSource::Item,
            score: 1.0,
            raw_bm25: -1.0,
            bm25_norm: 0.2,
            entity_boost: 0.0,
            scope_bonus: 0.0,
            kind_bonus: 0.0,
            trust_mult: 1.0,
            anchor_mult: 1.0,
            scope_depth: 0,
            anchor_status: None,
            has_exact_entity_hit: false,
            token_cost: 1,
            byte_cost: Some(4),
            root_id: "it_00000000000000000000000000".to_owned(),
            citation_tokens: Vec::new(),
            pinned: false,
        }
    }

    #[test]
    fn commit_busy_timeout_is_restored_on_every_exit_path() {
        let dir = tempfile::TempDir::new().unwrap();
        let kernel = open_kernel(&dir, 2_000);
        kernel
            .ensure_scope(crate::types::EnsureScopeRequest {
                id: ScopeId::parse("repo:busy").unwrap(),
                parent_id: None,
                ephemeral: false,
                protected: false,
            })
            .unwrap();
        assert_eq!(writer_busy_timeout(&kernel), 2_000);

        // Ok.
        kernel
            .commit_recall(silent_request("repo:busy", Vec::new()))
            .unwrap();
        assert_eq!(writer_busy_timeout(&kernel), 2_000);

        // Conflict.
        let err = kernel
            .commit_recall(silent_request("repo:busy", vec![missing_candidate()]))
            .unwrap_err();
        assert!(matches!(err, KernelError::Conflict(_)), "{err:?}");
        assert_eq!(writer_busy_timeout(&kernel), 2_000);

        // Storage (failed ledger write).
        let side = Connection::open(&kernel.config().db_path).unwrap();
        side.execute_batch(
            "CREATE TRIGGER fail_ledger BEFORE INSERT ON session_turns
             BEGIN SELECT RAISE(ABORT, 'injected_ledger_failure'); END;",
        )
        .unwrap();
        let err = kernel
            .commit_recall(silent_request("repo:busy", Vec::new()))
            .unwrap_err();
        assert!(matches!(err, KernelError::Storage(_)), "{err:?}");
        assert_eq!(writer_busy_timeout(&kernel), 2_000);
        side.execute_batch("DROP TRIGGER fail_ledger;").unwrap();

        // Busy (fast, well under the configured 2 s).
        let mut holder = Connection::open(&kernel.config().db_path).unwrap();
        let lock = holder
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let started = std::time::Instant::now();
        let err = kernel
            .commit_recall(silent_request("repo:busy", Vec::new()))
            .unwrap_err();
        assert!(matches!(err, KernelError::Busy(_)), "{err:?}");
        assert!(started.elapsed() < std::time::Duration::from_millis(500));
        let err = kernel
            .commit_zone1(CommitZone1Request {
                ctx: ctx("repo:busy"),
                scope_chain: ScopeChainRequest::single(ScopeId::parse("repo:busy").unwrap()),
                update: Zone1CommitUpdate {
                    zone1_hash: Sha256Hex::from_digest([1u8; 32]),
                    pinned_ids: Vec::new(),
                    scope_chain_hash: Sha256Hex::from_digest([2u8; 32]),
                    compiled_at: EpochMs(1),
                    expected_prev_compiled_at: None,
                },
            })
            .unwrap_err();
        assert!(matches!(err, KernelError::Busy(_)), "{err:?}");
        drop(lock);
        assert_eq!(writer_busy_timeout(&kernel), 2_000);

        // Input validation never touches the writer.
        let mut bad = silent_request("repo:busy", Vec::new());
        bad.gate_fired = true;
        assert!(matches!(
            kernel.commit_recall(bad),
            Err(KernelError::InvalidInput(_))
        ));
        assert_eq!(writer_busy_timeout(&kernel), 2_000);
    }

    #[test]
    fn commit_keeps_configured_busy_timeout_below_commit_budget() {
        let dir = tempfile::TempDir::new().unwrap();
        let kernel = open_kernel(&dir, 10);
        kernel
            .ensure_scope(crate::types::EnsureScopeRequest {
                id: ScopeId::parse("repo:busy").unwrap(),
                parent_id: None,
                ephemeral: false,
                protected: false,
            })
            .unwrap();
        kernel
            .commit_recall(silent_request("repo:busy", Vec::new()))
            .unwrap();
        assert_eq!(writer_busy_timeout(&kernel), 10);
    }
}
