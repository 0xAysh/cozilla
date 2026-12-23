//! Curated L0/L1 Item writes, near-duplicate check, blast-radius governance, approval, and quarantine (`TNT-03`..`TNT-07`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Map, Value};

use crate::anchors::{ValidatedAnchor, validate_anchor_inputs};
use crate::change_log;
use crate::diff::row_to_item_record;
use crate::error::KernelError;
use crate::ingest::{AuditEvent, append_audit_event_in_tx};
use crate::sandbox::{ItemTemporalFilter, SandboxedReadHandle, TrustedSql};
use crate::sanitize::{EchoStripper, ensure_meta_depth, redact_secrets_json, redact_secrets_str};
use crate::scopes::validate_scope_in_binding;
use crate::seams::{Clock, Entropy};
use crate::sessions::is_session_tainted_in_tx;
use crate::tokenizer::{extract_query_tokens, fts5_escape_term};
use crate::traces::{NewTrace, insert_trace, purge_expired_traces};
use crate::types::{
    AnchorId, ChangeOp, ChangeTargetKind, EpochMs, HumanApproval, InboxRequest, ItemId, ItemRecord,
    ItemStatus, KernelConfig, QuarantineReport, SaveItemReceipt, SaveItemRequest, SaveKindClass,
    SaveTracePayload, ScopeId, SimilarItemHit, TraceOpKind, TrustTier, UnboundSessionPolicy,
};

const MAX_LINEAGE_DEPTH: usize = 64;
const MAX_QUARANTINE_BFS_DEPTH: usize = 8;
const ITEM_TITLE_MAX_BYTES: usize = 4 * 1024;
const ITEM_BODY_MAX_BYTES: usize = 256 * 1024;
const ITEM_TAGS_MAX_BYTES: usize = 8 * 1024;
const ITEM_META_MAX_BYTES: usize = 64 * 1024;
const ITEM_ROOT_ID_MAX_BYTES: usize = 512;
const ITEM_MAX_SOURCE_IDS: usize = 128;
const SOURCE_ID_MAX_BYTES: usize = 512;
const SOURCE_IDS_JSON_MAX_BYTES: usize = 64 * 1024;

const RESERVED_ITEM_META_KEYS: &[&str] = &[
    "pending_approval",
    "requested_pinned",
    "quarantine_reason",
    "quarantine_cause",
    "review_cause",
    "relies_on",
    "derived_from",
];

/// Internal runtime context for `save_item` (eliminates parameter clumps).
pub(crate) struct SaveItemContext<'a> {
    pub db_path: &'a Path,
    pub config: &'a KernelConfig,
    pub echo: &'a EchoStripper,
    pub clock: &'a dyn Clock,
    pub entropy: &'a dyn Entropy,
    pub start_us: u64,
}

/// Execute `Kernel::save_item` (`TNT-03`..`TNT-06`) and commit its `op_kind = "save"` trace atomically.
pub(crate) fn save_item(
    writer: &mut Connection,
    env: SaveItemContext<'_>,
    req: &SaveItemRequest,
    review_only: bool,
) -> Result<SaveItemReceipt, KernelError> {
    let prepared = prepare_item(writer, &env, req, review_only)?;
    let now_ms = env.clock.now_ms();
    let tx = writer.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let receipt = save_item_in_tx(&tx, &env, req, prepared, now_ms)?;
    tx.commit()?;
    purge_expired_traces(writer, env.config.trace_retention_days, now_ms)?;
    Ok(receipt)
}

/// Save a proposal once per `(scope_id, meta.dedup_key)` inside `BEGIN IMMEDIATE`.
///
/// Returns `Ok(None)` without writing any row or trace when any non-tainted row in the target
/// Scope already stores the same `meta.dedup_key`, regardless of status or tombstone state.
pub(crate) fn save_proposal_once(
    writer: &mut Connection,
    env: SaveItemContext<'_>,
    req: &SaveItemRequest,
    review_only: bool,
) -> Result<Option<SaveItemReceipt>, KernelError> {
    let prepared = prepare_item(writer, &env, req, review_only)?;
    let dedup_key = prepared
        .meta
        .get("dedup_key")
        .and_then(Value::as_str)
        .filter(|key| !key.trim().is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            KernelError::InvalidInput(
                "proposal meta.dedup_key must be a non-empty string".to_owned(),
            )
        })?;
    let now_ms = env.clock.now_ms();
    let tx = writer.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if proposal_dedup_exists(&tx, &req.scope, &dedup_key)? {
        return Ok(None);
    }
    let receipt = save_item_in_tx(&tx, &env, req, prepared, now_ms)?;
    tx.commit()?;
    purge_expired_traces(writer, env.config.trace_retention_days, now_ms)?;
    Ok(Some(receipt))
}

fn proposal_dedup_exists(
    conn: &Connection,
    scope_id: &ScopeId,
    dedup_key: &str,
) -> Result<bool, KernelError> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1
             FROM items
             WHERE scope_id = ?1
               AND trust_tier != 'tainted'
               AND json_extract(meta_json, '$.dedup_key') = ?2
             LIMIT 1",
            params![scope_id.as_str(), dedup_key],
            |r| r.get(0),
        )
        .optional()?;
    Ok(exists.is_some())
}

pub(crate) struct PreparedItem<'a> {
    review_only: bool,
    title: String,
    body: String,
    tags: String,
    meta: Value,
    source_ids_json: String,
    anchors: Vec<ValidatedAnchor<'a>>,
    scope_depth: usize,
    target_visible_info: Option<(TrustTier, usize)>,
    similar_active: Vec<SimilarItemHit>,
    dependent_item_ids: Vec<ItemId>,
}

pub(crate) fn prepare_item<'a>(
    conn: &Connection,
    env: &SaveItemContext<'_>,
    req: &'a SaveItemRequest,
    review_only: bool,
) -> Result<PreparedItem<'a>, KernelError> {
    if review_only && req.approval.is_some() {
        return Err(KernelError::PrivilegeViolation(
            "an Item proposal cannot include approval".to_owned(),
        ));
    }
    let SaveItemContext {
        db_path,
        config,
        echo,
        clock,
        entropy,
        ..
    } = *env;
    // 1. Validate kind, size caps (M2 / P7), & binding.
    crate::types::validate_kind(&req.kind)?;
    if req.title.len() > ITEM_TITLE_MAX_BYTES {
        return Err(KernelError::PayloadTooLarge(format!(
            "item title exceeds {ITEM_TITLE_MAX_BYTES} bytes"
        )));
    }
    if req.body.len() > ITEM_BODY_MAX_BYTES {
        return Err(KernelError::PayloadTooLarge(format!(
            "item body exceeds {ITEM_BODY_MAX_BYTES} bytes"
        )));
    }
    if req.tags.len() > ITEM_TAGS_MAX_BYTES {
        return Err(KernelError::PayloadTooLarge(format!(
            "item tags exceed {ITEM_TAGS_MAX_BYTES} bytes"
        )));
    }
    if let Some(ref rid) = req.root_id {
        if rid.trim().is_empty() {
            return Err(KernelError::InvalidInput(
                "item root_id must not be empty when supplied".to_owned(),
            ));
        }
        if rid.len() > ITEM_ROOT_ID_MAX_BYTES {
            return Err(KernelError::PayloadTooLarge(format!(
                "item root_id exceeds {ITEM_ROOT_ID_MAX_BYTES} bytes"
            )));
        }
    }
    if req.source_ids.len() > ITEM_MAX_SOURCE_IDS {
        return Err(KernelError::PayloadTooLarge(format!(
            "item source_ids exceeds {ITEM_MAX_SOURCE_IDS} entries"
        )));
    }
    if req
        .source_ids
        .iter()
        .any(|id| id.len() > SOURCE_ID_MAX_BYTES)
    {
        return Err(KernelError::PayloadTooLarge(format!(
            "item source ID exceeds {SOURCE_ID_MAX_BYTES} bytes"
        )));
    }
    let source_ids_json = serde_json::to_string(&req.source_ids)?;
    if source_ids_json.len() > SOURCE_IDS_JSON_MAX_BYTES {
        return Err(KernelError::PayloadTooLarge(format!(
            "item source_ids JSON exceeds {SOURCE_IDS_JSON_MAX_BYTES} bytes"
        )));
    }
    if req.supersedes_id.is_some() && req.corrects_id.is_some() {
        return Err(KernelError::InvalidInput(
            "cannot set both supersedes_id and corrects_id".to_owned(),
        ));
    }
    validate_validity_window(req.valid_from, req.valid_to)?;
    if !req.meta.is_object() {
        return Err(KernelError::InvalidInput(
            "item meta must be a JSON object".to_owned(),
        ));
    }
    // Reject only what serde_json could not read back (`CON-13`); runs before any recursive pass.
    ensure_meta_depth(&req.meta, "item meta")?;
    let validated_anchors = validate_anchor_inputs(&req.anchors)?;

    // Validate target scope is inside caller's Scope Binding (CON-08 / RT-25).
    let bound_chain = validate_scope_in_binding(conn, &req.scope, req.ctx.binding())?;
    let new_scope_depth = bound_chain
        .iter()
        .find(|(id, _)| id == &req.scope)
        .map(|(_, d)| *d)
        .unwrap_or(usize::MAX);

    // 2. Sanitize title, body, tags, meta (ING-02 + ING-03) and strip kernel-reserved meta keys (TNT-05).
    let (clean_title, _) = redact_secrets_str(&echo.strip_str(&req.title))?;
    let (clean_body, _) = redact_secrets_str(&echo.strip_str(&req.body))?;
    let (clean_tags, _) = redact_secrets_str(&echo.strip_str(&req.tags))?;
    let (mut clean_meta, _) = redact_secrets_json(&echo.strip_json(&req.meta))?;
    if let Some(map) = clean_meta.as_object_mut() {
        for key in RESERVED_ITEM_META_KEYS {
            map.remove(*key);
        }
        map.insert(
            "author_id".to_owned(),
            Value::String(req.ctx.author_id().to_string()),
        );
    }

    if clean_title.trim().is_empty() {
        return Err(KernelError::InvalidInput(
            "item title must not be empty after sanitization".to_owned(),
        ));
    }

    // 3. Read-only pre-checks on SandboxedReadHandle:
    //    - Validate supersedes_id / corrects_id target visibility within caller Scope Binding (STO-08)
    //    - similar_active (TNT-04)
    //    - visibility-filtered corrects_id dependents (TNT-06)
    let read_handle = SandboxedReadHandle::open(
        db_path,
        &bound_chain,
        ItemTemporalFilter::Current {
            now_ms: clock.now_ms(),
        },
        config.busy_timeout_ms,
        entropy,
    )?;
    let lineage_target = req.supersedes_id.as_ref().or(req.corrects_id.as_ref());
    let target_visible_info: Option<(TrustTier, usize)> = if let Some(target_id) = lineage_target {
        let row: Option<(String, i64)> = read_handle
            .prepare_trusted(TrustedSql(
                "SELECT trust_tier, scope_depth FROM scoped_items WHERE id = ?1",
            ))?
            .query_row(params![target_id.as_str()], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })
            .optional()?;
        let Some((trust_str, depth_i)) = row else {
            return Err(KernelError::ItemNotFound(target_id.to_string()));
        };
        Some((
            TrustTier::parse_db(&trust_str)?,
            usize::try_from(depth_i.max(0)).unwrap_or(0),
        ))
    } else {
        None
    };

    let exclude_id = lineage_target.map(ItemId::as_str);
    let similar_active = find_similar_active(&read_handle, &clean_title, &clean_tags, exclude_id)?;

    let dependent_item_ids = if let Some(ref bad_id) = req.corrects_id {
        find_visible_dependents(&read_handle, bad_id)?
    } else {
        Vec::new()
    };
    drop(read_handle);

    Ok(PreparedItem {
        review_only,
        title: clean_title,
        body: clean_body,
        tags: clean_tags,
        meta: clean_meta,
        source_ids_json,
        anchors: validated_anchors,
        scope_depth: new_scope_depth,
        target_visible_info,
        similar_active,
        dependent_item_ids,
    })
}

pub(crate) fn save_item_in_tx(
    tx: &Transaction<'_>,
    env: &SaveItemContext<'_>,
    req: &SaveItemRequest,
    prepared: PreparedItem<'_>,
    now_ms: EpochMs,
) -> Result<SaveItemReceipt, KernelError> {
    let SaveItemContext {
        config,
        clock,
        entropy,
        start_us,
        ..
    } = *env;
    let PreparedItem {
        review_only,
        title: clean_title,
        body: clean_body,
        tags: clean_tags,
        meta: mut clean_meta,
        source_ids_json,
        anchors: validated_anchors,
        scope_depth: new_scope_depth,
        target_visible_info,
        similar_active,
        dependent_item_ids,
    } = prepared;

    // Verify target scope exists and read its `protected` flag.
    let scope_protected: bool = tx
        .query_row(
            "SELECT protected FROM scopes WHERE id = ?1",
            params![req.scope.as_str()],
            |r| Ok(r.get::<_, i64>(0)? != 0),
        )
        .optional()?
        .ok_or_else(|| KernelError::ScopeNotFound(req.scope.to_string()))?;

    // Verify lineage chain has no cycles (TNT-03).
    if let Some(target_id) = req.supersedes_id.as_ref().or(req.corrects_id.as_ref()) {
        check_lineage_acyclic(tx, target_id)?;
    }

    // Determine session taint status.
    let session_tainted: bool = if let Some(sid) = req.ctx.session_id() {
        is_session_tainted_in_tx(tx, sid)?
    } else {
        false
    };

    let channel_tier = config
        .channel_trust
        .classify(req.ctx.channel(), req.ctx.author_id());

    // Governance decision (TNT-05).
    let mut quarantined_by_taint = false;
    let mut requires_human_approval = review_only;

    let (trust_tier, status, pinned) = if req.approval.is_some() {
        // Explicit HumanApproval overrides Case A/B.
        (TrustTier::Trusted, ItemStatus::Active, req.pinned)
    } else if session_tainted || channel_tier == TrustTier::Tainted {
        // Case A: Tainted session or channel -> Quarantine + Tainted (always set requested_pinned = req.pinned, H3).
        quarantined_by_taint = true;
        if let Some(map) = clean_meta.as_object_mut() {
            map.insert(
                "quarantine_reason".to_owned(),
                Value::String("session_taint".to_owned()),
            );
        }
        (TrustTier::Tainted, ItemStatus::Quarantined, false)
    } else if req.ctx.session_id().is_none()
        && config.unbound_session_policy == UnboundSessionPolicy::Quarantine
    {
        // Unbound session fails closed into Case B Quarantine inbox (TNT-05).
        requires_human_approval = true;
        if let Some(map) = clean_meta.as_object_mut() {
            map.insert(
                "quarantine_reason".to_owned(),
                Value::String("unbound_session".to_owned()),
            );
        }
        (TrustTier::Provisional, ItemStatus::Quarantined, false)
    } else if review_only || req.pinned || scope_protected {
        // Case B: explicit proposal, Pin or protected Scope -> non-blocking Quarantine.
        requires_human_approval = true;
        (TrustTier::Provisional, ItemStatus::Quarantined, false)
    } else {
        // Case C: Clean session & permitted ordinary write -> zero approval friction.
        (channel_tier, ItemStatus::Active, false)
    };

    if status == ItemStatus::Quarantined
        && let Some(map) = clean_meta.as_object_mut()
    {
        map.insert("requested_pinned".to_owned(), Value::Bool(req.pinned));
        if requires_human_approval {
            map.insert("pending_approval".to_owned(), Value::Bool(true));
        }
    }

    // Store relies_on in meta_json if provided (TNT-06).
    if !req.relies_on.is_empty()
        && let Some(map) = clean_meta.as_object_mut()
    {
        let arr: Vec<Value> = req
            .relies_on
            .iter()
            .map(|id| Value::String(id.as_str().to_owned()))
            .collect();
        map.insert("relies_on".to_owned(), Value::Array(arr));
    }

    // Account for BOTH trust dominance AND scope-depth precedence (STO-08).
    let shadowing_blocked = match target_visible_info {
        Some((t_trust, t_depth)) => {
            status != ItemStatus::Active
                || trust_tier == TrustTier::Tainted
                || new_scope_depth > t_depth
                || (t_trust == TrustTier::Trusted && trust_tier != TrustTier::Trusted)
        }
        None => false,
    };

    let item_id = ItemId::generate(clock, entropy);
    let root_id = req
        .root_id
        .clone()
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| item_id.as_str().to_owned());

    let meta_json = serde_json::to_string(&clean_meta)?;
    if meta_json.len() > ITEM_META_MAX_BYTES {
        return Err(KernelError::PayloadTooLarge(format!(
            "item meta_json exceeds {ITEM_META_MAX_BYTES} bytes"
        )));
    }

    tx.execute(
        "INSERT INTO items(
           id, scope_id, kind, pinned, status, trust_tier, root_id, title, body, tags,
           supersedes_id, corrects_id, source_ids, meta_json, updated_at, valid_from, valid_to
         ) VALUES (
           ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17
         )",
        params![
            item_id.as_str(),
            req.scope.as_str(),
            req.kind,
            i64::from(pinned),
            status.as_str(),
            trust_tier.as_str(),
            root_id,
            clean_title,
            clean_body,
            clean_tags,
            req.supersedes_id.as_ref().map(ItemId::as_str),
            req.corrects_id.as_ref().map(ItemId::as_str),
            source_ids_json,
            meta_json,
            now_ms.0,
            req.valid_from.map(|t| t.0),
            req.valid_to.map(|t| t.0),
        ],
    )?;

    change_log::append(
        tx,
        ChangeTargetKind::Item,
        item_id.as_str(),
        req.scope.as_str(),
        ChangeOp::Upsert,
        now_ms,
    )?;

    // Optional initial anchors persisted atomically in the same BEGIN IMMEDIATE transaction (`RT-37`).
    for anchor in &validated_anchors {
        let anchor_id = AnchorId::generate(clock, entropy);
        tx.execute(
            "INSERT INTO anchors(id, item_id, verifier, ref_json, fingerprint, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                anchor_id.as_str(),
                item_id.as_str(),
                anchor.verifier,
                anchor.ref_json,
                anchor.fingerprint,
                now_ms.0
            ],
        )?;
    }

    // Atomically record `op_kind = "save"` telemetry inside the same BEGIN IMMEDIATE transaction (`TRC-01`).
    // Never copy free-form caller `kind` verbatim; classify into a closed set, and suppress quarantined IDs.
    let save_meta = serde_json::to_string(&SaveTracePayload {
        kind_class: SaveKindClass::classify(&req.kind),
        status,
        trust_tier,
        pinned,
        quarantined_by_taint,
        requires_human_approval,
        shadowing_blocked,
        similar_active_count: similar_active.len(),
    })?;
    let emitted: Vec<String> = if status == ItemStatus::Quarantined {
        Vec::new()
    } else {
        vec![item_id.as_str().to_owned()]
    };
    let elapsed_ms = clock.monotonic_us().saturating_sub(start_us) as f64 / 1000.0;
    insert_trace(
        tx,
        NewTrace {
            scope_id: &req.scope,
            channel: req.ctx.channel(),
            model_id: &config.default_model_id,
            op_kind: TraceOpKind::Save,
            latency_ms: elapsed_ms,
            zone1_hash: None,
            gate_fired: false,
            injected_tokens: 0,
            emitted_ids: &emitted,
            candidates_json: Some(save_meta),
        },
        clock,
        entropy,
    )?;

    Ok(SaveItemReceipt {
        item: ItemRecord {
            id: item_id,
            scope_id: req.scope.clone(),
            kind: req.kind.clone(),
            pinned,
            status,
            trust_tier,
            root_id,
            title: clean_title,
            body: clean_body,
            tags: clean_tags,
            supersedes_id: req.supersedes_id.clone(),
            corrects_id: req.corrects_id.clone(),
            source_ids: req.source_ids.clone(),
            meta: clean_meta,
            updated_at: now_ms,
            valid_from: req.valid_from,
            valid_to: req.valid_to,
        },
        similar_active,
        dependent_item_ids,
        quarantined_by_taint,
        requires_human_approval,
        shadowing_blocked,
    })
}

/// Bi-Temporal validity bounds (`STO-11`): non-negative epoch ms (like `event_time`), and
/// `valid_to > valid_from` when both are present (Rust-enforced; `ALTER TABLE ADD COLUMN` cannot
/// carry the cross-column `CHECK`).
fn validate_validity_window(
    valid_from: Option<EpochMs>,
    valid_to: Option<EpochMs>,
) -> Result<(), KernelError> {
    if [valid_from, valid_to]
        .into_iter()
        .flatten()
        .any(|t| t.0 < 0)
    {
        return Err(KernelError::InvalidInput(
            "item valid_from/valid_to must be >= 0".to_owned(),
        ));
    }
    if let (Some(from), Some(to)) = (valid_from, valid_to)
        && to <= from
    {
        return Err(KernelError::InvalidInput(
            "item valid_to must be > valid_from".to_owned(),
        ));
    }
    Ok(())
}

fn check_lineage_acyclic(conn: &Connection, start: &ItemId) -> Result<(), KernelError> {
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut cur = Some(start.as_str().to_owned());
    let mut depth = 0usize;
    while let Some(id) = cur {
        if !visited.insert(id.clone()) || depth >= MAX_LINEAGE_DEPTH {
            return Err(KernelError::LineageCycle(format!(
                "lineage cycle or max depth exceeded at '{id}'"
            )));
        }
        let next: Option<(Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT supersedes_id, corrects_id FROM items WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        cur = next.and_then(|(s, c)| s.or(c));
        depth += 1;
    }
    Ok(())
}

fn find_similar_active(
    handle: &SandboxedReadHandle,
    title: &str,
    tags: &str,
    exclude_id: Option<&str>,
) -> Result<Vec<SimilarItemHit>, KernelError> {
    let combined = format!("{title} {tags}");
    let qt = extract_query_tokens(&combined);
    let mut terms = Vec::new();
    for t in qt.raw_terms.iter().take(12) {
        if let Some(esc) = fts5_escape_term(t) {
            terms.push(esc);
        }
    }
    if terms.is_empty() {
        return Ok(Vec::new());
    }
    let match_expr = terms.join(" OR ");
    let mut stmt = handle.prepare_trusted(TrustedSql(
        "SELECT i.id, i.scope_id, i.kind, i.title
         FROM items_fts f
         JOIN scoped_items i ON i.id = f.id
         WHERE items_fts MATCH ?1
         ORDER BY bm25(items_fts, 0.0, 4.0, 3.0, 2.0) ASC, i.id ASC
         LIMIT 6",
    ))?;
    let rows = stmt.query_map(params![match_expr], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (id_raw, scope_raw, kind, title) = row?;
        if exclude_id == Some(id_raw.as_str()) {
            continue;
        }
        out.push(SimilarItemHit {
            item_id: ItemId::parse(id_raw)?,
            scope_id: ScopeId::parse(scope_raw)?,
            kind,
            title,
        });
        if out.len() >= 5 {
            break;
        }
    }
    Ok(out)
}

/// Visibility-filtered dependent discovery on `corrects_id` (`TNT-06`, `RT-28`).
fn find_visible_dependents(
    handle: &SandboxedReadHandle,
    bad_id: &ItemId,
) -> Result<Vec<ItemId>, KernelError> {
    let bad_meta: Option<(String, String)> = handle
        .prepare_trusted(TrustedSql(
            "SELECT root_id, source_ids FROM scoped_items WHERE id = ?1",
        ))?
        .query_row(params![bad_id.as_str()], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let Some((bad_root, bad_sources_raw)) = bad_meta else {
        return Ok(Vec::new());
    };
    let bad_sources: BTreeSet<String> = serde_json::from_str::<Vec<String>>(&bad_sources_raw)
        .unwrap_or_default()
        .into_iter()
        .collect();

    let mut stmt = handle.prepare_trusted(TrustedSql(
        "SELECT id, root_id, source_ids, meta_json FROM scoped_items WHERE id != ?1 ORDER BY id ASC",
    ))?;
    let rows = stmt.query_map(params![bad_id.as_str()], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
        ))
    })?;

    let mut deps = Vec::new();
    for row in rows {
        let (id_raw, root_id, src_json, meta_json) = row?;
        let mut matched = root_id == bad_root;

        if !matched && let Ok(meta_val) = serde_json::from_str::<Value>(&meta_json) {
            for key in ["relies_on", "derived_from"] {
                if let Some(arr) = meta_val.get(key).and_then(Value::as_array)
                    && arr.iter().any(|v| v.as_str() == Some(bad_id.as_str()))
                {
                    matched = true;
                    break;
                }
            }
        }

        if !matched
            && !bad_sources.is_empty()
            && let Ok(srcs) = serde_json::from_str::<Vec<String>>(&src_json)
            && srcs.iter().any(|s| bad_sources.contains(s))
        {
            matched = true;
        }

        if matched {
            deps.push(ItemId::parse(id_raw)?);
        }
    }
    Ok(deps)
}

/// List quarantined items for the non-blocking `mem inbox` workflow (`TNT-07`).
pub(crate) fn list_quarantined(
    conn: &Connection,
    req: &InboxRequest,
) -> Result<Vec<ItemRecord>, KernelError> {
    if req.include_tainted && req.approval.is_none() {
        return Err(KernelError::PrivilegeViolation(
            "listing tainted quarantined items requires explicit HumanApproval".to_owned(),
        ));
    }
    let limit = i64::try_from(if req.limit == 0 { 50 } else { req.limit }).unwrap_or(50);
    let include_tainted_i = i64::from(req.include_tainted);
    let scope_opt = req.scope_id.as_ref().map(ScopeId::as_str);

    let mut stmt = conn.prepare(
        "SELECT i.id, i.scope_id, i.kind, i.pinned, i.status, i.trust_tier, i.root_id,
                i.title, i.body, i.tags, i.supersedes_id, i.corrects_id, i.source_ids,
                i.meta_json, i.updated_at, i.valid_from, i.valid_to
         FROM items i
         LEFT JOIN tombstones t ON t.target_id = i.id
         WHERE i.status = 'quarantined'
           AND t.target_id IS NULL
           AND (?1 IS NULL OR i.scope_id = ?1)
           AND (?2 = 1 OR i.trust_tier != 'tainted')
         ORDER BY i.updated_at DESC, i.id ASC
         LIMIT ?3",
    )?;
    let rows = stmt.query_map(
        params![scope_opt, include_tainted_i, limit],
        row_to_item_record,
    )?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r??);
    }
    Ok(out)
}

/// Promote a quarantined item under `HumanApproval` (`TNT-07`).
pub(crate) fn approve_item(
    conn: &mut Connection,
    item_id: &ItemId,
    pin: bool,
    approval: &HumanApproval,
    clock: &dyn Clock,
    entropy: &dyn Entropy,
) -> Result<ItemRecord, KernelError> {
    let now_ms = clock.now_ms();
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

    let row = tx
        .query_row(
            "SELECT id, scope_id, kind, pinned, status, trust_tier, root_id,
                    title, body, tags, supersedes_id, corrects_id, source_ids,
                    meta_json, updated_at, valid_from, valid_to
             FROM items WHERE id = ?1",
            params![item_id.as_str()],
            row_to_item_record,
        )
        .optional()?;

    let Some(item_res) = row else {
        return Err(KernelError::ItemNotFound(item_id.to_string()));
    };
    let mut item = item_res?;

    // Require status == Quarantined AND not tombstoned (TNT-07 / OPEN-04).
    let is_tombstoned: bool = tx
        .query_row(
            "SELECT 1 FROM tombstones WHERE target_id = ?1",
            params![item_id.as_str()],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if is_tombstoned {
        return Err(KernelError::InvalidInput(format!(
            "cannot approve tombstoned item '{}'",
            item_id
        )));
    }
    if item.status != ItemStatus::Quarantined {
        return Err(KernelError::InvalidInput(format!(
            "item '{}' is not quarantined (status={:?})",
            item_id, item.status
        )));
    }

    let requested_pinned = item
        .meta
        .get("requested_pinned")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let final_pinned = pin || requested_pinned || item.pinned;

    if !item.meta.is_object() {
        item.meta = Value::Object(Map::new());
    }
    if let Some(map) = item.meta.as_object_mut() {
        map.remove("pending_approval");
        map.remove("quarantine_reason");
        map.remove("quarantine_cause");
        map.remove("review_cause");
        map.remove("requested_pinned");
    }
    let meta_json = serde_json::to_string(&item.meta)?;

    tx.execute(
        "UPDATE items
         SET status = 'active', trust_tier = 'trusted', pinned = ?2, meta_json = ?3, updated_at = ?4
         WHERE id = ?1",
        params![
            item.id.as_str(),
            i64::from(final_pinned),
            meta_json,
            now_ms.0
        ],
    )?;

    change_log::append(
        &tx,
        ChangeTargetKind::Item,
        item.id.as_str(),
        item.scope_id.as_str(),
        ChangeOp::Upsert,
        now_ms,
    )?;

    // Record audit Event (`kind = "item_approved"`, `TNT-07`).
    let audit_body = format!("Approved item {} ({})", item.id, approval.reason());
    let audit_meta = serde_json::json!({
        "item_id": item.id.as_str(),
        "pin": final_pinned,
        "reason": approval.reason(),
    })
    .to_string();
    append_audit_event_in_tx(
        &tx,
        AuditEvent {
            scope_id: item.scope_id.as_str(),
            author_id: approval.approver(),
            session_id: None,
            external_ref: None,
            kind: "item_approved",
            entities: item.id.as_str(),
            title: "item_approved",
            body: &audit_body,
            meta_json: &audit_meta,
        },
        now_ms,
        clock,
        entropy,
    )?;

    tx.commit()?;

    item.status = ItemStatus::Active;
    item.trust_tier = TrustTier::Trusted;
    item.pinned = final_pinned;
    item.updated_at = now_ms;
    Ok(item)
}

/// Quarantine an item and cascade to copies & relying dependents (`TNT-07`).
pub(crate) fn quarantine_item(
    conn: &mut Connection,
    item_id: &ItemId,
    reason: &str,
    clock: &dyn Clock,
) -> Result<QuarantineReport, KernelError> {
    if reason.trim().is_empty() {
        return Err(KernelError::InvalidInput(
            "quarantine reason must not be empty".to_owned(),
        ));
    }

    let (reason, _) = redact_secrets_str(reason)?;
    let now_ms = clock.now_ms();
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

    let target_row: Option<(String, String, String, String)> = tx
        .query_row(
            "SELECT root_id, source_ids, meta_json, scope_id FROM items WHERE id = ?1
               AND NOT EXISTS (SELECT 1 FROM tombstones WHERE target_id = items.id)",
            params![item_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((target_root_id, target_sources_raw, target_meta_raw, target_scope)) = target_row
    else {
        return Err(KernelError::ItemNotFound(item_id.to_string()));
    };

    let target_sources: BTreeSet<String> = serde_json::from_str::<Vec<String>>(&target_sources_raw)
        .unwrap_or_default()
        .into_iter()
        .collect();

    // 1. Quarantine target.
    let mut target_meta: Value =
        serde_json::from_str(&target_meta_raw).unwrap_or_else(|_| Value::Object(Map::new()));
    if let Some(map) = target_meta.as_object_mut() {
        map.insert("quarantine_reason".to_owned(), Value::String(reason));
    }
    tx.execute(
        "UPDATE items SET status = 'quarantined', pinned = 0, meta_json = ?2, updated_at = ?3
         WHERE id = ?1",
        params![
            item_id.as_str(),
            serde_json::to_string(&target_meta)?,
            now_ms.0
        ],
    )?;
    change_log::append(
        &tx,
        ChangeTargetKind::Item,
        item_id.as_str(),
        &target_scope,
        ChangeOp::Quarantine,
        now_ms,
    )?;

    // Compute the full transitive downstream supersession set (B -> target, C -> B, ...)
    // so downstream successors are NEVER retired, quarantined, or flagged (TNT-07 step 5).
    let protected_supersession: BTreeSet<String> = {
        let mut children_by_parent: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut stmt = tx.prepare(
            "SELECT id, supersedes_id FROM items WHERE supersedes_id IS NOT NULL ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for r in rows {
            let (child_id, parent_id) = r?;
            children_by_parent
                .entry(parent_id)
                .or_default()
                .push(child_id);
        }
        let mut protected = BTreeSet::new();
        let mut frontier = VecDeque::new();
        frontier.push_back(item_id.as_str().to_owned());
        while let Some(curr) = frontier.pop_front() {
            if let Some(children) = children_by_parent.get(&curr) {
                for child in children {
                    if protected.insert(child.clone()) {
                        frontier.push_back(child.clone());
                    }
                }
            }
        }
        protected
    };

    // 2. Retire same-root echo copies (`id != target.id`), excluding transitive superseding items (TNT-07 step 5).
    // Track ALL non-tombstoned echo copies (including already-retired ones) so repeated quarantine
    // never mutates a retired echo copy into `quarantined` during Step 3 BFS.
    let mut all_echo_ids: Vec<String> = Vec::new();
    let copy_ids: Vec<String> = {
        let mut stmt = tx.prepare(
            "SELECT id, status FROM items
             WHERE root_id = ?1
               AND id != ?2
               AND NOT EXISTS (SELECT 1 FROM tombstones WHERE target_id = items.id)
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![&target_root_id, item_id.as_str()], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        let mut to_retire = Vec::new();
        for r in rows {
            let (cid, status) = r?;
            if !protected_supersession.contains(&cid) {
                all_echo_ids.push(cid.clone());
                if status != "retired" {
                    to_retire.push(cid);
                }
            }
        }
        to_retire
    };

    let mut retired_copies = Vec::new();
    for cid in &copy_ids {
        let scope_id: String = tx.query_row(
            "UPDATE items SET status = 'retired', pinned = 0, updated_at = ?2 WHERE id = ?1
             RETURNING scope_id",
            params![cid, now_ms.0],
            |row| row.get(0),
        )?;
        change_log::append(
            &tx,
            ChangeTargetKind::Item,
            cid,
            &scope_id,
            ChangeOp::Retire,
            now_ms,
        )?;
        retired_copies.push(ItemId::parse(cid.clone())?);
    }

    // Load remaining candidate items for BFS relying-dependent discovery and evidence sibling flagging.
    struct QuarantineCandidate {
        id: String,
        sources_json: String,
        meta_json: String,
        scope_id: String,
        already_quarantined: bool,
    }
    let all_items = {
        let mut stmt = tx.prepare(
            "SELECT id, source_ids, meta_json, scope_id, status = 'quarantined'
             FROM items WHERE id != ?1
               AND NOT EXISTS (SELECT 1 FROM tombstones WHERE target_id = items.id)
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![item_id.as_str()], |r| {
            Ok(QuarantineCandidate {
                id: r.get(0)?,
                sources_json: r.get(1)?,
                meta_json: r.get(2)?,
                scope_id: r.get(3)?,
                already_quarantined: r.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out
    };

    // 3. Transitive BFS (depth <= 8) over items whose `relies_on`/`derived_from` contains an affected ID,
    // excluding transitive downstream superseding items (Supersession protection!).
    let mut affected: BTreeSet<String> = BTreeSet::new();
    affected.insert(item_id.as_str().to_owned());
    for cid in &all_echo_ids {
        affected.insert(cid.clone());
    }

    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    for id in &affected {
        queue.push_back((id.clone(), 0));
    }

    let mut quarantined_dep_set: BTreeSet<String> = BTreeSet::new();
    while let Some((curr, depth)) = queue.pop_front() {
        if depth >= MAX_QUARANTINE_BFS_DEPTH {
            continue;
        }
        for candidate in &all_items {
            let cand_id = &candidate.id;
            if affected.contains(cand_id) || protected_supersession.contains(cand_id) {
                continue;
            }
            let Ok(meta_val) = serde_json::from_str::<Value>(&candidate.meta_json) else {
                continue;
            };
            let relies = ["relies_on", "derived_from"].iter().any(|k| {
                meta_val
                    .get(*k)
                    .and_then(Value::as_array)
                    .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(curr.as_str())))
            });
            if relies {
                let mut updated_meta = meta_val;
                if let Some(map) = updated_meta.as_object_mut() {
                    map.insert(
                        "quarantine_cause".to_owned(),
                        Value::String(item_id.as_str().to_owned()),
                    );
                }
                tx.execute(
                    "UPDATE items SET status = 'quarantined', pinned = 0, meta_json = ?2, updated_at = ?3
                     WHERE id = ?1",
                    params![cand_id, serde_json::to_string(&updated_meta)?, now_ms.0],
                )?;
                if !candidate.already_quarantined {
                    change_log::append(
                        &tx,
                        ChangeTargetKind::Item,
                        cand_id,
                        &candidate.scope_id,
                        ChangeOp::Quarantine,
                        now_ms,
                    )?;
                }
                affected.insert(cand_id.clone());
                quarantined_dep_set.insert(cand_id.clone());
                queue.push_back((cand_id.clone(), depth + 1));
            }
        }
    }

    // 4. Evidence siblings (overlapping non-empty source_ids, not affected, not already quarantined,
    // and not in the transitive supersession set).
    let mut flagged_for_review = Vec::new();
    if !target_sources.is_empty() {
        for candidate in &all_items {
            let cand_id = &candidate.id;
            if affected.contains(cand_id)
                || candidate.already_quarantined
                || protected_supersession.contains(cand_id)
            {
                continue;
            }
            let Ok(srcs) = serde_json::from_str::<Vec<String>>(&candidate.sources_json) else {
                continue;
            };
            if srcs.iter().any(|s| target_sources.contains(s)) {
                let mut updated_meta: Value = serde_json::from_str(&candidate.meta_json)
                    .unwrap_or_else(|_| Value::Object(Map::new()));
                if let Some(map) = updated_meta.as_object_mut() {
                    map.insert(
                        "review_cause".to_owned(),
                        Value::String(item_id.as_str().to_owned()),
                    );
                }
                tx.execute(
                    "UPDATE items SET meta_json = ?2, updated_at = ?3 WHERE id = ?1",
                    params![cand_id, serde_json::to_string(&updated_meta)?, now_ms.0],
                )?;
                flagged_for_review.push(ItemId::parse(cand_id.clone())?);
            }
        }
    }

    tx.commit()?;

    let mut quarantined_dependents = Vec::with_capacity(quarantined_dep_set.len());
    for id in quarantined_dep_set {
        quarantined_dependents.push(ItemId::parse(id)?);
    }

    Ok(QuarantineReport {
        target_id: item_id.clone(),
        retired_copies,
        quarantined_dependents,
        flagged_for_review,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Barrier;
    use std::thread;

    use serde_json::json;
    use tempfile::TempDir;

    use crate::Kernel;
    use crate::error::KernelError;
    use crate::os_adapters::{OsClock, OsEntropy, OsWorkspaceFs};
    use crate::types::{
        AuthorId, ChannelName, EnsureScopeRequest, ForgetMode, HumanApproval, ItemStatus,
        KernelConfig, RequestContext, SaveItemRequest, ScopeChainRequest, ScopeId, SessionId,
        TombstoneTarget, TrustTier,
    };

    type TestKernel = Kernel<OsClock, OsWorkspaceFs, OsEntropy>;

    fn open_at(dir: &TempDir) -> TestKernel {
        Kernel::open(
            KernelConfig::for_db(dir.path().join("store.db")),
            OsClock::new(),
            OsWorkspaceFs,
            OsEntropy,
        )
        .unwrap()
    }

    fn ensure_scope(kernel: &TestKernel, scope: &str) {
        kernel
            .ensure_scope(EnsureScopeRequest {
                id: ScopeId::parse(scope).unwrap(),
                parent_id: None,
                ephemeral: false,
                protected: false,
            })
            .unwrap();
    }

    fn context(session: &str, scope: &str) -> RequestContext {
        RequestContext::new(
            Some(SessionId::parse(session).unwrap()),
            AuthorId::parse("curator").unwrap(),
            ChannelName::parse("curator").unwrap(),
            ScopeChainRequest::single(ScopeId::parse(scope).unwrap()),
            None,
        )
    }

    fn proposal_req(
        ctx: &RequestContext,
        scope: &str,
        title: &str,
        meta: serde_json::Value,
    ) -> SaveItemRequest {
        SaveItemRequest {
            ctx: ctx.clone(),
            scope: ScopeId::parse(scope).unwrap(),
            kind: "playbook".to_owned(),
            title: title.to_owned(),
            body: "Proposal body".to_owned(),
            tags: String::new(),
            pinned: false,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta,
            approval: None,
            valid_from: None,
            valid_to: None,
        }
    }

    fn count_rows_for_key(dir: &TempDir, scope: &str, key: &str) -> i64 {
        let conn = rusqlite::Connection::open(dir.path().join("store.db")).unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM items
             WHERE scope_id = ?1 AND json_extract(meta_json, '$.dedup_key') = ?2",
            rusqlite::params![scope, key],
            |r| r.get(0),
        )
        .unwrap()
    }

    fn count_traces(kernel: &TestKernel) -> usize {
        kernel.list_traces(1_000, None).unwrap().len()
    }

    #[test]
    fn save_proposal_once_concurrent_handles_insert_one_row() {
        let dir = tempfile::tempdir().unwrap();
        let kernel_a = open_at(&dir);
        let kernel_b = open_at(&dir);
        ensure_scope(&kernel_a, "repo:race");

        let ctx_a = context("sess-a", "repo:race");
        let ctx_b = context("sess-b", "repo:race");

        for i in 0..16 {
            let key = format!("promote:repo:race:lesson-{i}");
            let req_a = proposal_req(
                &ctx_a,
                "repo:race",
                &format!("Lesson {i}"),
                json!({ "dedup_key": key }),
            );
            let req_b = proposal_req(
                &ctx_b,
                "repo:race",
                &format!("Lesson {i}"),
                json!({ "dedup_key": key }),
            );
            let barrier = Barrier::new(2);
            let (res_a, res_b) = thread::scope(|s| {
                let h_a = s.spawn(|| {
                    barrier.wait();
                    kernel_a.save_proposal_once(req_a, false)
                });
                let h_b = s.spawn(|| {
                    barrier.wait();
                    kernel_b.save_proposal_once(req_b, false)
                });
                (h_a.join().unwrap().unwrap(), h_b.join().unwrap().unwrap())
            });
            let created = usize::from(res_a.is_some()) + usize::from(res_b.is_some());
            assert_eq!(created, 1, "iteration {i}: expected exactly one receipt");
            assert_eq!(count_rows_for_key(&dir, "repo:race", &key), 1);
        }
    }

    #[test]
    fn save_proposal_once_dedup_rules_and_no_trace_on_refusal() {
        let dir = tempfile::tempdir().unwrap();
        let kernel = open_at(&dir);
        ensure_scope(&kernel, "repo:a");
        ensure_scope(&kernel, "repo:b");

        let ctx_a = context("sess-a", "repo:a");
        let ctx_b = context("sess-b", "repo:b");

        // Missing, empty, whitespace-only, or non-string dedup_key -> ERR_INVALID_INPUT.
        for bad_meta in [
            json!({}),
            json!({ "dedup_key": "" }),
            json!({ "dedup_key": "   " }),
            json!({ "dedup_key": 42 }),
        ] {
            let err = kernel
                .save_proposal_once(proposal_req(&ctx_a, "repo:a", "Bad key", bad_meta), false)
                .unwrap_err();
            assert!(matches!(err, KernelError::InvalidInput(_)), "{err:?}");
        }

        // Binding check still runs before dedup_key check (via prepare_item).
        let unpriv = kernel
            .save_proposal_once(
                proposal_req(&ctx_a, "repo:b", "Wrong scope", json!({})),
                false,
            )
            .unwrap_err();
        assert!(
            matches!(unpriv, KernelError::PrivilegeViolation(_)),
            "{unpriv:?}"
        );

        // Tombstoned row blocks, and refused save adds no trace.
        let hidden_key = "promote:repo:a:hidden";
        let first = kernel
            .save_proposal_once(
                proposal_req(
                    &ctx_a,
                    "repo:a",
                    "Hidden lesson",
                    json!({ "dedup_key": hidden_key }),
                ),
                false,
            )
            .unwrap()
            .unwrap();
        let approval = HumanApproval::from_explicit_human(
            AuthorId::parse("operator").unwrap(),
            "reject proposal",
        )
        .unwrap();
        kernel
            .forget(
                TombstoneTarget::Item(first.item.id),
                ForgetMode::Hide,
                "rejected by operator",
                approval,
            )
            .unwrap();
        let traces_before = count_traces(&kernel);
        let refused = kernel
            .save_proposal_once(
                proposal_req(
                    &ctx_a,
                    "repo:a",
                    "Hidden lesson",
                    json!({ "dedup_key": hidden_key }),
                ),
                false,
            )
            .unwrap();
        assert!(refused.is_none());
        assert_eq!(count_traces(&kernel), traces_before);
        assert_eq!(count_rows_for_key(&dir, "repo:a", hidden_key), 1);

        // Same key in another Scope does not block.
        let other_scope = kernel
            .save_proposal_once(
                proposal_req(
                    &ctx_b,
                    "repo:b",
                    "Hidden lesson",
                    json!({ "dedup_key": hidden_key }),
                ),
                false,
            )
            .unwrap();
        assert!(other_scope.is_some());
        assert_eq!(count_rows_for_key(&dir, "repo:b", hidden_key), 1);

        // Tainted row does not block a clean proposal with the same key.
        let tainted_key = "promote:repo:a:tainted-then-clean";
        let tainted_ctx = context("sess-tainted", "repo:a");
        kernel
            .mark_session_tainted(
                tainted_ctx.session_id().unwrap(),
                &ScopeId::parse("repo:a").unwrap(),
                tainted_ctx.author_id(),
                "untrusted input",
            )
            .unwrap();
        let tainted = kernel
            .save_proposal_once(
                proposal_req(
                    &tainted_ctx,
                    "repo:a",
                    "Tainted proposal",
                    json!({ "dedup_key": tainted_key }),
                ),
                true,
            )
            .unwrap()
            .unwrap();
        assert_eq!(tainted.item.trust_tier, TrustTier::Tainted);
        assert_eq!(tainted.item.status, ItemStatus::Quarantined);

        let clean = kernel
            .save_proposal_once(
                proposal_req(
                    &ctx_a,
                    "repo:a",
                    "Clean proposal",
                    json!({ "dedup_key": tainted_key }),
                ),
                true,
            )
            .unwrap()
            .unwrap();
        assert_eq!(clean.item.trust_tier, TrustTier::Provisional);
        assert_eq!(clean.item.status, ItemStatus::Quarantined);

        let traces_before_dup = count_traces(&kernel);
        let dup = kernel
            .save_proposal_once(
                proposal_req(
                    &ctx_a,
                    "repo:a",
                    "Clean proposal",
                    json!({ "dedup_key": tainted_key }),
                ),
                true,
            )
            .unwrap();
        assert!(dup.is_none());
        assert_eq!(count_traces(&kernel), traces_before_dup);
        assert_eq!(count_rows_for_key(&dir, "repo:a", tainted_key), 2);
    }
}
