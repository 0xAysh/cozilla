//! Cross-model `memory_resume(scope)` compiler (`RES-01`..`RES-04`, `CON-06`, `CON-08`).
//!
//! Compiles a worktree-specific Zone-2 `<mem-recall op="resume">` handoff packet bounded strictly
//! to `<= 650` estimated tokens (`ENG-04`), built 100% on `cz-core`'s public `Kernel` interface
//! and `cz-coding::anchors::verify_freshness`.

mod render;
#[cfg(test)]
mod tests;

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use cz_core::{
    AnchorStatus, AuthorId, Clock, Entropy, EventId, EventRecord, GetEventsRequest, ItemId,
    ItemRecord, Kernel, KernelError, ListEventsRequest, ListItemsRequest, OpTracePayload,
    RecordOpTraceRequest, RequestContext, ResumeTracePayload, ScopeChainRequest, ScopeId, TraceId,
    WorkspaceFs, WorkspaceSnapshot,
};
use serde_json::Value;

use crate::anchors::{ItemFreshness, verify_freshness};
use crate::types::{EventPointer, ItemSummary, ResumeRequest, ResumeResponse, WorkspaceSource};
use crate::zones::MAX_CONFLICT_RETRIES;

use self::render::{
    CHECKPOINT_BODY_MAX_TOKENS, MAX_ANTI_PATTERN_TITLE_BYTES, MAX_TITLE_BYTES, RenderInputs,
    RenderedResume, WITHHELD_CHECKPOINT_BODY, event_pointer_title, is_prompt_only_event,
    normalize_multiline, render_resume_packet, sanitize_inline, truncate_body_to_tokens,
};

const MAX_ANCHOR_VERIFY_ITEMS: usize = 12;
const MAX_ANTI_PATTERNS: usize = 3;
const MAX_RECENT_PRIMARY_EVENTS: usize = 3;
const MAX_CHECKPOINT_SOURCE_EVENTS: usize = 128;
const EVENT_SCAN_PAGE_SIZE: usize = 50;
const MAX_EVENT_SCAN_PAGES: usize = 10;
const RESUME_EVENT_KINDS: &[&str] = &["diff", "file_change", "outcome", "turn"];

/// Compile a bounded (`<= 650` tokens) Zone-2 Resume Packet (`RES-01`..`RES-04`).
pub(crate) fn resume<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    req: ResumeRequest,
) -> Result<ResumeResponse, KernelError> {
    resume_attempts(kernel, &req, |_, trace_req| {
        kernel.record_op_trace(trace_req)
    })
}

/// Test-only seam between compilation and the trace commit: `hook(attempt, &request)` may mutate
/// the store (racing writer) and/or return an error that replaces the real commit result.
#[cfg(test)]
fn resume_with_hooks<C, F, E, Hook>(
    kernel: &Kernel<C, F, E>,
    req: &ResumeRequest,
    mut hook: Hook,
) -> Result<ResumeResponse, KernelError>
where
    C: Clock,
    F: WorkspaceFs,
    E: Entropy,
    Hook: FnMut(usize, &RecordOpTraceRequest) -> Option<KernelError>,
{
    resume_attempts(kernel, req, |attempt, trace_req| {
        match hook(attempt, &trace_req) {
            Some(err) => Err(err),
            None => kernel.record_op_trace(trace_req),
        }
    })
}

/// Compile + record loop (`CON-06a`, `ENG-04`): `record_op_trace` revalidates every emitted ID, and a
/// `Conflict` drops the compiled packet unreturned and recompiles from fresh reads (at most
/// `MAX_CONFLICT_RETRIES` retries, then `Conflict`), so resume never returns an invisible record.
fn resume_attempts<C, F, E, Record>(
    kernel: &Kernel<C, F, E>,
    req: &ResumeRequest,
    mut record: Record,
) -> Result<ResumeResponse, KernelError>
where
    C: Clock,
    F: WorkspaceFs,
    E: Entropy,
    Record: FnMut(usize, RecordOpTraceRequest) -> Result<TraceId, KernelError>,
{
    let start_us = kernel.clock().monotonic_us();
    let mut attempt = 0;
    loop {
        let staged = compile(kernel, req)?;
        let elapsed_ms = kernel.clock().monotonic_us().saturating_sub(start_us) as f64 / 1000.0;
        let trace_req = RecordOpTraceRequest {
            ctx: req.ctx.clone(),
            scope_chain: req.scope_chain.clone(),
            latency_ms: elapsed_ms,
            model_id: None,
            payload: OpTracePayload::Resume(ResumeTracePayload {
                checkpoint_id: staged.rendered.checkpoint.as_ref().map(|c| c.id.clone()),
                emitted_ids: staged.emitted_ids.clone(),
                token_count: staged.rendered.token_count.0,
                has_workspace_snapshot: staged.workspace.is_some(),
            }),
        };
        match record(attempt, trace_req) {
            Ok(trace_id) => {
                let StagedResume {
                    rendered,
                    workspace,
                    workspace_source,
                    ..
                } = staged;
                return Ok(ResumeResponse {
                    packet_xml: rendered.packet_xml,
                    token_count: rendered.token_count,
                    checkpoint: rendered.checkpoint,
                    anti_patterns: rendered.anti_patterns,
                    workspace,
                    workspace_source,
                    l2_pointers: rendered.l2_pointers,
                    trace_id,
                });
            }
            Err(KernelError::Conflict(_)) if attempt < MAX_CONFLICT_RETRIES => {
                drop(staged);
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

/// One compiled, not-yet-recorded Resume Packet and the IDs it emits.
struct StagedResume {
    rendered: RenderedResume,
    workspace: Option<WorkspaceSnapshot>,
    workspace_source: Option<WorkspaceSource>,
    emitted_ids: Vec<String>,
}

/// Compile one Resume Packet from fresh reads (`RES-01`..`RES-03`).
fn compile<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    req: &ResumeRequest,
) -> Result<StagedResume, KernelError> {
    let primary_scope = req.scope_chain.primary.clone();

    // 1. Select latest visible `kind = "checkpoint"` Item strictly in `scope_chain.primary`.
    let checkpoint_item = load_primary_checkpoint(kernel, &req.ctx, &req.scope_chain)?;

    // 2. Fetch candidate `anti_pattern` / `warning` Items across `scope_chain`, pre-deduped and
    //    capped so total anchor verifications across checkpoint + anti-patterns stay `<= 12`.
    let anti_pattern_pool =
        load_anti_pattern_candidates(kernel, &req.ctx, &req.scope_chain, checkpoint_item.as_ref())?;

    // 3. Verify anchors in one batched pass (`<= 12` Items total; unanchored Items incur 0 FS calls).
    let freshness = verify_resume_anchors(
        kernel,
        &req.ctx,
        &req.scope_chain,
        checkpoint_item.as_ref(),
        &anti_pattern_pool,
    )?;

    // 4. Resolve checkpoint freshness + body (withhold if Missing; truncate only if > 320 tokens).
    let checkpoint_resolved = checkpoint_item.map(|item| {
        let anchor_status = freshness.get(&item.id).map(|f| f.status);
        let body = if anchor_status == Some(AnchorStatus::Missing) {
            WITHHELD_CHECKPOINT_BODY.to_owned()
        } else {
            truncate_body_to_tokens(&normalize_multiline(&item.body), CHECKPOINT_BODY_MAX_TOKENS)
        };
        let summary = ItemSummary {
            id: item.id,
            kind: item.kind,
            title: sanitize_inline(&item.title, MAX_TITLE_BYTES),
            body,
            author_id: extract_item_author(&item.meta),
            updated_at: item.updated_at,
            anchor_status,
        };
        (summary, item.source_ids)
    });

    // 5. Filter anti-patterns: exclude Missing anchors, exclude duplicates already in the rendered
    //    checkpoint body, and keep up to 3.
    let rendered_cp_body = checkpoint_resolved
        .as_ref()
        .map(|(summary, _)| summary.body.as_str());
    let mut anti_pattern_candidates: Vec<(ItemSummary, Option<String>)> = Vec::new();
    for item in anti_pattern_pool {
        if anti_pattern_candidates.len() >= MAX_ANTI_PATTERNS {
            break;
        }
        let anchor_status = freshness.get(&item.id).map(|f| f.status);
        if anchor_status == Some(AnchorStatus::Missing) {
            continue;
        }
        if let Some(cp_body) = rendered_cp_body
            && is_mentioned_in_checkpoint(&item, cp_body)
        {
            continue;
        }
        let source_ref = pick_primary_source_ref(&item.source_ids);
        let summary = ItemSummary {
            id: item.id,
            kind: item.kind,
            title: sanitize_inline(&item.title, MAX_ANTI_PATTERN_TITLE_BYTES),
            body: item.body,
            author_id: extract_item_author(&item.meta),
            updated_at: item.updated_at,
            anchor_status,
        };
        anti_pattern_candidates.push((summary, source_ref));
    }

    // 6. Workspace reality (`RES-01` step 2): reported snapshot takes precedence with 0 FS calls;
    //    else `kernel.fs().workspace_snapshot(root)` when `ctx.workspace_root()` is bound.
    let (workspace, workspace_source) = match req.workspace_snapshot.clone() {
        Some(snap) => (Some(snap), Some(WorkspaceSource::Reported)),
        None => match req.ctx.workspace_root() {
            Some(root) => match kernel.fs().workspace_snapshot(root)? {
                Some(snap) => (Some(snap), Some(WorkspaceSource::Live)),
                None => (None, None),
            },
            None => (None, None),
        },
    };

    // 7. L2 drill-down pointers (`RES-01` step 5): checkpoint `source_ids` rechecked through
    //    `get_events` + up to 3 recent primary-scope Events (`diff`/`file_change`/`outcome`/`turn`).
    let (checkpoint_summary, checkpoint_source_ids) = match checkpoint_resolved {
        Some((summary, source_ids)) => (Some(summary), source_ids),
        None => (None, Vec::new()),
    };
    let checkpoint_source_events =
        load_checkpoint_source_events(kernel, &req.ctx, &req.scope_chain, &checkpoint_source_ids)?;
    let recent_primary_events =
        load_recent_primary_events(kernel, &req.ctx, &req.scope_chain, &primary_scope)?;

    let last_recorded_turn: Option<&EventRecord> = if checkpoint_summary.is_none() {
        recent_primary_events.first()
    } else {
        None
    };

    let l2_pointer_candidates =
        merge_l2_pointers(&checkpoint_source_events, &recent_primary_events);

    // 8. Render & pack strictly in `RES-02` priority order within `<= 650` tokens (`ENG-04`).
    let rendered = render_resume_packet(RenderInputs {
        primary_scope: &primary_scope,
        now_ms: kernel.clock().now_ms(),
        checkpoint: checkpoint_summary,
        last_recorded_turn,
        workspace: workspace.as_ref(),
        workspace_source,
        has_workspace_root: req.ctx.workspace_root().is_some(),
        anti_patterns: anti_pattern_candidates,
        l2_pointers: l2_pointer_candidates,
    })?;

    // 9. Collect deduplicated emitted IDs for the `TraceOpKind::Resume` revalidation.
    let mut emitted_ids: Vec<String> = Vec::new();
    let mut seen_emitted: BTreeSet<String> = BTreeSet::new();
    let mut push_emitted = |id: &str| {
        if seen_emitted.insert(id.to_owned()) {
            emitted_ids.push(id.to_owned());
        }
    };
    if let Some(cp) = &rendered.checkpoint {
        push_emitted(cp.id.as_str());
    } else if let Some(ev) = last_recorded_turn {
        push_emitted(ev.id.as_str());
    }
    for ap in &rendered.anti_patterns {
        push_emitted(ap.id.as_str());
    }
    for ptr in &rendered.l2_pointers {
        push_emitted(ptr.event_id.as_str());
    }

    Ok(StagedResume {
        rendered,
        workspace,
        workspace_source,
        emitted_ids,
    })
}

fn load_primary_checkpoint<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
) -> Result<Option<ItemRecord>, KernelError> {
    let page = kernel.list_items(ListItemsRequest {
        ctx: ctx.clone(),
        scope_chain: scope_chain.clone(),
        kind: Some("checkpoint".to_owned()),
        pinned: None,
        cursor: None,
        limit: 1,
    })?;
    Ok(page
        .items
        .into_iter()
        .find(|item| item.scope_id == scope_chain.primary))
}

fn load_anti_pattern_candidates<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    checkpoint: Option<&ItemRecord>,
) -> Result<Vec<ItemRecord>, KernelError> {
    let slots = MAX_ANCHOR_VERIFY_ITEMS.saturating_sub(usize::from(checkpoint.is_some()));
    if slots == 0 {
        return Ok(Vec::new());
    }

    let anti_patterns = kernel.list_items(ListItemsRequest {
        ctx: ctx.clone(),
        scope_chain: scope_chain.clone(),
        kind: Some("anti_pattern".to_owned()),
        pinned: None,
        cursor: None,
        limit: slots,
    })?;
    let warnings = kernel.list_items(ListItemsRequest {
        ctx: ctx.clone(),
        scope_chain: scope_chain.clone(),
        kind: Some("warning".to_owned()),
        pinned: None,
        cursor: None,
        limit: slots,
    })?;

    let mut merged: Vec<ItemRecord> =
        Vec::with_capacity(anti_patterns.items.len() + warnings.items.len());
    merged.extend(anti_patterns.items);
    merged.extend(warnings.items);

    let primary = &scope_chain.primary;
    merged.sort_by(|a, b| {
        (a.scope_id != *primary)
            .cmp(&(b.scope_id != *primary))
            .then_with(|| Reverse(a.updated_at).cmp(&Reverse(b.updated_at)))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut seen_ids: BTreeSet<ItemId> = BTreeSet::new();
    let mut seen_roots: BTreeSet<String> = BTreeSet::new();
    if let Some(cp) = checkpoint {
        seen_ids.insert(cp.id.clone());
        seen_roots.insert(cp.root_id.clone());
    }

    let mut out = Vec::with_capacity(slots);
    for item in merged {
        if out.len() >= slots {
            break;
        }
        if !seen_ids.insert(item.id.clone()) {
            continue;
        }
        if !seen_roots.insert(item.root_id.clone()) {
            continue;
        }
        out.push(item);
    }
    Ok(out)
}

fn verify_resume_anchors<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    checkpoint: Option<&ItemRecord>,
    anti_patterns: &[ItemRecord],
) -> Result<BTreeMap<ItemId, ItemFreshness>, KernelError> {
    let mut item_ids: Vec<ItemId> = Vec::with_capacity(MAX_ANCHOR_VERIFY_ITEMS);
    if let Some(cp) = checkpoint {
        item_ids.push(cp.id.clone());
    }
    for item in anti_patterns {
        if item_ids.len() >= MAX_ANCHOR_VERIFY_ITEMS {
            break;
        }
        item_ids.push(item.id.clone());
    }
    if item_ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let listed = kernel.list_anchors_for_items(ctx, scope_chain, &item_ids)?;
    verify_freshness(kernel, ctx, scope_chain, listed)
}

fn load_checkpoint_source_events<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    source_ids: &[String],
) -> Result<Vec<EventRecord>, KernelError> {
    let event_ids: Vec<EventId> = source_ids
        .iter()
        .filter_map(|raw| EventId::parse(raw.clone()).ok())
        .take(MAX_CHECKPOINT_SOURCE_EVENTS)
        .collect();
    if event_ids.is_empty() {
        return Ok(Vec::new());
    }
    kernel.get_events(GetEventsRequest {
        ctx: ctx.clone(),
        scope_chain: scope_chain.clone(),
        event_ids,
    })
}

fn load_recent_primary_events<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    primary_scope: &ScopeId,
) -> Result<Vec<EventRecord>, KernelError> {
    let kinds: Vec<String> = RESUME_EVENT_KINDS.iter().map(|k| (*k).to_owned()).collect();
    let mut collected: Vec<EventRecord> = Vec::with_capacity(MAX_RECENT_PRIMARY_EVENTS);
    let mut cursor = None;

    for _ in 0..MAX_EVENT_SCAN_PAGES {
        let page = kernel.list_events(ListEventsRequest {
            ctx: ctx.clone(),
            scope_chain: scope_chain.clone(),
            kinds: kinds.clone(),
            cursor,
            limit: EVENT_SCAN_PAGE_SIZE,
        })?;
        for ev in page.events {
            if ev.scope_id == *primary_scope {
                collected.push(ev);
                if collected.len() >= MAX_RECENT_PRIMARY_EVENTS {
                    return Ok(collected);
                }
            }
        }
        if !page.has_more {
            break;
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    Ok(collected)
}

fn merge_l2_pointers(
    checkpoint_sources: &[EventRecord],
    recent_primary: &[EventRecord],
) -> Vec<EventPointer> {
    let mut seen: BTreeSet<EventId> = BTreeSet::new();
    let mut out: Vec<EventPointer> =
        Vec::with_capacity(checkpoint_sources.len() + recent_primary.len());

    for ev in checkpoint_sources.iter().chain(recent_primary.iter()) {
        if !seen.insert(ev.id.clone()) {
            continue;
        }
        out.push(EventPointer {
            event_id: ev.id.clone(),
            kind: ev.kind.clone(),
            title: event_pointer_title(ev),
            author_id: ev.author_id.clone(),
            event_time: ev.event_time,
            prompt_only: is_prompt_only_event(ev),
        });
    }
    out
}

fn extract_item_author(meta: &Value) -> Option<AuthorId> {
    AuthorId::parse(meta.get("author_id")?.as_str()?).ok()
}

fn is_mentioned_in_checkpoint(item: &ItemRecord, checkpoint_body: &str) -> bool {
    if checkpoint_body.contains(item.id.as_str()) {
        return true;
    }
    let norm_title = item
        .title
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    if norm_title.len() < 8 {
        return false;
    }
    let norm_body = checkpoint_body
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    norm_body.contains(&norm_title)
}

fn pick_primary_source_ref(source_ids: &[String]) -> Option<String> {
    source_ids
        .iter()
        .find(|s| s.starts_with("ev_"))
        .or_else(|| source_ids.first())
        .cloned()
}
