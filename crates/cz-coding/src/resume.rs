//! Cross-model `memory_resume(scope)` compiler (`RES-01`..`RES-04`, `CON-06`, `CON-08`).
//!
//! Compiles a worktree-specific Zone-2 `<mem-recall op="resume">` handoff packet bounded strictly
//! to `<= 650` estimated tokens (`ENG-04`), built 100% on `cz-core`'s public `Kernel` interface
//! and `cz-coding::anchors::verify_freshness`.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use cz_core::{
    AnchorStatus, AuthorId, Clock, Entropy, EpochMs, EventId, EventRecord, GetEventsRequest,
    ItemId, ItemRecord, Kernel, KernelError, ListEventsRequest, ListItemsRequest, OpTracePayload,
    RecordOpTraceRequest, RequestContext, ResumeTracePayload, ScopeChainRequest, ScopeId,
    TokenCount, WorkspaceFs, WorkspaceSnapshot, compact_snippet, verify_invariant,
};
use serde_json::Value;

use crate::anchors::{ItemFreshness, verify_freshness};
use crate::types::{EventPointer, ItemSummary, ResumeRequest, ResumeResponse, WorkspaceSource};

const RESUME_HARD_TOKEN_CAP: u32 = 650;
const CHECKPOINT_BODY_MAX_TOKENS: u32 = 320;
const CUT_MARKER: &str = "...[cut by kernel]";
const WITHHELD_CHECKPOINT_BODY: &str =
    "[withheld: checkpoint anchors are missing in this worktree]";
const WRAPPER_CLOSE: &str = "</mem-recall>";

const MAX_ANCHOR_VERIFY_ITEMS: usize = 12;
const MAX_ANTI_PATTERNS: usize = 3;
const MAX_RECENT_PRIMARY_EVENTS: usize = 3;
const MAX_CHECKPOINT_SOURCE_EVENTS: usize = 128;
const EVENT_SCAN_PAGE_SIZE: usize = 50;
const MAX_EVENT_SCAN_PAGES: usize = 10;
const RESUME_EVENT_KINDS: &[&str] = &["diff", "file_change", "outcome", "turn"];

const MAX_TITLE_BYTES: usize = 200;
const MAX_ANTI_PATTERN_TITLE_BYTES: usize = 160;
const MAX_EVENT_TITLE_BYTES: usize = 140;
const MAX_WORKSPACE_BRANCH_BYTES: usize = 80;
const MAX_WORKSPACE_STATUS_LINE_BYTES: usize = 120;
const MAX_WORKSPACE_TESTS_BYTES: usize = 120;

/// Compile a bounded (`<= 650` tokens) Zone-2 Resume Packet (`RES-01`..`RES-04`).
pub(crate) fn resume<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    req: ResumeRequest,
) -> Result<ResumeResponse, KernelError> {
    let start_us = kernel.clock().monotonic_us();
    let primary_scope = req.scope_chain.primary.clone();

    // 1. Select latest visible `kind = "checkpoint"` Item strictly in `scope_chain.primary`.
    //    `list_items` orders `(scope_depth ASC, updated_at DESC, id ASC)`, so any visible primary
    //    checkpoint (depth 0) always precedes every ancestor/extra-root checkpoint.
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
        let author_id = extract_item_author(&item.meta);
        let title = sanitize_inline(&item.title, MAX_TITLE_BYTES);
        (
            ItemSummary {
                id: item.id,
                kind: item.kind,
                title,
                body,
                author_id,
                updated_at: item.updated_at,
                anchor_status,
            },
            item.source_ids,
        )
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
    let (workspace, workspace_source) = match req.workspace_snapshot {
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
    let checkpoint_source_events = match &checkpoint_resolved {
        Some((_, source_ids)) => {
            load_checkpoint_source_events(kernel, &req.ctx, &req.scope_chain, source_ids)?
        }
        None => Vec::new(),
    };
    let recent_primary_events =
        load_recent_primary_events(kernel, &req.ctx, &req.scope_chain, &primary_scope)?;

    // When no Checkpoint exists, the latest eligible primary-scope Event is surfaced as the
    // unverified "last recorded turn".
    let last_recorded_turn: Option<&EventRecord> = if checkpoint_resolved.is_none() {
        recent_primary_events.first()
    } else {
        None
    };

    let l2_pointer_candidates =
        merge_l2_pointers(&checkpoint_source_events, &recent_primary_events);

    // 8. Pack tiers strictly in `RES-02` priority order within `<= 650` tokens (`ENG-04`).
    let now_ms = kernel.clock().now_ms();
    let wrapper_open = format!(
        "<mem-recall op=\"resume\" scope=\"{}\">\n",
        primary_scope.as_str()
    );

    let (checkpoint_summary, tier1_block) = match checkpoint_resolved {
        Some((mut summary, _)) => {
            let block =
                fit_checkpoint_tier(&wrapper_open, &mut summary, now_ms, RESUME_HARD_TOKEN_CAP);
            (Some(summary), block)
        }
        None => match last_recorded_turn {
            Some(ev) => (
                None,
                fit_last_turn_tier(&wrapper_open, ev, now_ms, RESUME_HARD_TOKEN_CAP),
            ),
            None => (
                None,
                "[CHECKPOINT] none (no checkpoint or recorded turns in primary scope)".to_owned(),
            ),
        },
    };

    let mut sections: Vec<String> = vec![tier1_block];

    // Tier 2: Workspace reality (never dropped for later tiers).
    let workspace_line = fit_workspace_tier(
        &wrapper_open,
        &sections,
        workspace.as_ref(),
        workspace_source,
        req.ctx.workspace_root().is_some(),
        RESUME_HARD_TOKEN_CAP,
    );
    let workspace_included = if let Some(line) = workspace_line {
        sections.push(line);
        true
    } else {
        false
    };

    // Tier 3: Active peer claims — omitted in M2 (arrives in M4b).

    // Tier 4: Anti-patterns / warnings (strictly after Tier 2).
    let mut emitted_anti_patterns: Vec<ItemSummary> = Vec::new();
    let mut tier4_truncated = false;
    if workspace_included && !anti_pattern_candidates.is_empty() {
        let mut ap_lines: Vec<String> = Vec::new();
        for (summary, source_ref) in anti_pattern_candidates {
            let bullet = format_anti_pattern_bullet(&summary, source_ref.as_deref());
            let mut probe_lines = ap_lines.clone();
            probe_lines.push(bullet.clone());
            let probe_section = format!("[ANTI-PATTERNS]\n{}", probe_lines.join("\n"));
            if fits_with_section(
                &wrapper_open,
                &sections,
                &probe_section,
                RESUME_HARD_TOKEN_CAP,
            ) {
                ap_lines.push(bullet);
                emitted_anti_patterns.push(summary);
            } else {
                tier4_truncated = true;
                break;
            }
        }
        if !ap_lines.is_empty() {
            sections.push(format!("[ANTI-PATTERNS]\n{}", ap_lines.join("\n")));
        }
    }

    // Tier 5: L2 drill-down pointers (never added if an earlier tier was budget-truncated).
    let mut emitted_l2_pointers: Vec<EventPointer> = Vec::new();
    if workspace_included && !tier4_truncated && !l2_pointer_candidates.is_empty() {
        let mut ptr_lines: Vec<String> = Vec::new();
        for ptr in l2_pointer_candidates.into_iter().take(32) {
            let bullet = format_l2_pointer_bullet(&ptr);
            let mut probe_lines = ptr_lines.clone();
            probe_lines.push(bullet.clone());
            let probe_section = format!("[L2 POINTERS]\n{}", probe_lines.join("\n"));
            if fits_with_section(
                &wrapper_open,
                &sections,
                &probe_section,
                RESUME_HARD_TOKEN_CAP,
            ) {
                ptr_lines.push(bullet);
                emitted_l2_pointers.push(ptr);
            } else {
                break;
            }
        }
        if !ptr_lines.is_empty() {
            sections.push(format!("[L2 POINTERS]\n{}", ptr_lines.join("\n")));
        }
    }

    let packet_xml = assemble_packet(&wrapper_open, &sections);
    let token_count = TokenCount::estimate(&packet_xml);
    verify_invariant!(
        token_count.0 <= RESUME_HARD_TOKEN_CAP,
        "Resume packet exceeded {RESUME_HARD_TOKEN_CAP}-token hard cap: {}",
        token_count.0
    );

    // 9. Collect deduplicated emitted IDs and record `TraceOpKind::Resume`.
    let mut emitted_ids: Vec<String> = Vec::new();
    let mut seen_emitted: BTreeSet<String> = BTreeSet::new();
    let mut push_emitted = |id: &str| {
        if seen_emitted.insert(id.to_owned()) {
            emitted_ids.push(id.to_owned());
        }
    };
    if let Some(cp) = &checkpoint_summary {
        push_emitted(cp.id.as_str());
    } else if let Some(ev) = last_recorded_turn {
        push_emitted(ev.id.as_str());
    }
    for ap in &emitted_anti_patterns {
        push_emitted(ap.id.as_str());
    }
    for ptr in &emitted_l2_pointers {
        push_emitted(ptr.event_id.as_str());
    }

    let checkpoint_id = checkpoint_summary.as_ref().map(|c| c.id.clone());
    let has_workspace_snapshot = workspace.is_some();
    let elapsed_ms = kernel.clock().monotonic_us().saturating_sub(start_us) as f64 / 1000.0;
    let trace_id = kernel.record_op_trace(RecordOpTraceRequest {
        ctx: req.ctx,
        scope_id: primary_scope,
        latency_ms: elapsed_ms,
        model_id: None,
        payload: OpTracePayload::Resume(ResumeTracePayload {
            checkpoint_id,
            emitted_ids,
            token_count: token_count.0,
            has_workspace_snapshot,
        }),
    })?;

    Ok(ResumeResponse {
        packet_xml,
        token_count,
        checkpoint: checkpoint_summary,
        anti_patterns: emitted_anti_patterns,
        workspace,
        workspace_source,
        l2_pointers: emitted_l2_pointers,
        trace_id,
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
    verify_freshness(kernel, ctx, listed)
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
    let raw = meta
        .get("author_id")
        .or_else(|| meta.get("author"))
        .and_then(Value::as_str)?;
    AuthorId::parse(raw).ok()
}

fn is_prompt_only_event(ev: &EventRecord) -> bool {
    ev.meta.get("capture").and_then(Value::as_str) == Some("prompt_only")
        || ev.meta.get("prompt_only").and_then(Value::as_bool) == Some(true)
}

fn event_pointer_title(ev: &EventRecord) -> String {
    if ev.title == "agent turn"
        && let Some(meta_title) = ev.meta.get("title").and_then(Value::as_str)
        && !meta_title.trim().is_empty()
    {
        return sanitize_inline(meta_title, MAX_EVENT_TITLE_BYTES);
    }
    if !ev.title.trim().is_empty() {
        return sanitize_inline(&ev.title, MAX_EVENT_TITLE_BYTES);
    }
    if !ev.body.trim().is_empty() {
        return sanitize_inline(&ev.body, MAX_EVENT_TITLE_BYTES);
    }
    ev.kind.clone()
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

fn sanitize_inline(text: &str, max_bytes: usize) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.len() <= max_bytes {
        collapsed
    } else {
        compact_snippet(&collapsed, max_bytes)
    }
}

fn normalize_multiline(text: &str) -> String {
    text.replace("\r\n", "\n").trim().to_owned()
}

fn truncate_body_to_tokens(text: &str, max_tokens: u32) -> String {
    if TokenCount::estimate(&format_indented_body(text)).0 <= max_tokens {
        return text.to_owned();
    }
    let max_bytes = usize::try_from(max_tokens)
        .unwrap_or(usize::MAX)
        .saturating_mul(4);
    if max_bytes <= CUT_MARKER.len() {
        return CUT_MARKER[..max_bytes.min(CUT_MARKER.len())].to_owned();
    }

    let mut lo = 0usize;
    let mut hi = max_bytes.saturating_sub(CUT_MARKER.len()).min(text.len());
    let mut best = CUT_MARKER.to_owned();
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let mut end = mid;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        let prefix = text[..end].trim_end();
        let candidate = format!("{prefix}{CUT_MARKER}");
        if TokenCount::estimate(&format_indented_body(&candidate)).0 <= max_tokens {
            best = candidate;
            lo = mid.saturating_add(1);
        } else if mid == 0 {
            break;
        } else {
            hi = mid - 1;
        }
    }
    best
}

fn format_relative_age(now_ms: EpochMs, then_ms: EpochMs) -> String {
    let delta_ms = now_ms.0.saturating_sub(then_ms.0);
    if delta_ms <= 0 {
        return "0s ago".to_owned();
    }
    let secs = delta_ms / 1_000;
    if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3_600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86_400 {
        format!("{}h ago", secs / 3_600)
    } else {
        format!("{}d ago", secs / 86_400)
    }
}

fn format_indented_body(body: &str) -> String {
    if body.trim().is_empty() {
        return "  Body: (empty)".to_owned();
    }
    let mut lines = body.lines();
    let first = lines.next().unwrap_or("");
    let mut out = format!("  Body: {first}");
    for line in lines {
        out.push_str("\n    ");
        out.push_str(line);
    }
    out
}

fn render_checkpoint_block(summary: &ItemSummary, now_ms: EpochMs) -> String {
    let author = summary
        .author_id
        .as_ref()
        .map_or("unknown", AuthorId::as_str);
    let age = format_relative_age(now_ms, summary.updated_at);
    let anchor_suffix = match summary.anchor_status {
        None | Some(AnchorStatus::Current) => "",
        Some(AnchorStatus::Drifted) => " · anchor: drifted",
        Some(AnchorStatus::Unknown) => " · anchor: unknown",
        Some(AnchorStatus::Missing) => " · anchor: missing",
    };
    let header = format!(
        "[CHECKPOINT · {} · author: {} · {}{}]",
        summary.id, author, age, anchor_suffix
    );
    let title_line = format!("  Title: {}", summary.title);
    let body_block = format_indented_body(&summary.body);
    format!("{header}\n{title_line}\n{body_block}")
}

fn fit_checkpoint_tier(
    wrapper_open: &str,
    summary: &mut ItemSummary,
    now_ms: EpochMs,
    hard_cap: u32,
) -> String {
    let block = render_checkpoint_block(summary, now_ms);
    if TokenCount::estimate(&assemble_packet(wrapper_open, std::slice::from_ref(&block))).0
        <= hard_cap
    {
        return block;
    }

    // Multi-line indentation or long headers pushed Tier 1 past 650 tokens; trim body strictly to fit.
    let mut target_tokens = TokenCount::estimate(&summary.body)
        .0
        .min(CHECKPOINT_BODY_MAX_TOKENS)
        .saturating_sub(16);
    loop {
        let trimmed = truncate_body_to_tokens(&summary.body, target_tokens);
        summary.body = trimmed;
        let candidate = render_checkpoint_block(summary, now_ms);
        if TokenCount::estimate(&assemble_packet(
            wrapper_open,
            std::slice::from_ref(&candidate),
        ))
        .0 <= hard_cap
            || target_tokens == 0
        {
            return candidate;
        }
        target_tokens = target_tokens.saturating_sub(16);
    }
}

fn render_last_turn_block(ev: &EventRecord, body: &str, now_ms: EpochMs) -> String {
    let age = format_relative_age(now_ms, ev.event_time);
    let prompt_tag = if is_prompt_only_event(ev) {
        " · prompt-only"
    } else {
        ""
    };
    let header = format!(
        "[CHECKPOINT] none (showing last recorded turn; unverified)\n\
         [LAST RECORDED TURN · {} · author: {} · {}{}]",
        ev.id, ev.author_id, age, prompt_tag
    );
    let title_line = format!("  Title: {}", event_pointer_title(ev));
    let body_block = format_indented_body(body);
    format!("{header}\n{title_line}\n{body_block}")
}

fn fit_last_turn_tier(
    wrapper_open: &str,
    ev: &EventRecord,
    now_ms: EpochMs,
    hard_cap: u32,
) -> String {
    let mut body =
        truncate_body_to_tokens(&normalize_multiline(&ev.body), CHECKPOINT_BODY_MAX_TOKENS);
    let block = render_last_turn_block(ev, &body, now_ms);
    if TokenCount::estimate(&assemble_packet(wrapper_open, std::slice::from_ref(&block))).0
        <= hard_cap
    {
        return block;
    }
    let mut target_tokens = TokenCount::estimate(&body)
        .0
        .min(CHECKPOINT_BODY_MAX_TOKENS)
        .saturating_sub(16);
    loop {
        body = truncate_body_to_tokens(&body, target_tokens);
        let candidate = render_last_turn_block(ev, &body, now_ms);
        if TokenCount::estimate(&assemble_packet(
            wrapper_open,
            std::slice::from_ref(&candidate),
        ))
        .0 <= hard_cap
            || target_tokens == 0
        {
            return candidate;
        }
        target_tokens = target_tokens.saturating_sub(16);
    }
}

fn format_workspace_snapshot(
    snap: &WorkspaceSnapshot,
    source: WorkspaceSource,
    max_status_lines: usize,
    tests_max_bytes: usize,
) -> String {
    let label = match source {
        WorkspaceSource::Reported => "[WORKSPACE (reported)]",
        WorkspaceSource::Live => "[WORKSPACE (live)]",
    };

    let branch_part = match snap
        .branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(branch) => format!(
            "branch: {}",
            sanitize_inline(branch, MAX_WORKSPACE_BRANCH_BYTES)
        ),
        None => match snap
            .head_sha
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(sha) => {
                let short_end = sha.len().min(12);
                let mut end = short_end;
                while end > 0 && !sha.is_char_boundary(end) {
                    end -= 1;
                }
                format!("head: {}", sanitize_inline(&sha[..end], 16))
            }
            None => "branch: unknown".to_owned(),
        },
    };

    let clean_status: Vec<String> = snap
        .status_lines
        .iter()
        .map(|line| sanitize_inline(line, MAX_WORKSPACE_STATUS_LINE_BYTES))
        .filter(|line| !line.is_empty())
        .collect();
    let status_part = if clean_status.is_empty() {
        "status: unknown".to_owned()
    } else if clean_status.len() <= max_status_lines {
        clean_status.join(", ")
    } else if max_status_lines == 0 {
        format!("status: {} changed files", clean_status.len())
    } else {
        let omitted = clean_status.len().saturating_sub(max_status_lines);
        format!(
            "{} (+{omitted} more)",
            clean_status[..max_status_lines].join(", ")
        )
    };

    let tests_part = match snap
        .last_test_summary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(summary) => format!("tests: {}", sanitize_inline(summary, tests_max_bytes)),
        None => "tests: unknown".to_owned(),
    };

    format!("{label} {branch_part} | {status_part} | {tests_part}")
}

fn fit_workspace_tier(
    wrapper_open: &str,
    sections: &[String],
    workspace: Option<&WorkspaceSnapshot>,
    source: Option<WorkspaceSource>,
    has_workspace_root: bool,
    hard_cap: u32,
) -> Option<String> {
    let Some((snap, src)) = workspace.zip(source) else {
        let line = if has_workspace_root {
            "[WORKSPACE (live)] unknown (no git workspace detected)".to_owned()
        } else {
            "[WORKSPACE] unknown (no workspace root bound)".to_owned()
        };
        return fits_with_section(wrapper_open, sections, &line, hard_cap).then_some(line);
    };

    let total_lines = snap.status_lines.len();
    // Try full snapshot first, then progressively reduce status lines to fit under hard_cap.
    let mut try_counts: Vec<usize> = vec![total_lines];
    for cap in [5usize, 3, 2, 1, 0] {
        if cap < total_lines {
            try_counts.push(cap);
        }
    }
    for max_lines in try_counts {
        let candidate = format_workspace_snapshot(snap, src, max_lines, MAX_WORKSPACE_TESTS_BYTES);
        if fits_with_section(wrapper_open, sections, &candidate, hard_cap) {
            return Some(candidate);
        }
    }
    let minimal = format_workspace_snapshot(snap, src, 0, 32);
    fits_with_section(wrapper_open, sections, &minimal, hard_cap).then_some(minimal)
}

fn format_anti_pattern_bullet(summary: &ItemSummary, source_ref: Option<&str>) -> String {
    let tag = match summary.anchor_status {
        None | Some(AnchorStatus::Current) => format!("[{}]", summary.id),
        Some(AnchorStatus::Drifted) => format!("[{} · drifted]", summary.id),
        Some(AnchorStatus::Unknown) => format!("[{} · anchor: unknown]", summary.id),
        Some(AnchorStatus::Missing) => format!("[{} · missing]", summary.id),
    };
    match source_ref {
        Some(src) => format!("  - {tag} {} ({src})", summary.title),
        None => format!("  - {tag} {}", summary.title),
    }
}

fn format_l2_pointer_bullet(ptr: &EventPointer) -> String {
    if ptr.prompt_only {
        format!(
            "  - memory_slice(\"{}\") — {} [prompt-only]",
            ptr.event_id, ptr.title
        )
    } else {
        format!("  - memory_slice(\"{}\") — {}", ptr.event_id, ptr.title)
    }
}

fn assemble_packet(wrapper_open: &str, sections: &[String]) -> String {
    format!("{wrapper_open}{}\n{WRAPPER_CLOSE}", sections.join("\n"))
}

fn fits_with_section(
    wrapper_open: &str,
    sections: &[String],
    candidate: &str,
    hard_cap: u32,
) -> bool {
    let mut probe = Vec::with_capacity(sections.len() + 1);
    probe.extend(sections.iter().cloned());
    probe.push(candidate.to_owned());
    TokenCount::estimate(&assemble_packet(wrapper_open, &probe)).0 <= hard_cap
}
