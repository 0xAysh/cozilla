//! Two-Zone KV-cache Zone 1 `L0 TOC` compiler with pull-verified Pin invalidation (`ZON-01`, `ZON-02`, `CON-10`).
//!
//! Phase A only: every read goes through `Kernel` scoped reads; persistence is the caller's
//! `commit_zone1` / `commit_recall`.

use cz_core::{
    AnchorStatus, Clock, CommitZone1Request, Entropy, EpochMs, ItemId, ItemRecord, Kernel,
    KernelError, ListItemsRequest, RequestContext, ScopeChainRequest, ScopeId, Sha256Hex,
    TokenCount, WorkspaceFs, Zone1CommitUpdate, compact_snippet, verify_invariant,
};
use sha2::{Digest, Sha256};

use crate::anchors::{AnchorVerdict, verify_capped, verify_capped_reusing};
use crate::types::{GatePolicy, OverflowWarning, Zone1Packet, Zone1Request};

const ZONE1_MAX_TOKENS: u32 = 800;
const ZONE1_PIN_BUDGET_TOKENS: u32 = 680;
const ZONE1_SCOPE_LABEL_MAX_BYTES: usize = 96;
/// Overflow `suggested_unpin_ids` rank by citations in this window (`ZON-01`).
const CITATION_WINDOW_MS: i64 = 30 * 86_400_000;
/// Page size for loading visible Pins (the `list_items` maximum).
const PIN_PAGE_LIMIT: usize = 500;
/// Conflict retries after the first attempt (`CON-06`: at most 4 attempts in total).
pub(crate) const MAX_CONFLICT_RETRIES: usize = 3;

/// Format raw count to leading power-of-ten bucket (`CON-10`, `P6`).
fn bucket_count(n: usize) -> String {
    match n {
        0 => "0".to_owned(),
        1..=9 => "1+".to_owned(),
        10..=99 => "10+".to_owned(),
        100..=999 => "100+".to_owned(),
        1_000..=9_999 => "1k+".to_owned(),
        10_000..=99_999 => "10k+".to_owned(),
        100_000..=999_999 => "100k+".to_owned(),
        _ => "1m+".to_owned(),
    }
}

/// Read-consistent Zone 1 outcome of one Phase A attempt.
pub(crate) struct Zone1Plan {
    /// Packet as returned to the caller (empty TOC when warm).
    pub(crate) packet: Zone1Packet,
    /// Session state update to persist when Zone 1 recompiled for a bound Session.
    pub(crate) update: Option<Zone1CommitUpdate>,
}

/// Inspect warm state and, when cold or invalidated, recompile Zone 1 from scoped reads (`ZON-01`, `ZON-02`).
pub(crate) fn prepare_zone1<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    force_cold_refresh: bool,
    policy: &GatePolicy,
) -> Result<Zone1Plan, KernelError> {
    let now_ms = kernel.clock().now_ms();
    let status = kernel.inspect_zone1_state(ctx, scope_chain)?;
    let resolved_scopes = status.resolved_scopes;
    let current_chain_hash = status.scope_chain_hash;

    // Pull-verified Pin invalidation (ZON-02, RT-29): `inspect_zone1_state` checks ONLY the
    // previously rendered Pin IDs (zero full Pin body scan on a warm turn). When the cache would
    // otherwise stay warm, re-verify anchored rendered pins (capped at 12 anchored pins in render
    // order) so any anchor flipping `Missing` triggers immediate critical invalidation (`ZON-02`
    // condition 2); a rendered anchored pin left unverified by the cap forces a recompile.
    let mut critical_invalidation = false;
    let mut warm_check = None;
    if ctx.session_id().is_some()
        && let Some(warm) = status.warm
    {
        let pin_vanished = status.any_rendered_pin_missing;
        if pin_vanished {
            critical_invalidation = true;
        }
        // Full scope-chain change check (ZON-02, RT-26).
        let chain_changed = warm.scope_chain_hash.as_ref() != Some(&current_chain_hash);
        // Cold-cache TTL measured from last_turn_at (ZON-02).
        let ttl_ms = i64::try_from(policy.cold_cache_ttl_sec)
            .unwrap_or(300)
            .saturating_mul(1000);
        let cache_expired = warm
            .last_turn_at
            .is_some_and(|lt| now_ms.0.saturating_sub(lt.0) >= ttl_ms);

        if !force_cold_refresh && !pin_vanished && !chain_changed && !cache_expired {
            let check = verify_capped(kernel, ctx, scope_chain, &warm.pinned_ids)?;
            if check.any_missing() {
                critical_invalidation = true;
            }
            if check.any_missing() || check.any_unverified() {
                warm_check = Some(check);
            } else {
                return Ok(Zone1Plan {
                    packet: Zone1Packet {
                        toc_markdown: String::new(),
                        token_count: TokenCount(0),
                        zone1_hash: warm.zone1_hash,
                        pinned_ids: warm.pinned_ids,
                        recompiled: false,
                        critical_invalidation: false,
                        overflow_warning: None,
                    },
                    update: None,
                });
            }
        }
    }

    // Recompile Zone 1 deterministically (ZON-01, CON-10).
    let pinned_rows = load_visible_pins(kernel, ctx, scope_chain)?;

    // Verify anchored pins, capped at the first 12 anchored pins in render order (`ZON-01`,
    // `ANC-01`), reusing verdicts from the warm check above. `Missing` pins are invalidated;
    // anchored pins past the cap are never rendered unchecked and surface as omitted.
    let pin_ids: Vec<ItemId> = pinned_rows.iter().map(|p| p.id.clone()).collect();
    let pin_check = verify_capped_reusing(
        kernel,
        ctx,
        scope_chain,
        &pin_ids,
        &warm_check.unwrap_or_default(),
    )?;

    let mut missing_pin_ids: Vec<ItemId> = Vec::new();
    let mut unverified_pin_ids: Vec<ItemId> = Vec::new();
    let mut active_pins: Vec<&ItemRecord> = Vec::with_capacity(pinned_rows.len());
    for pin in &pinned_rows {
        match pin_check.verdict(&pin.id) {
            AnchorVerdict::Verified(f) if f.status == AnchorStatus::Missing => {
                missing_pin_ids.push(pin.id.clone());
            }
            AnchorVerdict::Unverified => unverified_pin_ids.push(pin.id.clone()),
            AnchorVerdict::Verified(_) | AnchorVerdict::Unanchored => active_pins.push(pin),
        }
    }
    if !missing_pin_ids.is_empty() {
        critical_invalidation = true;
    }
    let invalidated_line = (!missing_pin_ids.is_empty()).then(|| {
        let ids = missing_pin_ids
            .iter()
            .map(ItemId::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "[INVALIDATED PIN] {ids} — anchored evidence missing; re-verify before relying on it"
        )
    });

    let scope_chain_label = format_bounded_scope_label(&resolved_scopes);

    let header_placeholder = format!(
        "<!-- MEM L0 TOC (scope: {scope_chain_label} · hash: 000000000000) -->\n## Hard Invariants\n"
    );
    let footer = "\n<!-- /MEM L0 TOC -->";

    // Pack pinned items greedily within <= 680 tokens (reserving >= 120 tokens for Memory Map).
    let mut invariant_lines: Vec<String> = Vec::new();
    let mut included_pinned_ids: Vec<ItemId> = Vec::new();
    let mut omitted_pinned_ids: Vec<ItemId> = Vec::new();

    let mut running_text = header_placeholder;
    for pin in &active_pins {
        let compact_body = compact_snippet(&pin.body, 200);
        let compact_title = compact_snippet(&pin.title, 100);
        let line = if compact_body.is_empty() {
            format!(
                "- [{} · {} · {}] {}",
                pin.kind, pin.scope_id, pin.id, compact_title
            )
        } else {
            format!(
                "- [{} · {} · {}] {}: {}",
                pin.kind, pin.scope_id, pin.id, compact_title, compact_body
            )
        };

        let mut candidate_text = running_text.clone();
        candidate_text.push_str(&line);
        candidate_text.push('\n');

        if TokenCount::estimate(&candidate_text).0 <= ZONE1_PIN_BUDGET_TOKENS {
            running_text = candidate_text;
            invariant_lines.push(line);
            included_pinned_ids.push(pin.id.clone());
        } else {
            omitted_pinned_ids.push(pin.id.clone());
        }
    }

    let mut active_map_lines = build_memory_map(kernel, ctx, scope_chain)?;

    // Assemble complete lines strictly within <= 800 tokens (never truncating mid-line so pinned_ids == rendered pins).
    let body_section = loop {
        let inv_str = if invariant_lines.is_empty() {
            "- (none)".to_owned()
        } else {
            invariant_lines.join("\n")
        };
        let map_str = if active_map_lines.is_empty() {
            "- (none)".to_owned()
        } else {
            active_map_lines.join("\n")
        };
        let body = match &invalidated_line {
            Some(note) => {
                format!("## Hard Invariants\n{inv_str}\n\n## Memory Map\n{map_str}\n\n{note}")
            }
            None => format!("## Hard Invariants\n{inv_str}\n\n## Memory Map\n{map_str}"),
        };
        let full_probe = format!(
            "<!-- MEM L0 TOC (scope: {scope_chain_label} · hash: 000000000000) -->\n{body}{footer}"
        );
        if TokenCount::estimate(&full_probe).0 <= ZONE1_MAX_TOKENS {
            break body;
        }
        if active_map_lines.len() > 1 {
            active_map_lines.pop();
        } else if !invariant_lines.is_empty() {
            invariant_lines.pop();
            if let Some(removed_id) = included_pinned_ids.pop() {
                omitted_pinned_ids.insert(0, removed_id);
            }
        } else if !active_map_lines.is_empty() {
            active_map_lines.clear();
        } else {
            break body;
        }
    };

    // Canonical hash over placeholder TOC so header hash_12 == &zone1_hash[..12] consistently.
    let canonical_input = format!(
        "<!-- MEM L0 TOC (scope: {scope_chain_label} · hash: 000000000000) -->\n{body_section}{footer}"
    );
    let zone1_hash = sha256_hex(canonical_input.as_bytes());
    let hash_12 = &zone1_hash.as_str()[..12];
    let toc_markdown = format!(
        "<!-- MEM L0 TOC (scope: {scope_chain_label} · hash: {hash_12}) -->\n{body_section}{footer}"
    );
    let token_count = TokenCount::estimate(&toc_markdown);
    verify_invariant!(
        token_count.0 <= ZONE1_MAX_TOKENS,
        "Zone 1 L0 TOC exceeded 800 token cap: {}",
        token_count.0
    );
    verify_invariant!(
        included_pinned_ids
            .iter()
            .all(|id| !missing_pin_ids.contains(id)),
        "Zone 1 must never render a Missing-anchored pin in Hard Invariants"
    );

    omitted_pinned_ids.extend(unverified_pin_ids);
    let overflow_warning = if omitted_pinned_ids.is_empty() {
        None
    } else {
        let all_pin_ids: Vec<ItemId> = active_pins.iter().map(|p| p.id.clone()).collect();
        let cite_counts = kernel.citation_counts_for_items(
            ctx,
            scope_chain,
            &all_pin_ids,
            EpochMs(now_ms.0.saturating_sub(CITATION_WINDOW_MS)),
        )?;
        let mut ranked: Vec<(usize, ItemId)> = all_pin_ids
            .into_iter()
            .map(|id| (cite_counts.get(&id).copied().unwrap_or(0), id))
            .collect();
        ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let suggested_unpin_ids = ranked.into_iter().take(5).map(|(_, id)| id).collect();
        Some(OverflowWarning {
            omitted_pinned_ids,
            suggested_unpin_ids,
        })
    };

    let update = ctx.session_id().map(|_| Zone1CommitUpdate {
        zone1_hash: zone1_hash.clone(),
        pinned_ids: included_pinned_ids.clone(),
        scope_chain_hash: current_chain_hash,
        compiled_at: now_ms,
        expected_prev_compiled_at: status.observed_zone1_compiled_at,
    });

    Ok(Zone1Plan {
        packet: Zone1Packet {
            toc_markdown,
            token_count,
            zone1_hash,
            pinned_ids: included_pinned_ids,
            recompiled: true,
            critical_invalidation,
            overflow_warning,
        },
        update,
    })
}

/// Standalone Zone 1 compile: Phase A reads, then `commit_zone1` with the `CON-06` retry loop.
///
/// On `Conflict` (a rendered Pin vanished before commit) the plan is discarded and rebuilt from
/// fresh reads (at most `MAX_CONFLICT_RETRIES` retries, then `Conflict`); on `Busy` the
/// read-consistent packet is returned without persisting it.
pub(crate) fn compile_zone1<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    policy: &GatePolicy,
    req: Zone1Request,
) -> Result<Zone1Packet, KernelError> {
    compile_zone1_attempts(kernel, policy, req, |_, commit_req| {
        kernel.commit_zone1(commit_req)
    })
}

/// Test-only seam between Phase A and commit: `hook(attempt, &request)` may mutate the store
/// (racing writer) and/or return an error that replaces the real commit result.
#[cfg(test)]
fn compile_zone1_with_hooks<C, F, E, Hook>(
    kernel: &Kernel<C, F, E>,
    policy: &GatePolicy,
    req: Zone1Request,
    mut hook: Hook,
) -> Result<Zone1Packet, KernelError>
where
    C: Clock,
    F: WorkspaceFs,
    E: Entropy,
    Hook: FnMut(usize, &CommitZone1Request) -> Option<KernelError>,
{
    compile_zone1_attempts(kernel, policy, req, |attempt, commit_req| {
        match hook(attempt, &commit_req) {
            Some(err) => Err(err),
            None => kernel.commit_zone1(commit_req),
        }
    })
}

/// Retry loop over Phase A + one commit attempt (`commit(attempt, request)`).
fn compile_zone1_attempts<C, F, E, Commit>(
    kernel: &Kernel<C, F, E>,
    policy: &GatePolicy,
    req: Zone1Request,
    mut commit: Commit,
) -> Result<Zone1Packet, KernelError>
where
    C: Clock,
    F: WorkspaceFs,
    E: Entropy,
    Commit: FnMut(usize, CommitZone1Request) -> Result<(), KernelError>,
{
    let mut attempt = 0;
    loop {
        let plan = prepare_zone1(
            kernel,
            &req.ctx,
            &req.scope_chain,
            req.force_cold_refresh,
            policy,
        )?;
        let Some(update) = plan.update else {
            return Ok(plan.packet);
        };
        match commit(
            attempt,
            CommitZone1Request {
                ctx: req.ctx.clone(),
                scope_chain: req.scope_chain.clone(),
                update,
            },
        ) {
            Ok(()) | Err(KernelError::Busy(_)) => return Ok(plan.packet),
            Err(KernelError::Conflict(_)) if attempt < MAX_CONFLICT_RETRIES => attempt += 1,
            Err(err) => return Err(err),
        }
    }
}

/// Load every visible Pin in Zone 1 order `(scope_depth ASC, updated_at DESC, id ASC)`.
///
/// Single seam for the pin read so keyset pagination of `list_items` only changes this function.
fn load_visible_pins<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
) -> Result<Vec<ItemRecord>, KernelError> {
    // v3 Zone 1 examined every Pin, so page until exhausted rather than truncating at one page.
    let mut pins = Vec::new();
    let mut cursor = None;
    loop {
        let page = kernel.list_items(ListItemsRequest {
            ctx: ctx.clone(),
            scope_chain: scope_chain.clone(),
            kind: None,
            pinned: Some(true),
            cursor,
            limit: PIN_PAGE_LIMIT,
            as_of: None,
            include_historical: false,
        })?;
        pins.extend(page.items);
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => return Ok(pins),
        }
    }
}

fn build_memory_map<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
) -> Result<Vec<String>, KernelError> {
    let report = kernel.scope_stats(ctx, scope_chain)?;
    let mut lines = Vec::with_capacity(report.scopes.len());
    for stats in report.scopes {
        let item_bucket = bucket_count(stats.item_count);
        let event_bucket = bucket_count(stats.event_count);
        let scope_disp = compact_snippet(stats.scope_id.as_str(), 48);
        if stats.top_tokens.is_empty() {
            lines.push(format!(
                "- {scope_disp}: {item_bucket} items, {event_bucket} events"
            ));
        } else {
            lines.push(format!(
                "- {scope_disp}: {item_bucket} items, {event_bucket} events ({})",
                stats.top_tokens.join(", ")
            ));
        }
    }
    Ok(lines)
}

fn format_bounded_scope_label(resolved_scopes: &[(ScopeId, usize)]) -> String {
    let full = resolved_scopes
        .iter()
        .map(|(s, _)| s.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    if full.len() <= ZONE1_SCOPE_LABEL_MAX_BYTES {
        return full;
    }
    let primary = resolved_scopes
        .first()
        .map(|(s, _)| s.as_str())
        .unwrap_or("unknown");
    let primary_cut = compact_snippet(primary, 64);
    let extra_count = resolved_scopes.len().saturating_sub(1);
    if extra_count > 0 {
        format!("{primary_cut} (+{extra_count} scopes)")
    } else {
        primary_cut
    }
}

fn sha256_hex(bytes: &[u8]) -> Sha256Hex {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    Sha256Hex::from_digest(hasher.finalize().into())
}

#[cfg(test)]
mod tests;
