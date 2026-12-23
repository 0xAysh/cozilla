//! Periodic REM Cross-Session Synthesis batch builder, child-Scope expansion (`D9`), and
//! cycle-rejecting L1->L2 provenance validator (`CON-06`, `CON-06a`, `CUR-02`, `CUR-05`).

use std::collections::{BTreeMap, BTreeSet};

use cz_core::{
    Clock, CurationCursors, CurationItemsRequest, CurationTier, Entropy, EventId, ItemId,
    ItemRecord, Kernel, KernelError, RequestContext, ScopeChainRequest, ScopeId, WorkspaceFs,
};
use serde_json::Value;

use super::strata::{CurationBatch, format_prompt_item, verify_clean_visible_events};
use super::{CurationInputSet, MAX_REM_ITEMS};

const MAX_PROVENANCE_DEPTH: usize = 64;

/// Request for `CodingHarness::prepare_rem_synthesis_batch` (`CON-06a`, `CUR-02`, `CUR-05`, `D9`).
#[derive(Clone, Debug)]
pub struct RemSynthesisRequest {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Scope chain to synthesize (must narrow `ctx.binding()`).
    pub scope_chain: ScopeChainRequest,
    /// Include direct child Scopes of `scope_chain.primary` visible within `ctx.binding()` (`D9`).
    pub include_children: bool,
    /// Maximum active unpinned L1 `Items` (including `session_digest`s) to include (`1..=200`, capped at `200`).
    pub max_items: usize,
}

/// Expand `scope_chain` with direct child Scopes of `scope_chain.primary` permitted by
/// `ctx.binding()` when `include_children` is `true` (`D9`, `CUR-05`).
pub(crate) fn effective_rem_scope_chain<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    include_children: bool,
) -> Result<ScopeChainRequest, KernelError> {
    kernel.resolve_scope_chain(ctx, scope_chain)?;
    if !include_children {
        return Ok(scope_chain.clone());
    }
    let children = kernel.list_child_scopes(ctx, &scope_chain.primary)?;
    let mut effective = scope_chain.clone();
    for child in children {
        if child.id != effective.primary && !effective.extra_roots.contains(&child.id) {
            effective.extra_roots.push(child.id);
        }
    }
    Ok(effective)
}

/// Shared REM batch + trusted `CurationInputSet` planner (`CON-06`, `CUR-02`, `CUR-05`).
pub(crate) fn prepare_rem_batch_plan<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    req: RemSynthesisRequest,
) -> Result<(CurationBatch, CurationInputSet), KernelError> {
    if req.max_items == 0 {
        return Err(KernelError::InvalidInput(
            "rem synthesis max_items must be >= 1".to_owned(),
        ));
    }
    let limit = req.max_items.min(MAX_REM_ITEMS);
    let effective_chain =
        effective_rem_scope_chain(kernel, &req.ctx, &req.scope_chain, req.include_children)?;
    let resolved_scopes = kernel.resolve_scope_chain(&req.ctx, &effective_chain)?;

    let cursors = kernel
        .read_curation_state(&req.scope_chain.primary)?
        .as_ref()
        .map(CurationCursors::from)
        .unwrap_or_default();

    let existing_items = kernel.list_curation_items(CurationItemsRequest {
        ctx: req.ctx,
        scope_chain: effective_chain.clone(),
        limit,
    })?;

    let prompt_payload = render_rem_prompt(
        &effective_chain.primary,
        &resolved_scopes,
        req.include_children,
        &existing_items,
    );
    let item_ids = existing_items.iter().map(|it| it.id.clone()).collect();

    Ok((
        CurationBatch {
            tier: CurationTier::RemSynthesis,
            events: Vec::new(),
            existing_items,
            prompt_payload,
        },
        CurationInputSet {
            tier: CurationTier::RemSynthesis,
            scope_chain: effective_chain,
            expected_cursors: cursors,
            since_lamport_ts: cursors.last_curated_lamport_ts,
            event_ids: Vec::new(),
            item_ids,
        },
    ))
}

fn render_rem_prompt(
    primary_scope: &ScopeId,
    resolved_scopes: &[ScopeId],
    include_children: bool,
    items: &[ItemRecord],
) -> String {
    let mut out = String::new();
    out.push_str(
        "# Cozilla Continual Learning — Tier 2 REM Cross-Session Synthesis\n\
         Respond with strict JSON `{\"deltas\": [...], \"policy_candidate\": null}`.\n\
         Rules:\n\
         1. Emit at most 24 deltas using `rem_state_merge` or `rem_playbook_merge`.\n\
         2. Perform contradiction surgery (`corrects_id` / `supersedes_id`), merge overlapping narrow playbooks into crisp invariants, and propose cross-Scope promotions (`target_scope`) only when >= 2 independent Origin Roots support the lesson.\n\
         3. Every `source_ids` entry MUST cite a listed clean `it_*` ID. Never invent IDs or include identity/approval fields.\n",
    );
    out.push_str("\n## Scope\n");
    let scope_list: Vec<&str> = resolved_scopes.iter().map(ScopeId::as_str).collect();
    out.push_str(&format!(
        "- primary_scope: {}\n- resolved_scopes: {}\n- include_children: {}\n- tier: rem_synthesis\n",
        primary_scope.as_str(),
        scope_list.join(", "),
        include_children
    ));

    out.push_str("\n## Active L1 Items & Session Digests\n");
    if items.is_empty() {
        out.push_str("(none)\n");
    } else {
        for item in items {
            out.push_str(&format_prompt_item(item));
        }
    }
    out
}

/// Precomputed clean L1 provenance map for validating direct and reserved REM deltas.
pub(crate) struct RemProvenanceContext {
    clean_l1_ids: BTreeSet<String>,
}

impl RemProvenanceContext {
    pub(crate) fn is_clean_l1_item(&self, id: &str) -> bool {
        self.clean_l1_ids.contains(id)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VisitState {
    Visiting,
    Clean,
    Dirty,
}

/// Build the verified clean L1 Item set over `scope_chain`, combining `Kernel::list_curation_items`
/// with a cycle-rejecting DFS fallback when more than `200` unpinned Items exist in `visible_items`.
pub(crate) fn build_rem_provenance_context<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    resolved_scopes: &[ScopeId],
    visible_items: &BTreeMap<ItemId, ItemRecord>,
) -> Result<RemProvenanceContext, KernelError> {
    let kernel_clean = kernel.list_curation_items(CurationItemsRequest {
        ctx: ctx.clone(),
        scope_chain: scope_chain.clone(),
        limit: MAX_REM_ITEMS,
    })?;
    let mut clean_l1_ids: BTreeSet<String> = kernel_clean
        .into_iter()
        .map(|it| it.id.as_str().to_owned())
        .collect();

    // If the Scope holds > 200 unpinned Items, check any remaining unpinned Items via per-Scope
    // `list_curation_items` or explicit DFS over clean visible L2 Events.
    let unpinned_total = visible_items.values().filter(|it| !it.pinned).count();
    if unpinned_total > clean_l1_ids.len() {
        let mut extra_events = BTreeSet::new();
        let mut extra_event_vec = Vec::new();
        for item in visible_items.values() {
            if item.pinned || clean_l1_ids.contains(item.id.as_str()) {
                continue;
            }
            for src in &item.source_ids {
                if src.starts_with("ev_")
                    && let Ok(ev_id) = EventId::parse(src.as_str())
                    && extra_events.insert(ev_id.clone())
                {
                    extra_event_vec.push(ev_id);
                }
            }
        }
        let clean_events = verify_clean_visible_events(
            kernel,
            ctx,
            scope_chain,
            resolved_scopes,
            &extra_event_vec,
        )?;
        let by_str: BTreeMap<&str, &ItemRecord> = visible_items
            .values()
            .map(|it| (it.id.as_str(), it))
            .collect();
        let mut states: BTreeMap<String, VisitState> = clean_l1_ids
            .iter()
            .map(|id| (id.clone(), VisitState::Clean))
            .collect();

        for item in visible_items.values() {
            if !item.pinned
                && !clean_l1_ids.contains(item.id.as_str())
                && dfs_item_clean(item.id.as_str(), &by_str, &clean_events, &mut states, 0)
            {
                clean_l1_ids.insert(item.id.as_str().to_owned());
            }
        }
    }

    Ok(RemProvenanceContext { clean_l1_ids })
}

fn dfs_item_clean(
    id: &str,
    items: &BTreeMap<&str, &ItemRecord>,
    clean_events: &BTreeSet<String>,
    states: &mut BTreeMap<String, VisitState>,
    depth: usize,
) -> bool {
    if depth > MAX_PROVENANCE_DEPTH {
        return false;
    }
    if let Some(&state) = states.get(id) {
        return state == VisitState::Clean;
    }
    let Some(item) = items.get(id) else {
        states.insert(id.to_owned(), VisitState::Dirty);
        return false;
    };
    if item.pinned || item.source_ids.is_empty() {
        states.insert(id.to_owned(), VisitState::Dirty);
        return false;
    }
    states.insert(id.to_owned(), VisitState::Visiting);
    let mut ok = true;
    for src in &item.source_ids {
        let branch_ok = if src.starts_with("ev_") {
            clean_events.contains(src.as_str())
        } else if src.starts_with("it_") {
            dfs_item_clean(src.as_str(), items, clean_events, states, depth + 1)
        } else {
            false
        };
        if !branch_ok {
            ok = false;
            break;
        }
    }
    states.insert(
        id.to_owned(),
        if ok {
            VisitState::Clean
        } else {
            VisitState::Dirty
        },
    );
    ok
}

/// Reject cyclic or self-contradictory REM provenance, lineage, and dependency graphs (`CUR-02`).
pub(crate) fn verify_rem_delta_provenance_and_cycles(
    rem_ctx: &RemProvenanceContext,
    visible_items: &BTreeMap<ItemId, ItemRecord>,
    source_ids: &[String],
    supersedes_id: Option<&ItemId>,
    corrects_id: Option<&ItemId>,
    relies_on: &[ItemId],
) -> Result<(), KernelError> {
    let by_str: BTreeMap<&str, &ItemRecord> = visible_items
        .values()
        .map(|it| (it.id.as_str(), it))
        .collect();

    // 1. Verify every `it_*` in `source_ids` has an acyclic `source_ids` ancestry in `visible_items`.
    for src in source_ids {
        if src.starts_with("it_") {
            if !rem_ctx.is_clean_l1_item(src.as_str()) {
                return Err(KernelError::InvalidInput(format!(
                    "REM source Item '{src}' lacks clean acyclic L2 provenance"
                )));
            }
            let mut visiting = BTreeSet::new();
            let mut memo = BTreeSet::new();
            ensure_acyclic_source_ancestry(src.as_str(), &by_str, &mut visiting, &mut memo, 0)?;
        }
    }

    // 2. A `CORRECT` (`corrects_id`) refutes `bad_id` as wrong when recorded: neither `bad_id`
    //    itself nor an Item whose provenance depends on `bad_id` may be cited as supporting evidence.
    if let Some(bad_id) = corrects_id {
        for src in source_ids {
            if src == bad_id.as_str()
                || (src.starts_with("it_")
                    && provenance_reaches(src.as_str(), bad_id.as_str(), &by_str, 0))
            {
                return Err(KernelError::InvalidInput(format!(
                    "cyclic REM correction: cannot cite refuted Item '{bad_id}' (via '{src}') as supporting provenance"
                )));
            }
        }
    }

    // 3. `relies_on` dependencies must be acyclic and must never transitively depend on an Item
    //    that this delta supersedes or corrects.
    let retired_target = supersedes_id.or(corrects_id).map(ItemId::as_str);
    for dep in relies_on {
        let mut visiting = BTreeSet::new();
        ensure_acyclic_relies_on(dep.as_str(), retired_target, &by_str, &mut visiting, 0)?;
    }

    Ok(())
}

fn ensure_acyclic_source_ancestry<'a>(
    id: &'a str,
    items: &BTreeMap<&'a str, &'a ItemRecord>,
    visiting: &mut BTreeSet<&'a str>,
    verified: &mut BTreeSet<&'a str>,
    depth: usize,
) -> Result<(), KernelError> {
    if depth > MAX_PROVENANCE_DEPTH {
        return Err(KernelError::InvalidInput(
            "REM source_ids provenance depth exceeded 64".to_owned(),
        ));
    }
    if verified.contains(id) {
        return Ok(());
    }
    if !visiting.insert(id) {
        return Err(KernelError::InvalidInput(format!(
            "cyclic REM provenance reference detected at '{id}'"
        )));
    }
    if let Some(item) = items.get(id) {
        for src in &item.source_ids {
            if src.starts_with("it_") {
                ensure_acyclic_source_ancestry(src.as_str(), items, visiting, verified, depth + 1)?;
            }
        }
    }
    visiting.remove(id);
    verified.insert(id);
    Ok(())
}

fn provenance_reaches(
    start: &str,
    needle: &str,
    items: &BTreeMap<&str, &ItemRecord>,
    depth: usize,
) -> bool {
    if depth > MAX_PROVENANCE_DEPTH {
        return true;
    }
    if start == needle {
        return true;
    }
    let Some(item) = items.get(start) else {
        return false;
    };
    if item
        .supersedes_id
        .as_ref()
        .is_some_and(|sup| sup.as_str() == needle)
    {
        return true;
    }
    for dep in extract_stored_relies_on(item) {
        if dep == needle || provenance_reaches(dep, needle, items, depth + 1) {
            return true;
        }
    }
    for src in &item.source_ids {
        if src == needle
            || (src.starts_with("it_")
                && provenance_reaches(src.as_str(), needle, items, depth + 1))
        {
            return true;
        }
    }
    false
}

fn ensure_acyclic_relies_on<'a>(
    id: &'a str,
    retired_target: Option<&str>,
    items: &BTreeMap<&'a str, &'a ItemRecord>,
    visiting: &mut BTreeSet<&'a str>,
    depth: usize,
) -> Result<(), KernelError> {
    if depth > MAX_PROVENANCE_DEPTH {
        return Err(KernelError::InvalidInput(
            "REM relies_on dependency depth exceeded 64".to_owned(),
        ));
    }
    if retired_target == Some(id) {
        return Err(KernelError::InvalidInput(format!(
            "cyclic REM dependency: relies_on chain reaches superseded/corrected target '{id}'"
        )));
    }
    if !visiting.insert(id) {
        return Err(KernelError::InvalidInput(format!(
            "cyclic REM relies_on dependency detected at '{id}'"
        )));
    }
    if let Some(item) = items.get(id) {
        for next in extract_stored_relies_on(item) {
            ensure_acyclic_relies_on(next, retired_target, items, visiting, depth + 1)?;
        }
    }
    visiting.remove(id);
    Ok(())
}

fn extract_stored_relies_on(item: &ItemRecord) -> Vec<&str> {
    item.meta
        .get("relies_on")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}
