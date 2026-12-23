//! Outcome-driven review planning (Pin candidates, `hurt >= 2` Provisional review) and
//! cross-Scope promotion proposals (`CON-06`, `CON-06a`, `CUR-05`, `R7`, `R15`, `R16`).
//!
//! Pure synchronous Rust built strictly on `cz-core`'s public `Kernel` interface: zero direct
//! SQLite access, zero network calls, zero deletions, and zero privileged approval tokens.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use cz_core::{
    Clock, Entropy, EventId, GetEventsRequest, InboxRequest, ItemId, ItemRecord, ItemStatus,
    ItemUtility, Kernel, KernelError, RequestContext, SaveItemRequest, ScopeChainRequest, ScopeId,
    TrustTier, WorkspaceFs,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::salience::{SalienceConfig, utility_salience_multiplier};

use super::curator_write_context;
use super::surprise::collect_all_visible_items;

/// Default minimum `cited_count + helped_count` required to propose an Item for Pin review (`CUR-05`).
pub const DEFAULT_PIN_MIN_USEFUL: u64 = 2;
/// Default minimum `hurt_count` required to surface a Provisional Item for review (`CUR-05`, `R15`).
pub const DEFAULT_HURT_REVIEW_THRESHOLD: u64 = 2;
/// Canonical protected global learnings Scope ID (`CUR-05`, `R16`).
pub const LEARNINGS_GLOBAL_SCOPE: &str = "learnings:global";
/// Minimum independent `Origin Root`s across distinct child Scopes for cross-Scope promotion.
pub const MIN_PROMOTION_ROOTS: usize = 2;
/// Maximum resolved Scope Chain length enforced by `cz-core` (`CON-06`, `R16`).
pub const MAX_SCOPE_CHAIN_LEN: usize = 32;

const MAX_UTILITY_BATCH: usize = 500;
const INBOX_DEDUP_LIMIT: usize = 5_000;
const PROPOSAL_TYPE_PIN: &str = "pin_candidate";
const PROPOSAL_TYPE_PROMOTE: &str = "cross_scope_promotion";
const PIN_PROPOSAL_KIND: &str = "pin_proposal";

/// Serializes in-process check-then-save proposal writes so concurrent threads cannot insert
/// duplicate `(target_scope, dedup_key)` rows (`CUR-05`, `R15`, `R16`).
static PROPOSAL_WRITE_GUARD: Mutex<()> = Mutex::new(());

/// Parameters controlling outcome-utility review planning (`CUR-05`, `R15`).
#[derive(Clone, Debug, PartialEq)]
pub struct OutcomeReviewConfig {
    /// Minimum `cited_count + helped_count` required to propose an unpinned active Item for pinning.
    pub min_useful_for_pin: u64,
    /// Minimum `hurt_count` required to surface a Provisional active Item for review.
    pub hurt_review_threshold: u64,
    /// Salience parameters reused from `M4b` (`crate::utility_salience_multiplier`).
    pub salience: SalienceConfig,
}

impl Default for OutcomeReviewConfig {
    fn default() -> Self {
        Self {
            min_useful_for_pin: DEFAULT_PIN_MIN_USEFUL,
            hurt_review_threshold: DEFAULT_HURT_REVIEW_THRESHOLD,
            salience: SalienceConfig::default(),
        }
    }
}

impl OutcomeReviewConfig {
    /// Validate thresholds and salience parameters.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.min_useful_for_pin == 0 {
            return Err(KernelError::InvalidInput(
                "outcome review min_useful_for_pin must be >= 1".to_owned(),
            ));
        }
        if self.hurt_review_threshold == 0 {
            return Err(KernelError::InvalidInput(
                "outcome review hurt_review_threshold must be >= 1".to_owned(),
            ));
        }
        self.salience.validate()
    }
}

/// Request for `plan_outcome_reviews` and `propose_outcome_reviews` (`CUR-05`, `R15`).
#[derive(Clone, Debug)]
pub struct OutcomeReviewRequest {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Scope chain to inspect (must narrow `ctx.binding()`).
    pub scope_chain: ScopeChainRequest,
    /// Thresholds and salience configuration.
    pub config: OutcomeReviewConfig,
}

/// Unpinned active Item elevated by `cited`/`helped` outcomes and proposed for `Zone 1` pinning.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PinCandidate {
    /// Target active `ItemId`.
    pub item_id: ItemId,
    /// Owning Scope of the target Item.
    pub scope_id: ScopeId,
    /// Target Item title.
    pub title: String,
    /// Outcome counters read from `Kernel::get_item_utility`.
    pub utility: ItemUtility,
    /// Computed `M4b` ACT-R/FSRS salience multiplier at `kernel.clock().now_ms()`.
    pub salience_multiplier: f64,
}

/// Provisional active Item with `hurt_count >= threshold` surfaced for `PostMortem` / inbox review.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HurtReviewCandidate {
    /// Flagged Provisional `ItemId`.
    pub item_id: ItemId,
    /// Owning Scope of the flagged Item.
    pub scope_id: ScopeId,
    /// Flagged Item title.
    pub title: String,
    /// Outcome counters read from `Kernel::get_item_utility`.
    pub utility: ItemUtility,
    /// Computed `M4b` ACT-R/FSRS salience multiplier at `kernel.clock().now_ms()`.
    pub salience_multiplier: f64,
}

/// Pure read-only outcome review plan (`CUR-05`, `R15`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct OutcomeReviewPlan {
    /// Eligible unpinned active Items sorted by `(salience_multiplier DESC, useful DESC, item_id ASC)`.
    pub pin_candidates: Vec<PinCandidate>,
    /// Provisional active Items with `hurt >= threshold`, sorted by `(hurt DESC, salience ASC, item_id ASC)`.
    pub hurt_review_items: Vec<HurtReviewCandidate>,
}

/// Result of proposing deduplicated Pin review Items into `mem inbox` Quarantine (`CUR-05`, `R15`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomeReviewReport {
    /// Newly saved quarantined pin-candidate proposal `ItemId`s.
    pub proposed_pins: Vec<ItemId>,
    /// Target `ItemId`s skipped because a matching proposal already exists in Quarantine or active state.
    pub skipped_duplicates: Vec<ItemId>,
    /// Provisional active `ItemId`s surfaced with `hurt >= threshold` (never deleted).
    pub hurt_review_items: Vec<ItemId>,
}

/// Request for `plan_cross_scope_promotions` and `propose_cross_scope_promotions` (`CUR-05`, `R16`).
#[derive(Clone, Debug)]
pub struct CrossScopePromotionRequest {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Parent Scope chain to promote into (must narrow `ctx.binding()`).
    pub scope_chain: ScopeChainRequest,
    /// Inspect bound direct children of `scope_chain.primary` via `list_child_scopes` (`D9`).
    pub include_children: bool,
}

/// One consolidated cross-Scope promotion proposal targeting a single parent/global Scope (`R16`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossScopePromotionCandidate {
    /// Destination Scope (`scope_chain.primary` or bound `learnings:global`).
    pub target_scope: ScopeId,
    /// Normalized lesson grouping key derived from child titles.
    pub lesson_key: String,
    /// Representative Item kind for the consolidated copy.
    pub kind: String,
    /// Representative Item title.
    pub title: String,
    /// Consolidated body text referencing supporting child lessons.
    pub body: String,
    /// Consolidated tags.
    pub tags: String,
    /// Distinct bound child Scopes contributing a child-owned lesson.
    pub child_scopes: Vec<ScopeId>,
    /// Distinct independent `Origin Root`s observed across those child Scopes (`>= 2`).
    pub origin_roots: Vec<String>,
    /// Source child `ItemId`s forming the provenance of the consolidated copy.
    pub source_item_ids: Vec<ItemId>,
}

/// Result of applying deduplicated cross-Scope promotion proposals (`CUR-05`, `R16`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossScopePromotionReport {
    /// Newly saved active `Provisional` promotion `ItemId`s (unprotected parent targets).
    pub applied_items: Vec<ItemId>,
    /// Newly saved `Quarantined` promotion `ItemId`s (protected targets like `learnings:global`).
    pub quarantined_items: Vec<ItemId>,
    /// Proposals skipped because an identical `(target_scope, lesson_key)` proposal already exists.
    pub skipped_duplicates: Vec<String>,
}

/// A source inherited by the target is local. Only independent evidence owned by
/// distinct bound children can authorize an Active write above its source Scopes.
pub(crate) fn requires_promotion_review<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    target: &ScopeId,
    sources: &[String],
    items: &BTreeMap<ItemId, ItemRecord>,
    events: &super::strata::CleanEventOrigins,
) -> Result<bool, KernelError> {
    let local = kernel.resolve_scope_chain(ctx, &ScopeChainRequest::single(target.clone()))?;
    let mut owners = BTreeSet::new();
    let mut roots = BTreeSet::new();
    let mut child_items = BTreeSet::new();
    for source in sources {
        if let Some((scope, root)) = events.get(source) {
            if !local.contains(scope) {
                owners.insert(scope);
                roots.insert(root.clone());
            }
            continue;
        }
        let id = ItemId::parse(source)?;
        let item = items
            .get(&id)
            .ok_or_else(|| KernelError::ItemNotFound(source.clone()))?;
        if local.contains(&item.scope_id) {
            continue;
        }
        owners.insert(&item.scope_id);
        child_items.insert(id);
    }
    if owners.is_empty() {
        return Ok(false);
    }
    if owners.len() < MIN_PROMOTION_ROOTS {
        return Ok(true);
    }
    let children = kernel.list_child_scopes(ctx, target)?;
    if owners
        .iter()
        .any(|scope| !children.iter().any(|child| &child.id == *scope))
    {
        return Ok(true);
    }
    let mut backing = BTreeSet::new();
    // Walk one provenance level at a time so shared ancestors are read once.
    // An explicit Origin Root survives a copy. A self-rooted curator Item
    // represents its cited evidence, including evidence reached through L1.
    let mut visited = BTreeSet::new();
    for _ in 0..=super::rem::MAX_PROVENANCE_DEPTH {
        if child_items.is_empty() {
            break;
        }
        for id in std::mem::take(&mut child_items) {
            if !visited.insert(id.clone()) {
                continue;
            }
            let item = items
                .get(&id)
                .ok_or_else(|| KernelError::ItemNotFound(id.to_string()))?;
            if item.root_id != item.id.as_str() || item.source_ids.is_empty() {
                roots.insert(item.root_id.clone());
                continue;
            }
            for source in &item.source_ids {
                if source.starts_with("ev_") {
                    backing.insert(EventId::parse(source)?);
                } else {
                    child_items.insert(ItemId::parse(source)?);
                }
            }
        }
    }
    if !child_items.is_empty() {
        return Err(KernelError::InvalidInput(
            "REM source_ids provenance depth exceeded 64".to_owned(),
        ));
    }
    for chunk in backing.into_iter().collect::<Vec<_>>().chunks(128) {
        let records = kernel.get_events(GetEventsRequest {
            ctx: ctx.clone(),
            scope_chain: scope_chain.clone(),
            event_ids: chunk.to_vec(),
        })?;
        if records.len() != chunk.len() {
            return Err(KernelError::Conflict(
                "REM evidence changed during promotion".to_owned(),
            ));
        }
        roots.extend(records.into_iter().map(|ev| ev.root_id));
    }
    Ok(roots.len() < MIN_PROMOTION_ROOTS)
}

fn pin_dedup_key(scope_id: &ScopeId, item_id: &ItemId) -> String {
    format!(
        "{PIN_PROPOSAL_KIND}:{}:{}",
        scope_id.as_str(),
        item_id.as_str()
    )
}

fn promotion_dedup_key(target_scope: &ScopeId, lesson_key: &str) -> String {
    format!("promote:{}:{lesson_key}", target_scope.as_str())
}

fn is_proposal_item(item: &ItemRecord) -> bool {
    matches!(
        item.meta.get("proposal_type").and_then(Value::as_str),
        Some(PROPOSAL_TYPE_PIN | PROPOSAL_TYPE_PROMOTE)
    ) || item.kind == PIN_PROPOSAL_KIND
}

fn is_promotable_lesson(item: &ItemRecord) -> bool {
    if is_proposal_item(item) || item.trust_tier == TrustTier::Tainted {
        return false;
    }
    !matches!(item.kind.as_str(), "checkpoint" | "session_digest")
}

fn normalize_lesson_key(title: &str) -> String {
    title
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn existing_dedup_keys<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_id: &ScopeId,
) -> Result<BTreeSet<String>, KernelError> {
    let mut keys = BTreeSet::new();

    // 1. Check quarantined items in `mem inbox` for `scope_id`.
    let quarantined = kernel.list_quarantined(InboxRequest {
        scope_id: Some(scope_id.clone()),
        include_tainted: false,
        limit: INBOX_DEDUP_LIMIT,
        approval: None,
    })?;
    for item in quarantined {
        if let Some(key) = item.meta.get("dedup_key").and_then(Value::as_str) {
            keys.insert(key.to_owned());
        }
    }

    // 2. Check active visible items owned by `scope_id` (already-approved proposals).
    let narrowed = ScopeChainRequest {
        primary: scope_id.clone(),
        extra_roots: Vec::new(),
    };
    let active = collect_all_visible_items(kernel, ctx, &narrowed)?;
    for item in active.into_values() {
        if item.scope_id == *scope_id
            && let Some(key) = item.meta.get("dedup_key").and_then(Value::as_str)
        {
            keys.insert(key.to_owned());
        }
    }

    Ok(keys)
}

fn fetch_utilities<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    item_ids: &[ItemId],
) -> Result<BTreeMap<ItemId, ItemUtility>, KernelError> {
    let mut out = BTreeMap::new();
    for chunk in item_ids.chunks(MAX_UTILITY_BATCH) {
        out.extend(kernel.get_item_utility(ctx, scope_chain, chunk)?);
    }
    Ok(out)
}

/// Plan Pin review candidates and `hurt >= threshold` Provisional review items using
/// `Kernel::get_item_utility` and the `M4b` [`utility_salience_multiplier`] (`CUR-05`, `R15`).
pub(crate) fn plan_outcome_reviews<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    req: &OutcomeReviewRequest,
) -> Result<OutcomeReviewPlan, KernelError> {
    req.config.validate()?;
    kernel.resolve_scope_chain(&req.ctx, &req.scope_chain)?;

    let visible_items = collect_all_visible_items(kernel, &req.ctx, &req.scope_chain)?;
    if visible_items.is_empty() {
        return Ok(OutcomeReviewPlan::default());
    }

    let item_ids: Vec<ItemId> = visible_items.keys().cloned().collect();
    let utilities = fetch_utilities(kernel, &req.ctx, &req.scope_chain, &item_ids)?;
    let now_ms = kernel.clock().now_ms();

    let mut pin_candidates = Vec::new();
    let mut hurt_review_items = Vec::new();

    for item in visible_items.values() {
        if is_proposal_item(item) {
            continue;
        }
        let Some(utility) = utilities.get(&item.id) else {
            continue;
        };
        let mult =
            utility_salience_multiplier(utility, item.trust_tier, now_ms, &req.config.salience);
        let useful = utility.cited_count.saturating_add(utility.helped_count);

        if item.trust_tier == TrustTier::Provisional
            && utility.hurt_count >= req.config.hurt_review_threshold
        {
            hurt_review_items.push(HurtReviewCandidate {
                item_id: item.id.clone(),
                scope_id: item.scope_id.clone(),
                title: item.title.clone(),
                utility: utility.clone(),
                salience_multiplier: mult,
            });
        } else if !item.pinned && useful >= req.config.min_useful_for_pin && utility.hurt_count == 0
        {
            pin_candidates.push(PinCandidate {
                item_id: item.id.clone(),
                scope_id: item.scope_id.clone(),
                title: item.title.clone(),
                utility: utility.clone(),
                salience_multiplier: mult,
            });
        }
    }

    pin_candidates.sort_by(|a, b| {
        b.salience_multiplier
            .partial_cmp(&a.salience_multiplier)
            .unwrap_or(Ordering::Equal)
            .then_with(|| {
                let a_use = a.utility.cited_count.saturating_add(a.utility.helped_count);
                let b_use = b.utility.cited_count.saturating_add(b.utility.helped_count);
                b_use.cmp(&a_use)
            })
            .then_with(|| a.item_id.cmp(&b.item_id))
    });

    hurt_review_items.sort_by(|a, b| {
        b.utility
            .hurt_count
            .cmp(&a.utility.hurt_count)
            .then_with(|| {
                a.salience_multiplier
                    .partial_cmp(&b.salience_multiplier)
                    .unwrap_or(Ordering::Equal)
            })
            .then_with(|| a.item_id.cmp(&b.item_id))
    });

    Ok(OutcomeReviewPlan {
        pin_candidates,
        hurt_review_items,
    })
}

/// Propose deduplicated Pin candidates into `mem inbox` Quarantine (`pinned = true`,
/// `channel = "curator"`, `approval = None`) and return `hurt >= threshold` Provisional Items for
/// review (`CUR-05`, `R7`, `R15`). Never deletes or modifies any existing Item.
pub(crate) fn propose_outcome_reviews<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    req: OutcomeReviewRequest,
) -> Result<OutcomeReviewReport, KernelError> {
    let curator_ctx = curator_write_context(kernel, &req.ctx)?;
    let plan = plan_outcome_reviews(kernel, &req)?;

    let mut report = OutcomeReviewReport {
        hurt_review_items: plan
            .hurt_review_items
            .iter()
            .map(|c| c.item_id.clone())
            .collect(),
        ..OutcomeReviewReport::default()
    };

    if plan.pin_candidates.is_empty() {
        return Ok(report);
    }

    let _guard = PROPOSAL_WRITE_GUARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut seen_by_scope: BTreeMap<ScopeId, BTreeSet<String>> = BTreeMap::new();
    for cand in plan.pin_candidates {
        let dedup_key = pin_dedup_key(&cand.scope_id, &cand.item_id);
        let keys = match seen_by_scope.get_mut(&cand.scope_id) {
            Some(existing) => existing,
            None => {
                let loaded = existing_dedup_keys(kernel, &curator_ctx, &cand.scope_id)?;
                seen_by_scope.entry(cand.scope_id.clone()).or_insert(loaded)
            }
        };
        if keys.contains(&dedup_key) {
            report.skipped_duplicates.push(cand.item_id);
            continue;
        }

        // Re-read immediately before saving to narrow concurrent check-then-insert windows.
        let fresh_keys = existing_dedup_keys(kernel, &curator_ctx, &cand.scope_id)?;
        if fresh_keys.contains(&dedup_key) {
            keys.extend(fresh_keys);
            report.skipped_duplicates.push(cand.item_id);
            continue;
        }

        let useful = cand
            .utility
            .cited_count
            .saturating_add(cand.utility.helped_count);
        let body = format!(
            "Outcome-utility pin review candidate for {} ({}). cited={}, helped={}, shown={}, hurt={}, salience={:.3}.",
            cand.item_id.as_str(),
            cand.title,
            cand.utility.cited_count,
            cand.utility.helped_count,
            cand.utility.shown_count,
            cand.utility.hurt_count,
            cand.salience_multiplier
        );
        let receipt = kernel.save_item(SaveItemRequest {
            ctx: curator_ctx.clone(),
            scope: cand.scope_id.clone(),
            kind: PIN_PROPOSAL_KIND.to_owned(),
            title: format!("Pin candidate: {}", cand.title),
            body,
            tags: "pin_proposal review".to_owned(),
            pinned: true,
            supersedes_id: None,
            corrects_id: None,
            source_ids: vec![cand.item_id.to_string()],
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta: json!({
                "proposal_type": PROPOSAL_TYPE_PIN,
                "dedup_key": dedup_key,
                "target_item_id": cand.item_id.as_str(),
                "cited_count": cand.utility.cited_count,
                "helped_count": cand.utility.helped_count,
                "shown_count": cand.utility.shown_count,
                "hurt_count": cand.utility.hurt_count,
                "useful_count": useful,
                "salience_multiplier": cand.salience_multiplier,
            }),
            approval: None,
            valid_from: None,
            valid_to: None,
        })?;
        // Curator on Provisional trust with `pinned = true` MUST always enter Quarantine (`R7`).
        debug_assert_eq!(receipt.item.status, ItemStatus::Quarantined);
        keys.insert(dedup_key);
        report.proposed_pins.push(receipt.item.id);
    }

    Ok(report)
}

/// Plan consolidated cross-Scope promotion proposals from distinct bound child Scopes with
/// `>= 2` independent `Origin Root`s up `ws` -> `repo` -> bound `learnings:global` (`CUR-05`, `R16`).
///
/// Each bound child is read with a narrowed chain (`primary = child, extra_roots = []`) and only
/// child-owned rows (`item.scope_id == child.id`) are counted, preventing inherited rows from
/// inflating child counts.
pub(crate) fn plan_cross_scope_promotions<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    req: &CrossScopePromotionRequest,
) -> Result<Vec<CrossScopePromotionCandidate>, KernelError> {
    let resolved_parent = kernel.resolve_scope_chain(&req.ctx, &req.scope_chain)?;
    if resolved_parent.len() > MAX_SCOPE_CHAIN_LEN {
        return Err(KernelError::InvalidInput(format!(
            "resolved scope chain exceeds maximum ({MAX_SCOPE_CHAIN_LEN})"
        )));
    }
    if !req.include_children {
        return Ok(Vec::new());
    }

    let children = kernel.list_child_scopes(&req.ctx, &req.scope_chain.primary)?;
    if children.len() < 2 {
        return Ok(Vec::new());
    }

    // Group child-owned promotable lessons by normalized title key.
    let mut groups: BTreeMap<String, Vec<ItemRecord>> = BTreeMap::new();
    for child in &children {
        let narrowed = ScopeChainRequest {
            primary: child.id.clone(),
            extra_roots: Vec::new(),
        };
        let child_items = collect_all_visible_items(kernel, &req.ctx, &narrowed)?;
        for item in child_items.into_values() {
            // Count ONLY child-owned lessons (exclude inherited ancestor/global rows).
            if item.scope_id != child.id || !is_promotable_lesson(&item) {
                continue;
            }
            let key = normalize_lesson_key(&item.title);
            if key.is_empty() {
                continue;
            }
            groups.entry(key).or_default().push(item);
        }
    }

    // Determine eligible target Scopes: primary parent, plus `learnings:global` iff bound.
    let mut targets: Vec<ScopeId> = vec![req.scope_chain.primary.clone()];
    if let Ok(global_id) = ScopeId::parse(LEARNINGS_GLOBAL_SCOPE)
        && global_id != req.scope_chain.primary
    {
        let global_chain = ScopeChainRequest {
            primary: global_id.clone(),
            extra_roots: Vec::new(),
        };
        if kernel.resolve_scope_chain(&req.ctx, &global_chain).is_ok() {
            targets.push(global_id);
        }
    }

    let mut proposals = Vec::new();
    for (lesson_key, mut items) in groups {
        let distinct_children: BTreeSet<ScopeId> =
            items.iter().map(|it| it.scope_id.clone()).collect();
        let distinct_roots: BTreeSet<String> = items.iter().map(|it| it.root_id.clone()).collect();

        // Qualifying condition: >= 2 distinct bound child Scopes AND >= 2 independent Origin Roots.
        if distinct_children.len() < 2 || distinct_roots.len() < MIN_PROMOTION_ROOTS {
            continue;
        }

        items.sort_by(|a, b| {
            a.scope_id
                .cmp(&b.scope_id)
                .then_with(|| a.root_id.cmp(&b.root_id))
                .then_with(|| a.id.cmp(&b.id))
        });

        let representative = &items[0];
        let child_scopes: Vec<ScopeId> = distinct_children.into_iter().collect();
        let origin_roots: Vec<String> = distinct_roots.into_iter().collect();
        let source_item_ids: Vec<ItemId> = items.iter().map(|it| it.id.clone()).collect();
        let scope_list: Vec<&str> = child_scopes.iter().map(ScopeId::as_str).collect();
        let body = format!(
            "{}\n\n[Consolidated from {} child scopes ({}) across {} independent Origin Roots: {}]",
            representative.body.trim(),
            scope_list.len(),
            scope_list.join(", "),
            origin_roots.len(),
            origin_roots.join(", ")
        );

        for target_scope in &targets {
            proposals.push(CrossScopePromotionCandidate {
                target_scope: target_scope.clone(),
                lesson_key: lesson_key.clone(),
                kind: representative.kind.clone(),
                title: representative.title.clone(),
                body: body.clone(),
                tags: representative.tags.clone(),
                child_scopes: child_scopes.clone(),
                origin_roots: origin_roots.clone(),
                source_item_ids: source_item_ids.clone(),
            });
        }
    }

    Ok(proposals)
}

/// Apply deduplicated cross-Scope promotion proposals through `channel = "curator"`
/// (`TrustTier::Provisional`, `approval = None`). Protected targets (`learnings:global`,
/// protected `repo:*`) are automatically quarantined into `mem inbox` (`CUR-05`, `R7`, `R16`).
pub(crate) fn propose_cross_scope_promotions<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    req: CrossScopePromotionRequest,
) -> Result<CrossScopePromotionReport, KernelError> {
    let curator_ctx = curator_write_context(kernel, &req.ctx)?;
    let candidates = plan_cross_scope_promotions(kernel, &req)?;

    let mut report = CrossScopePromotionReport::default();
    if candidates.is_empty() {
        return Ok(report);
    }

    let _guard = PROPOSAL_WRITE_GUARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut seen_by_scope: BTreeMap<ScopeId, BTreeSet<String>> = BTreeMap::new();
    for cand in candidates {
        let dedup_key = promotion_dedup_key(&cand.target_scope, &cand.lesson_key);
        let keys = match seen_by_scope.get_mut(&cand.target_scope) {
            Some(existing) => existing,
            None => {
                let loaded = existing_dedup_keys(kernel, &curator_ctx, &cand.target_scope)?;
                seen_by_scope
                    .entry(cand.target_scope.clone())
                    .or_insert(loaded)
            }
        };
        if keys.contains(&dedup_key) {
            report.skipped_duplicates.push(dedup_key);
            continue;
        }

        // Re-read immediately before saving to narrow concurrent check-then-insert windows.
        let fresh_keys = existing_dedup_keys(kernel, &curator_ctx, &cand.target_scope)?;
        if fresh_keys.contains(&dedup_key) {
            keys.extend(fresh_keys);
            report.skipped_duplicates.push(dedup_key);
            continue;
        }

        let source_ids: Vec<String> = cand.source_item_ids.iter().map(ItemId::to_string).collect();
        let child_scope_strs: Vec<&str> = cand.child_scopes.iter().map(ScopeId::as_str).collect();

        let receipt = kernel.save_item(SaveItemRequest {
            ctx: curator_ctx.clone(),
            scope: cand.target_scope.clone(),
            kind: cand.kind,
            title: cand.title,
            body: cand.body,
            tags: cand.tags,
            pinned: false,
            supersedes_id: None,
            corrects_id: None,
            source_ids: source_ids.clone(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta: json!({
                "proposal_type": PROPOSAL_TYPE_PROMOTE,
                "dedup_key": dedup_key,
                "lesson_key": cand.lesson_key,
                "child_scopes": child_scope_strs,
                "origin_roots": cand.origin_roots,
                "source_item_ids": source_ids,
            }),
            approval: None,
            valid_from: None,
            valid_to: None,
        })?;

        keys.insert(dedup_key);
        if receipt.item.status == ItemStatus::Active {
            report.applied_items.push(receipt.item.id);
        } else {
            report.quarantined_items.push(receipt.item.id);
        }
    }

    Ok(report)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use cz_core::{
        AnchorInput, AuthorId, ChannelName, EnsureScopeRequest, EpochMs, EventId, ForgetMode,
        HitSource, IngestRequest, MmrMode, SearchRequest, SearchSortOrder, SessionId, SliceRequest,
        TraceFeedback,
    };
    use cz_testkit::kernel_fixtures::{
        SimKernel, chain, ctx, ctx_on_channel, ensure_scope, item_request, temp_sim_kernel,
    };
    use serde_json::json;

    use super::*;
    use crate::{CodingHarness, GatePolicy, GateRequest, coding_kernel_config};

    const DAY_MS: u64 = 86_400_000;

    fn ensure_protected_scope(kernel: &SimKernel, scope: &str, parent: Option<&str>) {
        kernel
            .ensure_scope(EnsureScopeRequest {
                id: ScopeId::parse(scope).unwrap(),
                parent_id: parent.map(|p| ScopeId::parse(p).unwrap()),
                ephemeral: false,
                protected: true,
            })
            .unwrap();
    }

    fn ingest_ev(kernel: &SimKernel, scope: &str, title: &str, body: &str) -> EventId {
        kernel.clock().advance_ms(10);
        let sid = SessionId::parse("sess-ev").unwrap();
        kernel
            .ingest(vec![IngestRequest {
                scope: ScopeId::parse(scope).unwrap(),
                parent_scope: None,
                auto_create_scope: false,
                channel: ChannelName::parse("claude-code").unwrap(),
                event_time: kernel.clock().now_ms(),
                author: AuthorId::parse("alice:human").unwrap(),
                session_id: Some(sid.clone()),
                bound_session_id: Some(sid),
                external_ref: None,
                entities: "PgBouncer pooling".to_owned(),
                title: title.to_owned(),
                body: body.to_owned(),
                raw: String::new(),
                kind: "turn".to_owned(),
                root_id: None,
                meta: json!({}),
            }])
            .unwrap()
            .remove(0)
            .event_id
            .unwrap()
    }

    fn save_lesson(
        kernel: &SimKernel,
        scope: &str,
        channel: &str,
        title: &str,
        body: &str,
        root_id: &str,
        source_ids: Vec<String>,
    ) -> ItemRecord {
        let c = ctx_on_channel(Some("sess-seed"), channel, chain(scope, &[]));
        kernel
            .save_item(SaveItemRequest {
                kind: "playbook".to_owned(),
                title: title.to_owned(),
                body: body.to_owned(),
                tags: "postgres pooling".to_owned(),
                root_id: Some(root_id.to_owned()),
                source_ids,
                approval: (channel != "curator").then(cz_testkit::kernel_fixtures::approval),
                ..item_request(&c, scope, title)
            })
            .unwrap()
            .item
    }

    fn record_gate_outcome(
        kernel: &SimKernel,
        harness: &CodingHarness<
            '_,
            cz_testkit::SimClock,
            cz_testkit::SimWorkspaceFs,
            cz_testkit::SimEntropy,
        >,
        scope: &str,
        prompt: &str,
        assistant_text: &str,
        feedback: Option<TraceFeedback>,
    ) {
        let c = ctx(Some("sess-gate"), chain(scope, &[]));
        let resp = harness
            .run_gate(GateRequest {
                ctx: c,
                scope_chain: chain(scope, &[]),
                prompt: prompt.to_owned(),
                open_files: Vec::new(),
                active_resources: Vec::new(),
                force_cold_refresh: false,
                turn_id: None,
                turn_cursor: None,
                external_candidates: Vec::new(),
            })
            .unwrap();
        assert!(
            resp.gate_fired,
            "expected Gate to fire for prompt={prompt:?}"
        );
        if let Some(trace_id) = resp.trace_id {
            kernel
                .record_turn_outcome(&trace_id, assistant_text)
                .unwrap();
            if let Some(fb) = feedback {
                kernel.record_feedback(&trace_id, fb).unwrap();
            }
        }
    }

    #[test]
    fn outcome_reviews_propose_deduped_pins_surface_hurt_and_decay_over_time() {
        let (_dir, kernel) = temp_sim_kernel(coding_kernel_config);
        let scope = "repo:review";
        ensure_scope(&kernel, scope, None);

        let useful = save_lesson(
            &kernel,
            scope,
            "claude-code",
            "PgBouncer transaction pooling",
            "Always use PgBouncer transaction pooling for short-lived serverless connections.",
            "root-useful",
            Vec::new(),
        );
        let hurt_prov = save_lesson(
            &kernel,
            scope,
            "curator",
            "Bad cache retry rule",
            "Retry indefinitely on stale cache errors without backoff.",
            "root-hurt",
            Vec::new(),
        );
        let ignored = save_lesson(
            &kernel,
            scope,
            "curator",
            "Unreferenced legacy note",
            "Obsolete flag documentation rarely referenced by operators.",
            "root-ignored",
            Vec::new(),
        );

        let harness = CodingHarness::with_default_policy(&kernel)
            .unwrap()
            .with_utility_salience(true);

        // Drive cited + helped outcomes on `useful`.
        for _ in 0..2 {
            record_gate_outcome(
                &kernel,
                &harness,
                scope,
                "PgBouncer transaction pooling",
                &format!("Applied {}", useful.id),
                Some(TraceFeedback::Helped),
            );
        }
        // Drive 2 hurt outcomes on Provisional `hurt_prov`.
        for _ in 0..2 {
            record_gate_outcome(
                &kernel,
                &harness,
                scope,
                "Bad cache retry rule backoff",
                &format!("Tried {}", hurt_prov.id),
                Some(TraceFeedback::Hurt),
            );
        }
        // Drive 4 shown-but-ignored outcomes on `ignored`.
        for _ in 0..4 {
            record_gate_outcome(
                &kernel,
                &harness,
                scope,
                "Unreferenced legacy note",
                "Unrelated final answer.",
                None,
            );
        }

        let review_ctx = ctx_on_channel(Some("cur-sess"), "curator", chain(scope, &[]));
        let req = OutcomeReviewRequest {
            ctx: review_ctx.clone(),
            scope_chain: chain(scope, &[]),
            config: OutcomeReviewConfig::default(),
        };

        let plan = harness.plan_outcome_reviews(&req).unwrap();
        assert_eq!(plan.pin_candidates.len(), 1);
        assert_eq!(plan.pin_candidates[0].item_id, useful.id);
        assert!(plan.pin_candidates[0].salience_multiplier > 1.0);

        assert_eq!(plan.hurt_review_items.len(), 1);
        assert_eq!(plan.hurt_review_items[0].item_id, hurt_prov.id);
        assert!(plan.hurt_review_items[0].salience_multiplier < 1.0);

        // Confirm `ignored` also decayed below 1.0 via M4b multiplier.
        let util_map = kernel
            .get_item_utility(
                &review_ctx,
                &chain(scope, &[]),
                std::slice::from_ref(&ignored.id),
            )
            .unwrap();
        let ignored_mult = utility_salience_multiplier(
            util_map.get(&ignored.id).unwrap(),
            ignored.trust_tier,
            kernel.clock().now_ms(),
            &SalienceConfig::default(),
        );
        assert!(ignored_mult < 1.0);

        // First run proposes 1 quarantined Pin candidate and surfaces hurt item without deleting it.
        let rep1 = harness.propose_outcome_reviews(req.clone()).unwrap();
        assert_eq!(rep1.proposed_pins.len(), 1);
        assert!(rep1.skipped_duplicates.is_empty());
        assert_eq!(rep1.hurt_review_items, vec![hurt_prov.id.clone()]);

        let inbox = kernel
            .list_quarantined(InboxRequest {
                scope_id: Some(ScopeId::parse(scope).unwrap()),
                include_tainted: false,
                limit: 50,
                approval: None,
            })
            .unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].status, ItemStatus::Quarantined);
        assert!(!inbox[0].pinned);
        assert_eq!(
            inbox[0].meta.get("proposal_type").and_then(Value::as_str),
            Some(PROPOSAL_TYPE_PIN)
        );

        // Repeated run skips duplicate and creates zero new inbox rows.
        let rep2 = harness.propose_outcome_reviews(req.clone()).unwrap();
        assert!(rep2.proposed_pins.is_empty());
        assert_eq!(rep2.skipped_duplicates, vec![useful.id.clone()]);
        assert_eq!(rep2.hurt_review_items, vec![hurt_prov.id.clone()]);

        let inbox_after = kernel
            .list_quarantined(InboxRequest {
                scope_id: Some(ScopeId::parse(scope).unwrap()),
                include_tainted: false,
                limit: 50,
                approval: None,
            })
            .unwrap();
        assert_eq!(inbox_after.len(), 1);

        // Hurt Provisional item was never deleted.
        let still_there =
            collect_all_visible_items(&kernel, &review_ctx, &chain(scope, &[])).unwrap();
        assert!(still_there.contains_key(&hurt_prov.id));

        // Time decay: advancing 30 days lowers the boost of `useful` (still > 1.0).
        let fresh_mult = plan.pin_candidates[0].salience_multiplier;
        kernel.clock().advance_ms(30 * DAY_MS);
        let later_plan = harness.plan_outcome_reviews(&req).unwrap();
        assert!(later_plan.pin_candidates[0].salience_multiplier < fresh_mult);
        assert!(later_plan.pin_candidates[0].salience_multiplier > 1.0);
    }

    #[test]
    fn cross_scope_promotion_qualification_and_deduplication() {
        let (_dir, kernel) = temp_sim_kernel(coding_kernel_config);
        ensure_scope(&kernel, "repo:app", None);
        ensure_scope(&kernel, "ws:a", Some("repo:app"));
        ensure_scope(&kernel, "ws:b", Some("repo:app"));
        ensure_protected_scope(&kernel, "learnings:global", None);

        // Case 1: One child with two distinct roots -> does NOT qualify.
        save_lesson(
            &kernel,
            "ws:a",
            "claude-code",
            "Single child lesson",
            "Body 1",
            "root-1",
            Vec::new(),
        );
        save_lesson(
            &kernel,
            "ws:a",
            "claude-code",
            "Single child lesson",
            "Body 2",
            "root-2",
            Vec::new(),
        );

        // Case 2: Two children sharing the same Origin Root -> does NOT qualify.
        save_lesson(
            &kernel,
            "ws:a",
            "claude-code",
            "Shared root lesson",
            "Copied body",
            "root-shared",
            Vec::new(),
        );
        save_lesson(
            &kernel,
            "ws:b",
            "claude-code",
            "Shared root lesson",
            "Copied body",
            "root-shared",
            Vec::new(),
        );

        // Case 3: Inherited row lives in parent `repo:app`, visible to children -> does NOT count.
        save_lesson(
            &kernel,
            "repo:app",
            "claude-code",
            "Parent inherited lesson",
            "Already in parent",
            "root-parent",
            Vec::new(),
        );

        // Case 4: Qualifying lesson in two distinct bound children with independent Origin Roots.
        save_lesson(
            &kernel,
            "ws:a",
            "claude-code",
            "Qualifying retry invariant",
            "Use bounded jittered backoff.",
            "root-child-a",
            Vec::new(),
        );
        save_lesson(
            &kernel,
            "ws:b",
            "claude-code",
            "Qualifying retry invariant",
            "Use bounded jittered backoff.",
            "root-child-b",
            Vec::new(),
        );

        let harness = CodingHarness::with_default_policy(&kernel).unwrap();

        // Without `learnings:global` in binding -> only `repo:app` target is proposed.
        let no_global_ctx = ctx_on_channel(
            Some("cur-prom"),
            "curator",
            chain("repo:app", &["ws:a", "ws:b"]),
        );
        let plan_no_global = harness
            .plan_cross_scope_promotions(&CrossScopePromotionRequest {
                ctx: no_global_ctx.clone(),
                scope_chain: chain("repo:app", &[]),
                include_children: true,
            })
            .unwrap();
        assert_eq!(plan_no_global.len(), 1);
        assert_eq!(plan_no_global[0].target_scope.as_str(), "repo:app");
        assert_eq!(plan_no_global[0].child_scopes.len(), 2);
        assert_eq!(plan_no_global[0].origin_roots.len(), 2);

        // With `learnings:global` bound -> `repo:app` (active) AND `learnings:global` (quarantined).
        let with_global_ctx = ctx_on_channel(
            Some("cur-prom"),
            "curator",
            chain("repo:app", &["ws:a", "ws:b", "learnings:global"]),
        );
        let rep1 = harness
            .propose_cross_scope_promotions(CrossScopePromotionRequest {
                ctx: with_global_ctx.clone(),
                scope_chain: chain("repo:app", &[]),
                include_children: true,
            })
            .unwrap();
        assert_eq!(rep1.applied_items.len(), 1);
        assert_eq!(rep1.quarantined_items.len(), 1);
        assert!(rep1.skipped_duplicates.is_empty());

        // Repeated run is deduplicated.
        let rep2 = harness
            .propose_cross_scope_promotions(CrossScopePromotionRequest {
                ctx: with_global_ctx,
                scope_chain: chain("repo:app", &[]),
                include_children: true,
            })
            .unwrap();
        assert!(rep2.applied_items.is_empty());
        assert!(rep2.quarantined_items.is_empty());
        assert_eq!(rep2.skipped_duplicates.len(), 2);
    }

    #[test]
    fn cross_scope_promotion_handles_protected_parent_and_32_33_scope_limit() {
        let (_dir, kernel) = temp_sim_kernel(coding_kernel_config);
        ensure_protected_scope(&kernel, "repo:protected", None);

        let mut children_31 = Vec::new();
        for i in 0..31 {
            let child = format!("ws:c{i:02}");
            ensure_scope(&kernel, &child, Some("repo:protected"));
            children_31.push(child);
        }
        // Seed qualifying lesson across two children.
        save_lesson(
            &kernel,
            "ws:c00",
            "claude-code",
            "Protected target lesson",
            "Protected target consolidation body.",
            "root-p0",
            Vec::new(),
        );
        save_lesson(
            &kernel,
            "ws:c01",
            "claude-code",
            "Protected target lesson",
            "Protected target consolidation body.",
            "root-p1",
            Vec::new(),
        );

        let harness = CodingHarness::with_default_policy(&kernel).unwrap();
        let extras_31: Vec<&str> = children_31.iter().map(String::as_str).collect();
        let ctx_32 = ctx_on_channel(
            Some("cur-32"),
            "curator",
            chain("repo:protected", &extras_31),
        );

        // 32 total Scopes (1 parent + 31 children) succeeds, and protected parent enters Quarantine.
        let rep_32 = harness
            .propose_cross_scope_promotions(CrossScopePromotionRequest {
                ctx: ctx_32,
                scope_chain: chain("repo:protected", &[]),
                include_children: true,
            })
            .unwrap();
        assert!(rep_32.applied_items.is_empty());
        assert_eq!(rep_32.quarantined_items.len(), 1);

        // 33 total Scopes (1 parent + 32 children) fails explicitly with the 32-Scope limit.
        ensure_scope(&kernel, "ws:c31", Some("repo:protected"));
        let mut children_32 = children_31;
        children_32.push("ws:c31".to_owned());
        let extras_32: Vec<&str> = children_32.iter().map(String::as_str).collect();
        let ctx_33 = ctx_on_channel(
            Some("cur-33"),
            "curator",
            chain("repo:protected", &extras_32),
        );
        let err = harness
            .plan_cross_scope_promotions(&CrossScopePromotionRequest {
                ctx: ctx_33,
                scope_chain: chain("repo:protected", &[]),
                include_children: true,
            })
            .unwrap_err();
        assert!(matches!(err, KernelError::InvalidInput(_)), "{err:?}");
        assert!(err.to_string().contains("32"), "{err}");
    }

    #[test]
    fn l1_first_packing_suppresses_only_covered_events_from_visible_non_missing_items() {
        let (_dir, kernel) = temp_sim_kernel(coding_kernel_config);
        let scope = "repo:pack";
        ensure_scope(&kernel, scope, None);

        let covered_ev = ingest_ev(
            &kernel,
            scope,
            "PgBouncer pooling timeout",
            "Observed PgBouncer pooling timeout during load test.",
        );
        let uncovered_ev = ingest_ev(
            &kernel,
            scope,
            "PgBouncer pooling metrics",
            "Captured PgBouncer pooling p99 latency metrics independently.",
        );
        let missing_ev = ingest_ev(
            &kernel,
            scope,
            "PgBouncer pooling stale anchor",
            "Evidence cited only by an item whose file anchor is missing.",
        );

        let c = ctx(Some("sess-pack"), chain(scope, &[]));
        let l1_item = save_lesson(
            &kernel,
            scope,
            "claude-code",
            "PgBouncer pooling invariant",
            "Always set pool_mode=transaction to avoid PgBouncer pooling timeout.",
            "root-l1",
            vec![covered_ev.to_string()],
        );
        // Missing-anchored Item citing `missing_ev`.
        let missing_item = kernel
            .save_item(SaveItemRequest {
                kind: "playbook".to_owned(),
                title: "PgBouncer pooling missing file".to_owned(),
                body: "Mentions PgBouncer pooling stale anchor.".to_owned(),
                tags: "pooling".to_owned(),
                source_ids: vec![missing_ev.to_string()],
                anchors: vec![AnchorInput {
                    verifier: "file_exists".to_owned(),
                    ref_json: json!({"path": "does/not/exist.rs"}),
                    fingerprint: None,
                }],
                ..item_request(&c, scope, "PgBouncer pooling missing file")
            })
            .unwrap()
            .item;
        let _ = missing_item;

        // Omitted (quarantined) Item citing `uncovered_ev` MUST NOT suppress it.
        let omitted_item = kernel
            .save_item(SaveItemRequest {
                ctx: ctx_on_channel(Some("sess-omit"), "curator", chain(scope, &[])),
                kind: "playbook".to_owned(),
                title: "PgBouncer pooling quarantined note".to_owned(),
                body: "Mentions PgBouncer pooling metrics.".to_owned(),
                tags: "pooling".to_owned(),
                pinned: true,
                source_ids: vec![uncovered_ev.to_string()],
                approval: None,
                ..item_request(&c, scope, "PgBouncer pooling quarantined note")
            })
            .unwrap()
            .item;
        assert_eq!(omitted_item.status, ItemStatus::Quarantined);

        let root_ctx = RequestContext::new(
            Some(SessionId::parse("sess-pack").unwrap()),
            AuthorId::parse("alice:human").unwrap(),
            ChannelName::parse("claude-code").unwrap(),
            chain(scope, &[]),
            Some(cz_core::WorkspaceRoot::parse("/tmp/nonexistent-ws").unwrap()),
        );
        let req_with_root = SearchRequest {
            ctx: root_ctx,
            scope_chain: chain(scope, &[]),
            query: "PgBouncer pooling".to_owned(),
            kind: None,
            limit: 10,
            include_events: true,
            include_items: true,
            verify_anchors: true,
            compact: false,
            external_candidates: Vec::new(),
            since: None,
            until: None,
            sort_by: SearchSortOrder::Relevance,
            mmr_mode: MmrMode::Off,
            as_of: None,
            include_historical: false,
            expand_links: false,
        };

        // Default (off): both L1 item and all Events appear.
        let default_harness = CodingHarness::with_default_policy(&kernel).unwrap();
        let default_resp = default_harness.search(req_with_root.clone()).unwrap();
        let default_ids: BTreeSet<&str> = default_resp.hits.iter().map(|h| h.id.as_str()).collect();
        assert!(default_ids.contains(l1_item.id.as_str()));
        assert!(default_ids.contains(covered_ev.as_str()));
        assert!(default_ids.contains(uncovered_ev.as_str()));
        assert!(default_ids.contains(missing_ev.as_str()));

        // Enabled: covered Event is suppressed; uncovered Event and missing-anchored Item's Event stay!
        let packed_harness = CodingHarness::with_default_policy(&kernel)
            .unwrap()
            .with_l1_first_packing(true);
        let packed_resp = packed_harness.search(req_with_root).unwrap();
        let packed_ids: BTreeSet<&str> = packed_resp.hits.iter().map(|h| h.id.as_str()).collect();
        assert!(packed_ids.contains(l1_item.id.as_str()));
        assert!(!packed_ids.contains(covered_ev.as_str()));
        assert!(packed_ids.contains(uncovered_ev.as_str()));
        assert!(packed_ids.contains(missing_ev.as_str()));

        // Direct one-hop `memory_slice` pointer on packed Item remains intact and resolvable.
        let item_hit = packed_resp
            .hits
            .iter()
            .find(|h| h.source == HitSource::Item && h.id == l1_item.id.as_str())
            .unwrap();
        assert_eq!(item_hit.source_ids, vec![covered_ev.to_string()]);
        let slice = kernel
            .slice_events(SliceRequest {
                ctx: c,
                scope_chain: chain(scope, &[]),
                event_id: covered_ev.clone(),
                window: 1,
            })
            .unwrap();
        assert!(slice.events.iter().any(|e| e.id == covered_ev));

        // Ensure ForgetMode import stays unnecessary when unused.
        let _ = (EpochMs(0), ForgetMode::Hide, GatePolicy::default());
    }

    #[test]
    fn concurrent_pin_and_promotion_proposals_create_only_one_copy() {
        let (_dir, kernel) = temp_sim_kernel(coding_kernel_config);
        ensure_scope(&kernel, "repo:race", None);
        ensure_scope(&kernel, "ws:r1", Some("repo:race"));
        ensure_scope(&kernel, "ws:r2", Some("repo:race"));
        ensure_protected_scope(&kernel, "learnings:global", None);

        let useful = save_lesson(
            &kernel,
            "repo:race",
            "claude-code",
            "Race pin candidate",
            "Always keep transactions short.",
            "root-race-pin",
            Vec::new(),
        );
        save_lesson(
            &kernel,
            "ws:r1",
            "claude-code",
            "Race promoted lesson",
            "Shared invariant across workspaces.",
            "root-race-1",
            Vec::new(),
        );
        save_lesson(
            &kernel,
            "ws:r2",
            "claude-code",
            "Race promoted lesson",
            "Shared invariant across workspaces.",
            "root-race-2",
            Vec::new(),
        );

        let harness = CodingHarness::with_default_policy(&kernel).unwrap();
        for _ in 0..2 {
            record_gate_outcome(
                &kernel,
                &harness,
                "repo:race",
                "Race pin candidate transactions short",
                &format!("Used {}", useful.id),
                Some(TraceFeedback::Helped),
            );
        }

        let pin_req = OutcomeReviewRequest {
            ctx: ctx_on_channel(Some("cur-race"), "curator", chain("repo:race", &[])),
            scope_chain: chain("repo:race", &[]),
            config: OutcomeReviewConfig::default(),
        };
        let prom_req = CrossScopePromotionRequest {
            ctx: ctx_on_channel(
                Some("cur-race"),
                "curator",
                chain("repo:race", &["ws:r1", "ws:r2", "learnings:global"]),
            ),
            scope_chain: chain("repo:race", &[]),
            include_children: true,
        };

        let (pin_r1, pin_r2) = std::thread::scope(|s| {
            let h1 = s.spawn(|| harness.propose_outcome_reviews(pin_req.clone()).unwrap());
            let h2 = s.spawn(|| harness.propose_outcome_reviews(pin_req.clone()).unwrap());
            (h1.join().unwrap(), h2.join().unwrap())
        });
        assert_eq!(pin_r1.proposed_pins.len() + pin_r2.proposed_pins.len(), 1);
        assert_eq!(
            pin_r1.skipped_duplicates.len() + pin_r2.skipped_duplicates.len(),
            1
        );

        let (pr1, pr2) = std::thread::scope(|s| {
            let h1 = s.spawn(|| {
                harness
                    .propose_cross_scope_promotions(prom_req.clone())
                    .unwrap()
            });
            let h2 = s.spawn(|| {
                harness
                    .propose_cross_scope_promotions(prom_req.clone())
                    .unwrap()
            });
            (h1.join().unwrap(), h2.join().unwrap())
        });
        assert_eq!(pr1.applied_items.len() + pr2.applied_items.len(), 1);
        assert_eq!(pr1.quarantined_items.len() + pr2.quarantined_items.len(), 1);
        assert_eq!(
            pr1.skipped_duplicates.len() + pr2.skipped_duplicates.len(),
            2
        );
    }
}
