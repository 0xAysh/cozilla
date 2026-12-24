//! Typed 3-strata session batch builder, conflict-hint combiner, strict serde delta validator,
//! and shared write planner (`CON-06`, `CON-06a`, `CUR-01`..`CUR-03`, `RT-45`, `D10`, `D11`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use cz_core::{
    AdvanceSurpriseWatermarkRequest, Clock, CurationCursors, CurationEventsRequest, CurationLink,
    CurationSave, CurationTier, Entropy, EpochMs, EventId, EventRecord, ExternalCandidate,
    GetEventsRequest, ItemId, ItemRecord, Kernel, KernelError, LamportTs, RecallCandidatesRequest,
    RequestContext, SaveItemRequest, ScopeChainRequest, ScopeId, SimilarItemHit, WorkspaceFs,
    redact_secrets, tokenize_identifiers,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};

use crate::types::GatePolicy;

use super::rem::{
    RemProvenanceContext, build_rem_provenance_context, verify_rem_delta_provenance_and_cycles,
};
use super::surprise::{
    SelectedSessionSlice, SkippedHurtWindow, SliceSelectionMode, collect_all_visible_items,
    select_session_slice,
};
use super::{
    CurationInputSet, MAX_REM_DELTAS, MAX_REM_ITEMS, MAX_SEMANTIC_SIMILAR_HINTS,
    MAX_SESSION_DELTAS, MAX_SESSION_EVENTS, MIN_SIMILAR_HINT_SCORE,
};

/// Maximum lexical overlapping active Items included per session batch (`CUR-03`).
const MAX_LEXICAL_SIMILAR_ITEMS: usize = 12;
/// Maximum untrusted semantic hints probed per revalidation batch (`CON-13`: `<= 64`).
const MAX_REVALIDATE_HINT_BATCH: usize = 64;
/// Maximum links per saved Item (`CON-13`).
const MAX_LINKS_PER_DELTA: usize = 64;
/// Maximum `ruled_out_paths` entries per procedural delta.
const MAX_RULED_OUT_PATHS: usize = 16;
/// Maximum bytes per `trigger_cue` string.
const MAX_TRIGGER_CUE_BYTES: usize = 512;
/// Maximum serialized bytes of a `ProposedLink.meta` JSON object (`CON-13`).
const MAX_LINK_META_BYTES: usize = 4 * 1024;
/// Maximum `ProposedLink.rel` length (`CON-13`).
const MAX_LINK_REL_BYTES: usize = 64;
/// Maximum `ProposedLink.dst_id` length (`CON-13`).
const MAX_LINK_ENDPOINT_BYTES: usize = 256;
/// Maximum link weight (`CON-02` §2.2).
const MAX_LINK_WEIGHT: f64 = 1_000.0;

/// Untrusted caller-injected semantic similarity hint for an active `Item` (`CON-06a`, `CUR-03`).
///
/// Revalidated strictly through `Kernel::retrieve_recall_candidates` (`SandboxedReadHandle`
/// current truth): invisible, tombstoned, quarantined, tainted, shadowed, expired, or
/// out-of-scope IDs are silently dropped with zero existence oracle (`INV-04`, `R8`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimilarItemHint {
    /// Candidate active `ItemId` to revalidate in `scope_chain`.
    pub item_id: ItemId,
    /// Cosine similarity score in `[0.0, 1.0]`; only finite scores `>= 0.78` qualify (`CUR-03`).
    pub similarity: f64,
}

impl SimilarItemHint {
    /// Construct a semantic similarity hint.
    pub fn new(item_id: ItemId, similarity: f64) -> Self {
        Self {
            item_id,
            similarity,
        }
    }

    /// Convert a sidecar [`ExternalCandidate`] into a [`SimilarItemHint`] when its ID is an `ItemId`.
    pub fn from_external_candidate(candidate: &ExternalCandidate) -> Option<Self> {
        ItemId::parse(candidate.id.as_str())
            .ok()
            .map(|item_id| Self {
                item_id,
                similarity: candidate.similarity,
            })
    }
}

impl From<SimilarItemHit> for SimilarItemHint {
    fn from(hit: SimilarItemHit) -> Self {
        Self {
            item_id: hit.item_id,
            similarity: 1.0,
        }
    }
}

/// Request for `CodingHarness::prepare_curation_batch` (`CON-06a`, `CUR-01`..`CUR-03`).
#[derive(Clone, Debug)]
pub struct CurationBatchRequest {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Scope chain to curate (must narrow `ctx.binding()`).
    pub scope_chain: ScopeChainRequest,
    /// Session curation tier (`Digest`, `DeepDream`, or `PostMortem`).
    pub tier: CurationTier,
    /// Maximum untainted Events to include (must be `>= 1`, capped at `100`).
    pub max_events: usize,
    /// Optional untrusted semantic `similar_active` hints from `cz-embed` (top `3`, `sim >= 0.78`).
    pub similar_active_hints: Vec<SimilarItemHint>,
}

/// Prepared curation batch returned by `prepare_curation_batch` and `prepare_rem_synthesis_batch` (`CON-06a`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurationBatch {
    /// Tier this batch was compiled for.
    pub tier: CurationTier,
    /// Selected untainted L2 Events in ascending `lamport_ts` order (`[]` for `RemSynthesis`).
    pub events: Vec<EventRecord>,
    /// Visible active `Items` (overlapping targets for session tiers; `<= 200` L1 Items for REM).
    pub existing_items: Vec<ItemRecord>,
    /// Deterministic, cache-stable prompt text ready for an outer LLM adapter.
    pub prompt_payload: String,
}

/// Closed kind set for Bi-Temporal Canonical State `Items` (`CUR-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalStateKind {
    /// Factual assertion or configuration state.
    Fact,
    /// Architectural or implementation decision.
    Decision,
    /// Operator or repository preference.
    Preference,
    /// Environment, user, or project profile attribute.
    Profile,
}

impl CanonicalStateKind {
    /// Stored `items.kind` value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fact => "fact",
            Self::Decision => "decision",
            Self::Preference => "preference",
            Self::Profile => "profile",
        }
    }
}

/// Closed kind set for Procedural Playbooks, Anti-Patterns, and Warnings (`CUR-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProceduralKind {
    /// Causal root-cause playbook (`symptom -> root cause -> invariant`).
    Playbook,
    /// Guarding anti-pattern preventing repeat dead ends or regressions.
    AntiPattern,
    /// Operational hazard or invariant warning.
    Warning,
}

impl ProceduralKind {
    /// Stored `items.kind` value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Playbook => "playbook",
            Self::AntiPattern => "anti_pattern",
            Self::Warning => "warning",
        }
    }
}

/// Closed kind set permitted on a surgical `Correction` delta (`CUR-02`, `CUR-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CuratedNonDigestKind {
    /// Factual assertion.
    Fact,
    /// Architectural decision.
    Decision,
    /// Operator preference.
    Preference,
    /// Profile attribute.
    Profile,
    /// Procedural playbook.
    Playbook,
    /// Guarding anti-pattern.
    AntiPattern,
    /// Operational warning.
    Warning,
}

impl CuratedNonDigestKind {
    /// Stored `items.kind` value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fact => "fact",
            Self::Decision => "decision",
            Self::Preference => "preference",
            Self::Profile => "profile",
            Self::Playbook => "playbook",
            Self::AntiPattern => "anti_pattern",
            Self::Warning => "warning",
        }
    }
}

fn default_link_weight() -> f64 {
    1.0
}

fn empty_json_object() -> Value {
    Value::Object(serde_json::Map::new())
}

/// Outgoing scoped `Link` proposed from a newly saved curated `Item` (`CON-06a`, `CUR-02`, `STO-12`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposedLink {
    /// Edge relation (`1..=64` ASCII `[a-z0-9_:-]`, e.g. `about`, `depends_on`, `fixes`).
    pub rel: String,
    /// Destination `EventId` (`ev_*`), `ItemId` (`it_*`), or `entity:<key>`.
    pub dst_id: String,
    /// Finite weight in `(0.0, 1000.0]` (defaults to `1.0`).
    #[serde(default = "default_link_weight")]
    pub weight: f64,
    /// JSON object metadata (`<= 4 KiB`).
    #[serde(default = "empty_json_object")]
    pub meta: Value,
}

/// Stratum 1 (`CurationTier::Digest`): mechanical Dated Session Digest (`kind = "session_digest"`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionDigestDelta {
    /// Concise dated digest title.
    pub title: String,
    /// Dense factual summary of the session slice.
    pub body: String,
    /// Optional space/comma-separated tags.
    #[serde(default)]
    pub tags: String,
    /// Mandatory visible untainted L2 `EventId`s (`ev_*`).
    pub source_ids: Vec<String>,
    /// Optional inclusive start of validity window (`>= 0`).
    #[serde(default)]
    pub valid_from: Option<EpochMs>,
    /// Optional exclusive end of validity window (`> valid_from`).
    #[serde(default)]
    pub valid_to: Option<EpochMs>,
    /// Optional outgoing scoped entity/evidence links.
    #[serde(default)]
    pub links: Vec<ProposedLink>,
    /// Pin proposal (always routed to `mem inbox` Quarantine under `Provisional` curator).
    #[serde(default)]
    pub pinned: bool,
}

/// Stratum 2 (`CurationTier::DeepDream`): Bi-Temporal Canonical State `Item` (`CUR-02`, `CUR-03`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalStateDelta {
    /// Canonical state kind (`fact`, `decision`, `preference`, `profile`).
    pub kind: CanonicalStateKind,
    /// Concise title.
    pub title: String,
    /// State assertion body.
    pub body: String,
    /// Optional tags.
    #[serde(default)]
    pub tags: String,
    /// Mandatory visible untainted L2 `EventId`s (`ev_*`).
    pub source_ids: Vec<String>,
    /// Optional prior active `Item` superseded by changed reality (`SUPERSEDE`).
    #[serde(default)]
    pub supersedes_id: Option<ItemId>,
    /// Optional prior active `Item` refuted as wrong when recorded (`CORRECT`).
    #[serde(default)]
    pub corrects_id: Option<ItemId>,
    /// Optional active `Item` dependencies (`relies_on`).
    #[serde(default)]
    pub relies_on: Vec<ItemId>,
    /// Optional inclusive start of validity window (`>= 0`).
    #[serde(default)]
    pub valid_from: Option<EpochMs>,
    /// Optional exclusive end of validity window (`> valid_from`).
    #[serde(default)]
    pub valid_to: Option<EpochMs>,
    /// Optional outgoing scoped links.
    #[serde(default)]
    pub links: Vec<ProposedLink>,
    /// Pin proposal (quarantined in `mem inbox`, never self-pinned).
    #[serde(default)]
    pub pinned: bool,
    /// Optional destination Scope within `scope_chain` (defaults to `scope_chain.primary`).
    #[serde(default)]
    pub target_scope: Option<ScopeId>,
}

/// Stratum 3 (`DeepDream` / `PostMortem`): Procedural Playbook, Anti-Pattern, or Warning (`CUR-02`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProceduralDelta {
    /// Procedural kind (`playbook`, `anti_pattern`, `warning`).
    pub kind: ProceduralKind,
    /// Concise title.
    pub title: String,
    /// Symptom -> causal root cause -> transferable invariant body.
    pub body: String,
    /// Ruled-out dead-end hypotheses preserved so future agents do not retry them.
    #[serde(default)]
    pub ruled_out_paths: Vec<String>,
    /// Trigger-cue dreaming phrases (`2..=3` on `DeepDream`) stored into `tags` and `links`.
    #[serde(default)]
    pub trigger_cues: Vec<String>,
    /// Additional space/comma-separated tags.
    #[serde(default)]
    pub tags: String,
    /// Mandatory visible untainted L2 `EventId`s (`ev_*`).
    pub source_ids: Vec<String>,
    /// Optional prior active `Item` superseded (`SUPERSEDE`).
    #[serde(default)]
    pub supersedes_id: Option<ItemId>,
    /// Optional prior active `Item` corrected (`CORRECT`).
    #[serde(default)]
    pub corrects_id: Option<ItemId>,
    /// Optional active `Item` dependencies.
    #[serde(default)]
    pub relies_on: Vec<ItemId>,
    /// Optional inclusive start of validity window.
    #[serde(default)]
    pub valid_from: Option<EpochMs>,
    /// Optional exclusive end of validity window.
    #[serde(default)]
    pub valid_to: Option<EpochMs>,
    /// Optional outgoing scoped links (`about`, `depends_on`, `fixes`, ...).
    #[serde(default)]
    pub links: Vec<ProposedLink>,
    /// Pin proposal (quarantined in `mem inbox`).
    #[serde(default)]
    pub pinned: bool,
    /// Optional destination Scope within `scope_chain` (defaults to `scope_chain.primary`).
    #[serde(default)]
    pub target_scope: Option<ScopeId>,
}

/// Surgical `CORRECT` delta (`PostMortem` / `DeepDream`) refuting an erroneous active `Item` (`CUR-02`, `D11`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrectionDelta {
    /// Replacement Item kind.
    pub kind: CuratedNonDigestKind,
    /// Mandatory visible target `ItemId` being corrected.
    pub corrects_id: ItemId,
    /// Concise title.
    pub title: String,
    /// Root-cause diagnosis and corrected truth.
    pub body: String,
    /// Optional tags.
    #[serde(default)]
    pub tags: String,
    /// Mandatory visible untainted L2 `EventId`s (`ev_*`).
    pub source_ids: Vec<String>,
    /// Optional active `Item` dependencies.
    #[serde(default)]
    pub relies_on: Vec<ItemId>,
    /// Optional inclusive start of validity window.
    #[serde(default)]
    pub valid_from: Option<EpochMs>,
    /// Optional exclusive end of validity window.
    #[serde(default)]
    pub valid_to: Option<EpochMs>,
    /// Optional outgoing scoped links.
    #[serde(default)]
    pub links: Vec<ProposedLink>,
    /// Pin proposal (quarantined in `mem inbox`).
    #[serde(default)]
    pub pinned: bool,
    /// Optional destination Scope within `scope_chain` (defaults to `scope_chain.primary`).
    #[serde(default)]
    pub target_scope: Option<ScopeId>,
}

/// REM Synthesis canonical-state merge or contradiction surgery delta (`CUR-02`, `CUR-05`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemStateMergeDelta {
    /// Canonical state kind (`fact`, `decision`, `preference`, `profile`).
    pub kind: CanonicalStateKind,
    /// Consolidated title.
    pub title: String,
    /// Consolidated state assertion.
    pub body: String,
    /// Optional tags.
    #[serde(default)]
    pub tags: String,
    /// Mandatory provenance: visible clean L1 `ItemId`s (backed by clean L2) or clean L2 `EventId`s.
    pub source_ids: Vec<String>,
    /// Optional superseded L1 `Item` (`SUPERSEDE`).
    #[serde(default)]
    pub supersedes_id: Option<ItemId>,
    /// Optional refuted L1 `Item` (`CORRECT` contradiction surgery).
    #[serde(default)]
    pub corrects_id: Option<ItemId>,
    /// Optional active L1 `Item` dependencies.
    #[serde(default)]
    pub relies_on: Vec<ItemId>,
    /// Optional inclusive start of validity window.
    #[serde(default)]
    pub valid_from: Option<EpochMs>,
    /// Optional exclusive end of validity window.
    #[serde(default)]
    pub valid_to: Option<EpochMs>,
    /// Optional outgoing scoped links.
    #[serde(default)]
    pub links: Vec<ProposedLink>,
    /// Pin proposal (quarantined in `mem inbox`).
    #[serde(default)]
    pub pinned: bool,
    /// Optional target Scope within `scope_chain` (e.g. `repo:*` or `learnings:global` promotion).
    #[serde(default)]
    pub target_scope: Option<ScopeId>,
}

/// REM Synthesis playbook / anti-pattern / warning merge or cross-Scope promotion delta (`CUR-02`, `CUR-05`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemPlaybookMergeDelta {
    /// Procedural kind (`playbook`, `anti_pattern`, `warning`).
    pub kind: ProceduralKind,
    /// Consolidated title.
    pub title: String,
    /// Consolidated procedural invariant.
    pub body: String,
    /// Optional preserved ruled-out paths.
    #[serde(default)]
    pub ruled_out_paths: Vec<String>,
    /// Optional trigger-cue phrases (`0` or `2..=3`) stored into `tags` and `links`.
    #[serde(default)]
    pub trigger_cues: Vec<String>,
    /// Additional tags.
    #[serde(default)]
    pub tags: String,
    /// Mandatory provenance: visible clean L1 `ItemId`s (backed by clean L2) or clean L2 `EventId`s.
    pub source_ids: Vec<String>,
    /// Optional superseded L1 `Item` (`SUPERSEDE`).
    #[serde(default)]
    pub supersedes_id: Option<ItemId>,
    /// Optional refuted L1 `Item` (`CORRECT`).
    #[serde(default)]
    pub corrects_id: Option<ItemId>,
    /// Optional active L1 `Item` dependencies.
    #[serde(default)]
    pub relies_on: Vec<ItemId>,
    /// Optional inclusive start of validity window.
    #[serde(default)]
    pub valid_from: Option<EpochMs>,
    /// Optional exclusive end of validity window.
    #[serde(default)]
    pub valid_to: Option<EpochMs>,
    /// Optional outgoing scoped links.
    #[serde(default)]
    pub links: Vec<ProposedLink>,
    /// Pin proposal (quarantined in `mem inbox`).
    #[serde(default)]
    pub pinned: bool,
    /// Optional target Scope within `scope_chain` (e.g. `repo:*` or `learnings:global` promotion).
    #[serde(default)]
    pub target_scope: Option<ScopeId>,
}

/// Typed continual-learning mutation proposal (`CON-06a`, `CUR-02`, `CUR-03`, `RT-45`).
///
/// Carries zero caller identity, channel, session, tier authority, or approval fields: every
/// deserializable variant enforces `#[serde(deny_unknown_fields)]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "stratum", rename_all = "snake_case")]
pub enum CurationDelta {
    /// Tier-1 mechanical Dated Session Digest (`kind = "session_digest"`).
    SessionDigest(SessionDigestDelta),
    /// Tier-2 Bi-Temporal Canonical State `Item` (`fact` | `decision` | `preference` | `profile`).
    CanonicalState(CanonicalStateDelta),
    /// Tier-2 Procedural `Item` (`playbook` | `anti_pattern` | `warning`).
    Procedural(ProceduralDelta),
    /// Tier-2 Surgical `Correction` refuting an erroneous active `Item`.
    Correction(CorrectionDelta),
    /// Tier-2 REM Synthesis Canonical State merge / contradiction fix.
    RemStateMerge(RemStateMergeDelta),
    /// Tier-2 REM Synthesis Playbook / Anti-Pattern / Warning merge or promotion.
    RemPlaybookMerge(RemPlaybookMergeDelta),
}

impl CurationDelta {
    /// True if this variant is a REM Synthesis merge variant.
    pub const fn is_rem(&self) -> bool {
        matches!(self, Self::RemStateMerge(_) | Self::RemPlaybookMerge(_))
    }

    /// True if this variant is permitted under `tier`.
    pub const fn is_allowed_for_tier(&self, tier: CurationTier) -> bool {
        match tier {
            CurationTier::Digest => matches!(self, Self::SessionDigest(_)),
            CurationTier::DeepDream => matches!(
                self,
                Self::CanonicalState(_) | Self::Procedural(_) | Self::Correction(_)
            ),
            CurationTier::PostMortem => match self {
                Self::Correction(_) => true,
                Self::Procedural(p) => {
                    matches!(
                        p.kind,
                        ProceduralKind::AntiPattern | ProceduralKind::Warning
                    )
                }
                _ => false,
            },
            CurationTier::RemSynthesis => self.is_rem(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictGatePolicyWire {
    score_threshold: f64,
    margin_threshold: f64,
    mmr_lambda: f64,
    max_card_tokens: u32,
    max_hits_in_card: usize,
    conflict_window_sec: u64,
    conflict_min_authors: usize,
    conflict_min_alternations: usize,
    cold_cache_ttl_sec: u64,
}

impl From<StrictGatePolicyWire> for GatePolicy {
    fn from(w: StrictGatePolicyWire) -> Self {
        Self {
            score_threshold: w.score_threshold,
            margin_threshold: w.margin_threshold,
            mmr_lambda: w.mmr_lambda,
            max_card_tokens: w.max_card_tokens,
            max_hits_in_card: w.max_hits_in_card,
            conflict_window_sec: w.conflict_window_sec,
            conflict_min_authors: w.conflict_min_authors,
            conflict_min_alternations: w.conflict_min_alternations,
            cold_cache_ttl_sec: w.cold_cache_ttl_sec,
        }
    }
}

fn deserialize_strict_policy_opt<'de, D>(deserializer: D) -> Result<Option<GatePolicy>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<StrictGatePolicyWire>::deserialize(deserializer).map(|opt| opt.map(GatePolicy::from))
}

/// Strict untrusted model output envelope (`CUR-02`, `CUR-06`).
///
/// Rejects any unknown or forged field (`author_id`, `session_id`, `channel`, `trust_tier`,
/// `approval`, `tier`, ...) across the envelope, every delta, every link, and `policy_candidate`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurationProposal {
    /// Proposed memory strata deltas (`<= 12` session, `<= 24` REM).
    #[serde(default)]
    pub deltas: Vec<CurationDelta>,
    /// Optional replay-gated `GatePolicy` tuning candidate (`CUR-06`).
    #[serde(default, deserialize_with = "deserialize_strict_policy_opt")]
    pub policy_candidate: Option<GatePolicy>,
}

/// Parse untrusted LLM JSON output into a [`CurationProposal`] with strict field validation.
pub fn parse_curation_proposal(raw_json: &str) -> Result<CurationProposal, KernelError> {
    let trimmed = strip_optional_json_fence(raw_json.trim());
    serde_json::from_str::<CurationProposal>(trimmed)
        .map_err(|err| KernelError::InvalidInput(format!("invalid curation proposal JSON: {err}")))
}

fn strip_optional_json_fence(trimmed: &str) -> &str {
    if let Some(rest) = trimmed.strip_prefix("```")
        && let Some(unclosed) = rest.strip_suffix("```")
        && let Some((_, body)) = unclosed.split_once('\n')
    {
        return body.trim();
    }
    trimmed
}

/// Request for `CodingHarness::apply_curation_deltas` (`CON-06a`, `CUR-02`..`CUR-06`).
#[derive(Clone, Debug)]
pub struct ApplyCurationRequest {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Scope chain governing visibility and target Scope bounds (must narrow `ctx.binding()`).
    pub scope_chain: ScopeChainRequest,
    /// Validated typed deltas (may be empty for a policy-only evaluation).
    pub deltas: Vec<CurationDelta>,
    /// Optional `GatePolicy` candidate evaluated offline via `replay_traces` (`CUR-06`).
    pub policy_candidate: Option<GatePolicy>,
}

/// Report returned by `CodingHarness::apply_curation_deltas` (`CON-06a`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurationReport {
    /// Newly saved active `Provisional` `ItemId`s.
    pub applied_items: Vec<ItemId>,
    /// Newly saved `ItemId`s routed to `mem inbox` Quarantine (`pinned = true` or `protected = 1` Scope).
    pub quarantined_items: Vec<ItemId>,
    /// Count of scoped `Links` upserted for active saved `Items`.
    pub added_links: usize,
    /// True when `policy_candidate` was supplied and failed offline `replay_traces` (`TRC-03`).
    pub rejected_policy: bool,
}

/// Validate `similar_active_hints` floats before any read (`R8`, `SRC-05`).
fn validate_similar_hints(hints: &[SimilarItemHint]) -> Result<(), KernelError> {
    for hint in hints {
        if !hint.similarity.is_finite() || !(0.0..=1.0).contains(&hint.similarity) {
            return Err(KernelError::InvalidInput(format!(
                "similar_active_hints similarity must be finite and in 0.0..=1.0, got {}",
                hint.similarity
            )));
        }
    }
    Ok(())
}

/// Shared session batch + trusted `CurationInputSet` planner (`CUR-01`..`CUR-03`, `D10`, `D11`).
///
/// When `advance_skipped_watermark` is `true` and Tier-0 skipped routine prefix slices to reach a
/// triggering slice, advances `curation_state.surprise_watermark_ts` via
/// `Kernel::advance_surprise_watermark` so `CurationInputSet.expected_cursors` matches the store.
pub(crate) fn prepare_session_batch_plan<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    req: CurationBatchRequest,
    advance_skipped_watermark: bool,
) -> Result<(CurationBatch, CurationInputSet), KernelError> {
    if req.tier == CurationTier::RemSynthesis {
        return Err(KernelError::InvalidInput(
            "prepare_curation_batch does not accept rem_synthesis; use prepare_rem_synthesis_batch"
                .to_owned(),
        ));
    }
    if req.max_events == 0 {
        return Err(KernelError::InvalidInput(
            "curation max_events must be >= 1".to_owned(),
        ));
    }
    validate_similar_hints(&req.similar_active_hints)?;
    kernel.resolve_scope_chain(&req.ctx, &req.scope_chain)?;

    let state = kernel.read_curation_state(&req.scope_chain.primary)?;
    let mut cursors = state
        .as_ref()
        .map(CurationCursors::from)
        .unwrap_or_default();
    let last_curated_at = state.as_ref().and_then(|s| s.last_curated_at);

    let mode = match req.tier {
        CurationTier::Digest => SliceSelectionMode::Digest {
            since_lamport_ts: cursors.last_curated_lamport_ts,
        },
        CurationTier::DeepDream | CurationTier::PostMortem => SliceSelectionMode::SurpriseScan {
            since_lamport_ts: cursors
                .last_curated_lamport_ts
                .max(cursors.surprise_watermark_ts),
            fallback_curated_ts: Some(cursors.last_curated_lamport_ts),
            last_curated_at,
            allow_routine_fallback: true,
            skipped_hurt_window: (req.tier == CurationTier::PostMortem
                && cursors.surprise_watermark_ts > cursors.last_curated_lamport_ts)
                .then_some(SkippedHurtWindow {
                    last_curated_lamport_ts: cursors.last_curated_lamport_ts,
                    upper_lamport_ts: cursors.surprise_watermark_ts,
                }),
        },
        CurationTier::RemSynthesis => unreachable!(),
    };

    // Route on the full slice, then trim. A smaller `max_events` must not drop `hurt` targets
    // matched later in the slice, because an applied PostMortem marks older feedback as handled.
    let SelectedSessionSlice {
        since_lamport_ts,
        mut events,
        hurt_targets,
        late_hurt_target_ids,
        skipped_routine_watermark,
        ..
    } = select_session_slice(kernel, &req.ctx, &req.scope_chain, mode, MAX_SESSION_EVENTS)?;
    events.truncate(req.max_events);

    if advance_skipped_watermark
        && let Some(skipped_ts) = skipped_routine_watermark
        && skipped_ts > cursors.surprise_watermark_ts
    {
        kernel.advance_surprise_watermark(AdvanceSurpriseWatermarkRequest {
            ctx: req.ctx.clone(),
            scope_id: req.scope_chain.primary.clone(),
            expected_cursors: cursors,
            surprise_watermark_ts: skipped_ts,
        })?;
        cursors.surprise_watermark_ts = skipped_ts;
    }

    let existing_items = if events.is_empty() && req.similar_active_hints.is_empty() {
        Vec::new()
    } else {
        select_overlapping_active_items(
            kernel,
            &req.ctx,
            &req.scope_chain,
            &events,
            hurt_targets,
            &req.similar_active_hints,
        )?
    };

    let late_targets_in_batch: Vec<ItemId> = late_hurt_target_ids
        .into_iter()
        .filter(|id| existing_items.iter().any(|it| &it.id == id))
        .collect();
    let prompt_payload = render_session_prompt(
        req.tier,
        &req.scope_chain.primary,
        &events,
        &existing_items,
        &late_targets_in_batch,
    );
    let event_ids = events.iter().map(|ev| ev.id.clone()).collect();
    let item_ids = existing_items.iter().map(|it| it.id.clone()).collect();

    Ok((
        CurationBatch {
            tier: req.tier,
            events,
            existing_items,
            prompt_payload,
        },
        CurationInputSet {
            tier: req.tier,
            scope_chain: req.scope_chain,
            expected_cursors: cursors,
            since_lamport_ts,
            event_ids,
            item_ids,
        },
    ))
}

/// Combine `D11` hurt-feedback targets, lexical `similar_active` matches, and up to `3`
/// Kernel-revalidated caller semantic hints (`sim >= 0.78`, `CUR-03`, `R8`).
fn select_overlapping_active_items<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    events: &[EventRecord],
    hurt_targets: Vec<ItemRecord>,
    hints: &[SimilarItemHint],
) -> Result<Vec<ItemRecord>, KernelError> {
    let visible_items = collect_all_visible_items(kernel, ctx, scope_chain)?;
    if visible_items.is_empty() {
        return Ok(Vec::new());
    }

    let mut seen = BTreeSet::new();
    let mut selected = Vec::new();

    // 1. Eligible `D11` hurt-feedback target Items come first so `PostMortem` always sees them.
    for target in hurt_targets {
        if visible_items.contains_key(&target.id) && seen.insert(target.id.clone()) {
            selected.push(target);
        }
    }

    // 2. Lexical `similar_active` lookup: FTS5 candidate retrieval over condensed slice keywords
    //    supplemented by exact identifier overlap across all `<= 100` Events in the batch.
    if !events.is_empty() {
        let mut lexical_ids = Vec::new();
        let query_terms = build_slice_lexical_query(events);
        if !query_terms.is_empty() {
            let recalled = kernel.retrieve_recall_candidates(RecallCandidatesRequest {
                ctx: ctx.clone(),
                scope_chain: scope_chain.clone(),
                query: query_terms,
                kind: None,
                limit: MAX_LEXICAL_SIMILAR_ITEMS,
                include_events: false,
                include_items: true,
                exclude_pinned_items: false,
                exclude_caller_session_events: false,
                compact: true,
                external_candidates: Vec::new(),
            })?;
            for cand in recalled.candidates {
                if let Ok(item_id) = ItemId::parse(cand.hit.id.as_str()) {
                    lexical_ids.push(item_id);
                }
            }
        }

        let event_tokens = collect_slice_identifier_set(events);
        if !event_tokens.is_empty() {
            let mut scored_overlap: Vec<(usize, ItemId)> = visible_items
                .values()
                .filter_map(|item| {
                    let overlap = count_item_token_overlap(item, &event_tokens);
                    (overlap > 0).then_some((overlap, item.id.clone()))
                })
                .collect();
            scored_overlap.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            for (_, item_id) in scored_overlap {
                lexical_ids.push(item_id);
            }
        }

        let mut lexical_added = 0usize;
        for item_id in lexical_ids {
            if lexical_added >= MAX_LEXICAL_SIMILAR_ITEMS {
                break;
            }
            if let Some(record) = visible_items.get(&item_id)
                && seen.insert(item_id)
            {
                selected.push(record.clone());
                lexical_added += 1;
            }
        }
    }

    // 3. Revalidate caller-supplied semantic hints (`sim >= 0.78`) strictly through
    //    `Kernel::retrieve_recall_candidates` (`SandboxedReadHandle`) and append up to 3 unseen.
    let revalidated_semantic = revalidate_semantic_hints(kernel, ctx, scope_chain, hints)?;
    let mut semantic_added = 0usize;
    for item_id in revalidated_semantic {
        if semantic_added >= MAX_SEMANTIC_SIMILAR_HINTS {
            break;
        }
        if let Some(record) = visible_items.get(&item_id)
            && seen.insert(item_id)
        {
            selected.push(record.clone());
            semantic_added += 1;
        }
    }

    selected.truncate(MAX_REM_ITEMS);
    Ok(selected)
}

fn revalidate_semantic_hints<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    hints: &[SimilarItemHint],
) -> Result<Vec<ItemId>, KernelError> {
    let mut qualified: Vec<(usize, &SimilarItemHint)> = hints
        .iter()
        .enumerate()
        .filter(|(_, h)| h.similarity >= MIN_SIMILAR_HINT_SCORE)
        .collect();
    if qualified.is_empty() {
        return Ok(Vec::new());
    }
    qualified.sort_by(|(idx_a, a), (idx_b, b)| {
        b.similarity
            .partial_cmp(&a.similarity)
            .unwrap_or(Ordering::Equal)
            .then_with(|| idx_a.cmp(idx_b))
    });

    let mut deduped = Vec::new();
    let mut seen = BTreeSet::new();
    for (_, hint) in qualified {
        if seen.insert(hint.item_id.as_str()) {
            deduped.push(hint.item_id.clone());
        }
    }

    let mut visible_ordered = Vec::new();
    for chunk in deduped.chunks(MAX_REVALIDATE_HINT_BATCH) {
        let probe: Vec<ExternalCandidate> = chunk
            .iter()
            .enumerate()
            .map(|(idx, id)| ExternalCandidate {
                id: id.as_str().to_owned(),
                rank: u32::try_from(idx + 1).unwrap_or(u32::MAX),
                similarity: 1.0,
            })
            .collect();
        let limit = probe.len().min(50);
        // Probe in sub-chunks of `<= 50` (`MAX_RECALL_CANDIDATES` on `retrieve_recall_candidates`).
        for sub in probe.chunks(50) {
            let sub_probe: Vec<ExternalCandidate> = sub
                .iter()
                .enumerate()
                .map(|(i, p)| ExternalCandidate {
                    id: p.id.clone(),
                    rank: u32::try_from(i + 1).unwrap_or(u32::MAX),
                    similarity: 1.0,
                })
                .collect();
            let recalled = kernel.retrieve_recall_candidates(RecallCandidatesRequest {
                ctx: ctx.clone(),
                scope_chain: scope_chain.clone(),
                query: String::new(),
                kind: None,
                limit: sub_probe.len().max(1).min(limit.max(1)),
                include_events: false,
                include_items: true,
                exclude_pinned_items: false,
                exclude_caller_session_events: false,
                compact: true,
                external_candidates: sub_probe.clone(),
            })?;
            let visible_set: BTreeSet<String> =
                recalled.candidates.into_iter().map(|c| c.hit.id).collect();
            for candidate in sub_probe {
                if visible_set.contains(&candidate.id)
                    && let Ok(id) = ItemId::parse(candidate.id)
                {
                    visible_ordered.push(id);
                }
            }
        }
    }
    Ok(visible_ordered)
}

fn build_slice_lexical_query(events: &[EventRecord]) -> String {
    let mut freq: BTreeMap<String, usize> = BTreeMap::new();
    for ev in events {
        for tok in tokenize_identifiers(&ev.entities) {
            let lower = tok.to_lowercase();
            if lower.len() >= 3 {
                *freq.entry(lower).or_insert(0) += 3;
            }
        }
        for tok in tokenize_identifiers(&ev.title) {
            let lower = tok.to_lowercase();
            if lower.len() >= 3 {
                *freq.entry(lower).or_insert(0) += 2;
            }
        }
        for tok in tokenize_identifiers(&ev.body).into_iter().take(24) {
            let lower = tok.to_lowercase();
            if lower.len() >= 4 {
                *freq.entry(lower).or_insert(0) += 1;
            }
        }
    }
    let mut ranked: Vec<(usize, String)> = freq.into_iter().map(|(t, c)| (c, t)).collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    ranked
        .into_iter()
        .take(20)
        .map(|(_, tok)| tok)
        .collect::<Vec<_>>()
        .join(" ")
}

fn collect_slice_identifier_set(events: &[EventRecord]) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for ev in events {
        for field in [&ev.entities, &ev.title, &ev.body] {
            for tok in tokenize_identifiers(field) {
                let lower = tok.to_lowercase();
                if lower.len() >= 3 {
                    set.insert(lower);
                }
            }
        }
    }
    set
}

fn count_item_token_overlap(item: &ItemRecord, event_tokens: &BTreeSet<String>) -> usize {
    let mut item_tokens = BTreeSet::new();
    for field in [&item.title, &item.tags, &item.body] {
        for tok in tokenize_identifiers(field) {
            let lower = tok.to_lowercase();
            if lower.len() >= 3 && event_tokens.contains(&lower) {
                item_tokens.insert(lower);
            }
        }
    }
    item_tokens.len()
}

/// Render a deterministic, prompt-cache-friendly prompt for a session curation batch (`CUR-02`).
fn render_session_prompt(
    tier: CurationTier,
    primary_scope: &ScopeId,
    events: &[EventRecord],
    existing_items: &[ItemRecord],
    late_hurt_target_ids: &[ItemId],
) -> String {
    let mut out = tier_static_instructions(tier);
    out.push_str("\n\n## Scope\n");
    out.push_str(&format!(
        "- primary_scope: {}\n- tier: {}\n",
        primary_scope.as_str(),
        tier.as_db_str()
    ));

    out.push_str("\n## Overlapping & Eligible Active Items\n");
    if existing_items.is_empty() {
        if tier == CurationTier::PostMortem {
            out.push_str(
                "(none — no eligible target Item exists; do NOT emit a `correction` delta; emit only guarding `procedural` `anti_pattern`/`warning` deltas)\n",
            );
        } else {
            out.push_str("(none)\n");
        }
    } else {
        for item in existing_items {
            out.push_str(&format_prompt_item(item));
        }
    }

    if tier == CurationTier::PostMortem && !late_hurt_target_ids.is_empty() {
        out.push_str("\n## Late Hurt Feedback\n");
        out.push_str("The following Item IDs were reported harmful after their Session was curated (new Events below may not mention them):\n");
        for id in late_hurt_target_ids {
            out.push_str(&format!("- {}\n", id.as_str()));
        }
    }

    out.push_str("\n## Untainted L2 Events (oldest first)\n");
    if events.is_empty() {
        out.push_str("(none)\n");
    } else {
        for ev in events {
            out.push_str(&format!(
                "- [{} · lamport:{} · time:{} · kind:{} · author:{}] {}\n",
                ev.id.as_str(),
                ev.lamport_ts.0,
                ev.event_time.0,
                ev.kind,
                ev.author_id.as_str(),
                ev.title.replace('\n', " ").trim()
            ));
            if !ev.entities.trim().is_empty() {
                out.push_str(&format!("  entities: {}\n", ev.entities.trim()));
            }
            if !ev.body.trim().is_empty() {
                out.push_str(&format!(
                    "  body: {}\n",
                    ev.body.trim().replace('\n', "\n        ")
                ));
            }
        }
    }
    out
}

pub(crate) fn format_prompt_item(item: &ItemRecord) -> String {
    let valid_from = item
        .valid_from
        .map_or_else(|| "-inf".to_owned(), |t| t.0.to_string());
    let valid_to = item
        .valid_to
        .map_or_else(|| "+inf".to_owned(), |t| t.0.to_string());
    let sources = if item.source_ids.is_empty() {
        "-".to_owned()
    } else {
        item.source_ids.join(",")
    };
    let mut block = format!(
        "- [{} · scope:{} · kind:{} · trust:{} · root:{} · updated:{} · valid:[{}..{}) · sources:{}] {}\n",
        item.id.as_str(),
        item.scope_id.as_str(),
        item.kind,
        item.trust_tier.as_str(),
        item.root_id,
        item.updated_at.0,
        valid_from,
        valid_to,
        sources,
        item.title.replace('\n', " ").trim()
    );
    if !item.tags.trim().is_empty() {
        block.push_str(&format!("  tags: {}\n", item.tags.trim()));
    }
    if !item.body.trim().is_empty() {
        block.push_str(&format!(
            "  body: {}\n",
            item.body.trim().replace('\n', "\n        ")
        ));
    }
    block
}

/// Keep the complete output contract ahead of all variable Scope and evidence text.
pub(crate) fn tier_static_instructions(tier: CurationTier) -> String {
    let (title, rules, example) = match tier {
        CurationTier::Digest => (
            "Tier 1 Dated Session Digest",
            "Compress the session into dated summaries. Use stratum session_digest only. Omit kind.",
            r#"{"deltas":[
  {"stratum":"session_digest","title":"2026-01-05 queue investigation","body":"Reproduced saturation and bounded the queue.","source_ids":["EVENT_ID"],"links":[{"rel":"about","dst_id":"entity:queue"}]}
],"policy_candidate":null}"#,
        ),
        CurationTier::DeepDream => (
            "Tier 2 High-Surprise Deep Dream",
            "Use stratum canonical_state (kind fact, decision, preference or profile), procedural (kind playbook, anti_pattern or warning), or correction.
For procedural, describe symptom, cause and transferable invariant. Require ruled_out_paths (1–16 strings) and trigger_cues (2–3 distinct future problem signatures). Include entity links.",
            r#"{"deltas":[
  {"stratum":"canonical_state","kind":"decision","title":"Queue capacity","body":"Limit the worker queue to 100 jobs.","valid_from":1767571200000,"source_ids":["EVENT_ID"]},
  {"stratum":"procedural","kind":"playbook","title":"Bound the backlog","body":"Workers stalled because producers outran consumers. Apply backpressure before accepting more jobs.","ruled_out_paths":["Adding workers did not stop queue growth."],"trigger_cues":["worker queue stalls","unbounded backlog"],"source_ids":["EVENT_ID"],"links":[{"rel":"fixes","dst_id":"entity:queue"}]},
  {"stratum":"correction","kind":"fact","corrects_id":"ITEM_ID","title":"Queue saturation","body":"The queue can saturate even with idle CPU.","source_ids":["EVENT_ID"]}
],"policy_candidate":null}"#,
        ),
        CurationTier::PostMortem => (
            "Tier 2 Failure / Hurt Post-Mortem",
            "Diagnose the failed assumption. Emit stratum correction for an eligible target and a guarding procedural (kind anti_pattern or warning). Without an eligible target Item, do NOT emit a `correction` delta or set corrects_id. Emit only the guard.
For procedural, ruled_out_paths (up to 16 strings) and trigger_cues (2–3 distinct strings) are optional.",
            r#"{"deltas":[
  {"stratum":"correction","kind":"fact","corrects_id":"ITEM_ID","title":"Retry limit","body":"Retries increase load during saturation.","source_ids":["EVENT_ID"]},
  {"stratum":"procedural","kind":"anti_pattern","title":"Avoid retry storms","body":"Do not retry immediately when the queue is full. Wait for capacity.","source_ids":["EVENT_ID"],"links":[{"rel":"about","dst_id":"entity:queue"}]}
],"policy_candidate":null}"#,
        ),
        CurationTier::RemSynthesis => (
            "Tier 2 REM Cross-Session Synthesis",
            "Resolve contradictions and merge overlapping playbooks. Use stratum rem_state_merge (kind fact, decision, preference or profile) or rem_playbook_merge (kind playbook, anti_pattern or warning).
For rem_playbook_merge, ruled_out_paths (up to 16 strings) and trigger_cues (2–3 distinct strings) are optional.
Set target_scope to the Scope that owns the sources. Target the parent only when two distinct child Scopes support the lesson with different Origin Roots.",
            r#"{"deltas":[
  {"stratum":"rem_state_merge","kind":"fact","title":"Queue capacity","body":"The queue is bounded.","target_scope":"SCOPE_ID","source_ids":["ITEM_ID"]},
  {"stratum":"rem_playbook_merge","kind":"playbook","title":"Prevent overload","body":"Apply backpressure before accepting more jobs.","target_scope":"SCOPE_ID","source_ids":["ITEM_ID"],"links":[{"rel":"about","dst_id":"entity:queue"}]}
],"policy_candidate":null}"#,
        ),
    };
    let (limit, source) = if tier == CurationTier::RemSynthesis {
        (
            MAX_REM_DELTAS,
            "listed L1 Item IDs backed by clean L2 Events",
        )
    } else {
        (MAX_SESSION_DELTAS, "listed L2 Event IDs")
    };
    let mut out = format!(
        r#"# Cozilla Continual Learning — {title}
Respond with one strict JSON object containing deltas (array of at most {limit}) and policy_candidate (null). No extra fields, identity or approval. Replace example IDs with listed IDs only.
Each delta requires stratum, title and body (nonempty strings) and source_ids (1–128 {source}).
Optional on all deltas: tags (string), pinned (boolean), valid_from and valid_to (nonnegative epoch milliseconds, end after start), links (array).
Each link requires rel and dst_id, e.g. {{"rel":"about","dst_id":"entity:queue"}}. Use about, depends_on or fixes and a listed ID or entity:<key> without spaces. Optional weight (number in (0,1000]) and meta (object).
{rules}
"#
    );
    if tier != CurationTier::Digest {
        out.push_str("Each delta also requires kind. Optional target_scope (Scope ID, defaults to primary_scope), relies_on (array of listed Item IDs), supersedes_id for changed truths (include valid_from) or corrects_id for refuted claims. Use at most one lineage field, naming a listed active Item. Never replace the same Item twice or rely on the Item you replace.\n");
    }
    if matches!(tier, CurationTier::DeepDream | CurationTier::PostMortem) {
        out.push_str("For correction, corrects_id is required and supersedes_id is forbidden. Allowed kind values are fact, decision, preference, profile, playbook, anti_pattern and warning. Omit corrections without an eligible target.\n");
    }
    out.push_str("Example response (format only)\n```json\n");
    out.push_str(example);
    out.push_str("\n```");
    out
}

/// Optional exact-batch constraint supplied by the reserved-run path (`apply_reserved_curation`).
pub(crate) struct BatchEvidenceConstraint<'a> {
    pub tier: CurationTier,
    pub event_ids: &'a BTreeSet<String>,
    pub item_ids: &'a BTreeSet<String>,
}

/// Shared validator and write planner for BOTH direct `apply_curation_deltas` and reserved
/// `apply_reserved_curation` (`CON-06a`, `CUR-02`..`CUR-04`, `RT-45`).
///
/// Validates all deltas before returning any `CurationSave`, ensuring malformed, oversized,
/// wrong-tier, invalid-interval, unsupported-lineage, forged-link, or cyclic-REM delta sets
/// fail closed with zero partial writes.
pub(crate) fn plan_curation_saves<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    curator_ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    resolved_scopes: &[ScopeId],
    batch_constraint: Option<BatchEvidenceConstraint<'_>>,
    deltas: &[CurationDelta],
) -> Result<Vec<CurationSave>, KernelError> {
    if deltas.is_empty() {
        return Ok(Vec::new());
    }

    // 1. Enforce tier homogeneity and per-tier delta count caps (`<= 12` session, `<= 24` REM).
    let is_rem_mode = match &batch_constraint {
        Some(constraint) => {
            for delta in deltas {
                if !delta.is_allowed_for_tier(constraint.tier) {
                    return Err(KernelError::InvalidInput(format!(
                        "curation delta variant is not permitted for tier '{}'",
                        constraint.tier.as_db_str()
                    )));
                }
            }
            constraint.tier == CurationTier::RemSynthesis
        }
        None => infer_and_validate_direct_set_mode(deltas)?,
    };

    let max_deltas = if is_rem_mode {
        MAX_REM_DELTAS
    } else {
        MAX_SESSION_DELTAS
    };
    if deltas.len() > max_deltas {
        return Err(KernelError::InvalidInput(format!(
            "curation delta count {} exceeds tier limit of {max_deltas}",
            deltas.len()
        )));
    }

    let allowed_scopes: BTreeSet<&str> = resolved_scopes.iter().map(ScopeId::as_str).collect();
    let visible_items = collect_all_visible_items(kernel, curator_ctx, scope_chain)?;

    // Collect every `ev_*` cited across `source_ids` and `links` for one clean visibility pass.
    let referenced_event_ids = collect_referenced_event_ids(deltas, is_rem_mode)?;
    let clean_events = verify_clean_visible_events(
        kernel,
        curator_ctx,
        scope_chain,
        resolved_scopes,
        &referenced_event_ids,
    )?;

    let rem_ctx: Option<RemProvenanceContext> = if is_rem_mode {
        Some(build_rem_provenance_context(
            kernel,
            curator_ctx,
            scope_chain,
            resolved_scopes,
            &visible_items,
        )?)
    } else {
        None
    };

    let enforced_tier = batch_constraint.as_ref().map(|c| c.tier);
    let mut replaced_targets: BTreeSet<ItemId> = BTreeSet::new();
    let mut proposed_dedup_keys: BTreeSet<(String, String, String, String)> = BTreeSet::new();
    let mut saves = Vec::with_capacity(deltas.len());

    for delta in deltas {
        let save = compile_one_delta(
            kernel,
            curator_ctx,
            scope_chain,
            &allowed_scopes,
            &visible_items,
            &clean_events,
            rem_ctx.as_ref(),
            batch_constraint.as_ref(),
            enforced_tier,
            &mut replaced_targets,
            &mut proposed_dedup_keys,
            delta,
        )?;
        saves.push(save);
    }

    Ok(saves)
}

fn infer_and_validate_direct_set_mode(deltas: &[CurationDelta]) -> Result<bool, KernelError> {
    let any_rem = deltas.iter().any(CurationDelta::is_rem);
    let all_rem = deltas.iter().all(CurationDelta::is_rem);
    if any_rem != all_rem {
        return Err(KernelError::InvalidInput(
            "cannot mix REM merge deltas with session curation deltas".to_owned(),
        ));
    }
    if !any_rem {
        let any_digest = deltas
            .iter()
            .any(|d| matches!(d, CurationDelta::SessionDigest(_)));
        let all_digest = deltas
            .iter()
            .all(|d| matches!(d, CurationDelta::SessionDigest(_)));
        if any_digest != all_digest {
            return Err(KernelError::InvalidInput(
                "cannot mix session_digest deltas with Tier-2 dreaming/post-mortem deltas"
                    .to_owned(),
            ));
        }
    }
    Ok(any_rem)
}

fn collect_referenced_event_ids(
    deltas: &[CurationDelta],
    is_rem_mode: bool,
) -> Result<Vec<EventId>, KernelError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for delta in deltas {
        let (sources, links) = delta_sources_and_links(delta);
        if sources.is_empty() {
            return Err(KernelError::InvalidInput(
                "curation delta source_ids must not be empty".to_owned(),
            ));
        }
        for raw in sources {
            let trimmed = raw.trim();
            if trimmed != raw || trimmed.is_empty() {
                return Err(KernelError::InvalidInput(
                    "curation source_ids must be trimmed non-empty IDs".to_owned(),
                ));
            }
            if !is_rem_mode && !trimmed.starts_with("ev_") {
                return Err(KernelError::InvalidInput(format!(
                    "session curation delta source_ids must cite L2 EventIds ('ev_*'), got '{trimmed}'"
                )));
            }
            if trimmed.starts_with("ev_") {
                let id = EventId::parse(trimmed)?;
                if seen.insert(id.clone()) {
                    out.push(id);
                }
            } else if is_rem_mode && trimmed.starts_with("it_") {
                ItemId::parse(trimmed)?;
            } else {
                return Err(KernelError::InvalidInput(format!(
                    "unsupported curation provenance ID '{trimmed}'"
                )));
            }
        }
        for link in links {
            if link.dst_id.starts_with("ev_") {
                let id = EventId::parse(link.dst_id.as_str())?;
                if seen.insert(id.clone()) {
                    out.push(id);
                }
            }
        }
    }
    Ok(out)
}

/// Owning Scope, Origin Root, and event time from the same read used for provenance validation.
pub(crate) type CleanEventOrigins = BTreeMap<String, (ScopeId, String, EpochMs)>;

/// Verify that every referenced `EventId` is visible in `scope_chain` AND belongs to an untainted
/// Session (`CUR-01`, `R5`).
pub(crate) fn verify_clean_visible_events<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    resolved_scopes: &[ScopeId],
    event_ids: &[EventId],
) -> Result<CleanEventOrigins, KernelError> {
    if event_ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let allowed_scopes: BTreeSet<&str> = resolved_scopes.iter().map(ScopeId::as_str).collect();
    let mut visible_records = BTreeMap::new();
    for chunk in event_ids.chunks(128) {
        let fetched = kernel.get_events(GetEventsRequest {
            ctx: ctx.clone(),
            scope_chain: scope_chain.clone(),
            event_ids: chunk.to_vec(),
        })?;
        for ev in fetched {
            visible_records.insert(ev.id.clone(), ev);
        }
    }

    let mut clean = BTreeMap::new();
    for id in event_ids {
        let Some(ev) = visible_records.remove(id) else {
            continue;
        };
        if !allowed_scopes.contains(ev.scope_id.as_str()) || ev.lamport_ts.0 == 0 {
            continue;
        }
        // Probe `list_curation_events` at `ev.lamport_ts - 1` on `ev.scope_id`: because `lamport_ts`
        // is globally unique per Event, the returned row equals `ev.id` iff `ev` is untainted AND
        // its Session is untainted in `session_state`.
        let probe_chain = ScopeChainRequest::single(ev.scope_id.clone());
        let check = kernel.list_curation_events(CurationEventsRequest {
            ctx: ctx.clone(),
            scope_chain: probe_chain,
            since_lamport_ts: LamportTs(ev.lamport_ts.0 - 1),
            limit: 1,
        })?;
        if check.first().is_some_and(|first| &first.id == id) {
            clean.insert(id.to_string(), (ev.scope_id, ev.root_id, ev.event_time));
        }
    }
    Ok(clean)
}

struct NormalizedDeltaFields {
    target_scope: ScopeId,
    kind: &'static str,
    title: String,
    body: String,
    tags: String,
    pinned: bool,
    supersedes_id: Option<ItemId>,
    corrects_id: Option<ItemId>,
    source_ids: Vec<String>,
    relies_on: Vec<ItemId>,
    valid_from: Option<EpochMs>,
    valid_to: Option<EpochMs>,
    ruled_out_paths: Vec<String>,
    trigger_cues: Vec<String>,
    require_dream_procedural_cues: bool,
    explicit_links: Vec<ProposedLink>,
}

#[allow(clippy::too_many_arguments)]
fn compile_one_delta<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    curator_ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    allowed_scopes: &BTreeSet<&str>,
    visible_items: &BTreeMap<ItemId, ItemRecord>,
    clean_events: &CleanEventOrigins,
    rem_ctx: Option<&RemProvenanceContext>,
    batch_constraint: Option<&BatchEvidenceConstraint<'_>>,
    enforced_tier: Option<CurationTier>,
    replaced_targets: &mut BTreeSet<ItemId>,
    proposed_dedup_keys: &mut BTreeSet<(String, String, String, String)>,
    delta: &CurationDelta,
) -> Result<CurationSave, KernelError> {
    let fields = extract_delta_fields(scope_chain, enforced_tier, delta);

    // 1. Target scope must lie within the resolved `scope_chain` (`ERR_PRIVILEGE_VIOLATION` otherwise).
    if !allowed_scopes.contains(fields.target_scope.as_str()) {
        return Err(KernelError::PrivilegeViolation(format!(
            "curation delta target_scope '{}' lies outside resolved scope_chain",
            fields.target_scope
        )));
    }

    // 2. Title & body non-empty; bi-temporal validity interval valid (`STO-11`).
    let trimmed_title = fields.title.trim();
    let trimmed_body = fields.body.trim();
    if trimmed_title.is_empty() || trimmed_body.is_empty() {
        return Err(KernelError::InvalidInput(
            "curation delta title and body must not be empty".to_owned(),
        ));
    }
    let effective_valid_from = if fields.supersedes_id.is_some()
        && fields.corrects_id.is_none()
        && fields.valid_from.is_none()
    {
        default_supersession_valid_from(&fields.source_ids, clean_events, visible_items)
    } else {
        fields.valid_from
    };
    validate_interval(effective_valid_from, fields.valid_to)?;

    // 3. Lineage (`supersedes_id` XOR `corrects_id`), target visibility, and batch uniqueness.
    if fields.supersedes_id.is_some() && fields.corrects_id.is_some() {
        return Err(KernelError::InvalidInput(
            "curation delta cannot set both supersedes_id and corrects_id".to_owned(),
        ));
    }
    if let Some(target) = fields
        .supersedes_id
        .as_ref()
        .or(fields.corrects_id.as_ref())
    {
        validate_target_item(target, visible_items, rem_ctx, batch_constraint)?;
        if !replaced_targets.insert(target.clone()) {
            return Err(KernelError::InvalidInput(format!(
                "duplicate curation lineage target '{target}' in one run"
            )));
        }
    }
    let mut deduped_relies_on = Vec::with_capacity(fields.relies_on.len());
    let mut seen_relies = BTreeSet::new();
    for dep in &fields.relies_on {
        validate_target_item(dep, visible_items, rem_ctx, batch_constraint)?;
        if fields.supersedes_id.as_ref() == Some(dep) || fields.corrects_id.as_ref() == Some(dep) {
            return Err(KernelError::InvalidInput(format!(
                "curation delta cannot rely_on its own superseded/corrected target '{dep}'"
            )));
        }
        if seen_relies.insert(dep.clone()) {
            deduped_relies_on.push(dep.clone());
        }
    }

    // 4. Mandatory provenance (`source_ids`), exact-batch membership, and REM acyclicity.
    if fields.source_ids.is_empty() || fields.source_ids.len() > 128 {
        return Err(KernelError::InvalidInput(
            "curation delta source_ids must contain 1..=128 entries".to_owned(),
        ));
    }
    let mut deduped_sources = Vec::with_capacity(fields.source_ids.len());
    let mut seen_sources = BTreeSet::new();
    for src in &fields.source_ids {
        if let Some(constraint) = batch_constraint {
            let in_batch = if constraint.tier == CurationTier::RemSynthesis {
                constraint.item_ids.contains(src.as_str())
                    || constraint.event_ids.contains(src.as_str())
            } else {
                constraint.event_ids.contains(src.as_str())
            };
            if !in_batch {
                return Err(KernelError::InvalidInput(format!(
                    "curation source_id '{src}' was not part of the prepared batch"
                )));
            }
        }
        if src.starts_with("ev_") {
            if !clean_events.contains_key(src.as_str()) {
                return Err(KernelError::InvalidInput(format!(
                    "curation source Event '{src}' is invisible or tainted"
                )));
            }
        } else if let Some(rem) = rem_ctx {
            if !rem.is_clean_l1_item(src.as_str()) {
                return Err(KernelError::InvalidInput(format!(
                    "REM source Item '{src}' is invisible, pinned, cyclic, or lacks clean L2 backing"
                )));
            }
        } else {
            return Err(KernelError::InvalidInput(format!(
                "session curation source_id '{src}' must be a clean visible EventId"
            )));
        }
        if seen_sources.insert(src.clone()) {
            deduped_sources.push(src.clone());
        }
    }

    if let Some(rem) = rem_ctx {
        verify_rem_delta_provenance_and_cycles(
            rem,
            visible_items,
            &deduped_sources,
            fields.supersedes_id.as_ref(),
            fields.corrects_id.as_ref(),
            &deduped_relies_on,
        )?;
    }

    // 5. Procedural ruled-out paths and trigger cues (`tags` + `links`).
    let clean_ruled_out = normalize_ruled_out_paths(
        &fields.ruled_out_paths,
        fields.require_dream_procedural_cues,
    )?;
    let (clean_cues, cue_links) =
        normalize_trigger_cues(&fields.trigger_cues, fields.require_dream_procedural_cues)?;

    let mut final_body = fields.body.clone();
    let mut meta = json!({});
    if !clean_ruled_out.is_empty() {
        meta["ruled_out_paths"] = Value::Array(
            clean_ruled_out
                .iter()
                .map(|p| Value::String(p.clone()))
                .collect(),
        );
        let missing: Vec<&String> = clean_ruled_out
            .iter()
            .filter(|p| !final_body.contains(p.as_str()))
            .collect();
        if !missing.is_empty() {
            final_body.push_str("\n\nRuled-out paths:");
            for path in missing {
                final_body.push_str("\n- ");
                final_body.push_str(path);
            }
        }
    }
    if !clean_cues.is_empty() {
        meta["trigger_cues"] = Value::Array(
            clean_cues
                .iter()
                .map(|c| Value::String(c.clone()))
                .collect(),
        );
    }

    let final_tags = combine_tags_and_cues(&fields.tags, &clean_cues);

    // 6. Validate explicit links and merge deduplicated trigger-cue links (`<= 64`).
    let links = compile_delta_links(
        &fields.explicit_links,
        cue_links,
        clean_events,
        visible_items,
        rem_ctx,
        batch_constraint,
    )?;

    // 7. Duplicate proposal guard matching `cz-core::apply_reserved_run`.
    let redacted_title = redact_secrets(&fields.title)?;
    let redacted_body = redact_secrets(&final_body)?;
    if redacted_title.trim().is_empty() {
        return Err(KernelError::InvalidInput(
            "curation delta title must not be empty after sanitization".to_owned(),
        ));
    }
    let dedup_key = (
        fields.target_scope.as_str().to_owned(),
        fields.kind.to_owned(),
        redacted_title,
        redacted_body,
    );
    if !proposed_dedup_keys.insert(dedup_key) {
        return Err(KernelError::InvalidInput(
            "duplicate curation Item proposal in one run".to_owned(),
        ));
    }

    let review_only = super::promote::requires_promotion_review(
        kernel,
        curator_ctx,
        scope_chain,
        &fields.target_scope,
        &deduped_sources,
        visible_items,
        clean_events,
    )?;
    Ok(CurationSave {
        review_only,
        item: SaveItemRequest {
            ctx: curator_ctx.clone(),
            scope: fields.target_scope,
            kind: fields.kind.to_owned(),
            title: fields.title,
            body: final_body,
            tags: final_tags,
            pinned: fields.pinned,
            supersedes_id: fields.supersedes_id,
            corrects_id: fields.corrects_id,
            source_ids: deduped_sources,
            relies_on: deduped_relies_on,
            root_id: None,
            anchors: Vec::new(),
            meta,
            approval: None,
            valid_from: effective_valid_from,
            valid_to: fields.valid_to,
        },
        links,
    })
}

/// Default `valid_from` for a `Supersession` delta omitting it (`CUR-03`, `CON-03`): newest
/// `event_time` among cited clean Events, or `valid_from` (falling back to `updated_at`) among
/// cited visible Items. Keeps prior history readable under `as_of` without rejecting a paid run.
fn default_supersession_valid_from(
    source_ids: &[String],
    clean_events: &CleanEventOrigins,
    visible_items: &BTreeMap<ItemId, ItemRecord>,
) -> Option<EpochMs> {
    source_ids
        .iter()
        .filter_map(|src| {
            if src.starts_with("ev_") {
                clean_events
                    .get(src.as_str())
                    .map(|(_, _, event_time)| *event_time)
            } else if let Ok(item_id) = ItemId::parse(src.as_str()) {
                visible_items
                    .get(&item_id)
                    .map(|item| item.valid_from.unwrap_or(item.updated_at))
            } else {
                None
            }
        })
        .max_by_key(|ts| ts.0)
}

fn validate_target_item(
    target: &ItemId,
    visible_items: &BTreeMap<ItemId, ItemRecord>,
    rem_ctx: Option<&RemProvenanceContext>,
    batch_constraint: Option<&BatchEvidenceConstraint<'_>>,
) -> Result<(), KernelError> {
    if let Some(constraint) = batch_constraint
        && !constraint.item_ids.contains(target.as_str())
    {
        return Err(KernelError::InvalidInput(format!(
            "curation lineage/dependency target '{target}' was not in the batch's existing_items"
        )));
    }
    let Some(item) = visible_items.get(target) else {
        return Err(KernelError::InvalidInput(format!(
            "curation target Item '{target}' is not visible in scope_chain"
        )));
    };
    if let Some(rem) = rem_ctx
        && (item.pinned || !rem.is_clean_l1_item(target.as_str()))
    {
        return Err(KernelError::InvalidInput(format!(
            "REM target Item '{target}' must be an unpinned L1 Item backed by clean L2 evidence"
        )));
    }
    Ok(())
}

fn validate_interval(
    valid_from: Option<EpochMs>,
    valid_to: Option<EpochMs>,
) -> Result<(), KernelError> {
    for ts in [valid_from, valid_to].into_iter().flatten() {
        if ts.0 < 0 {
            return Err(KernelError::InvalidInput(
                "curation delta valid_from/valid_to must be >= 0".to_owned(),
            ));
        }
    }
    if let (Some(from), Some(to)) = (valid_from, valid_to)
        && to <= from
    {
        return Err(KernelError::InvalidInput(
            "curation delta valid_to must be > valid_from".to_owned(),
        ));
    }
    Ok(())
}

fn normalize_ruled_out_paths(
    paths: &[String],
    require_non_empty: bool,
) -> Result<Vec<String>, KernelError> {
    if paths.len() > MAX_RULED_OUT_PATHS {
        return Err(KernelError::InvalidInput(format!(
            "ruled_out_paths accepts at most {MAX_RULED_OUT_PATHS} entries"
        )));
    }
    let mut out = Vec::with_capacity(paths.len());
    let mut seen = BTreeSet::new();
    for raw in paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return Err(KernelError::InvalidInput(
                "ruled_out_paths entries must be non-empty and free of control characters"
                    .to_owned(),
            ));
        }
        if seen.insert(trimmed.to_ascii_lowercase()) {
            out.push(trimmed.to_owned());
        }
    }
    if require_non_empty && out.is_empty() {
        return Err(KernelError::InvalidInput(
            "DeepDream procedural deltas must preserve at least 1 ruled_out_paths entry".to_owned(),
        ));
    }
    Ok(out)
}

fn normalize_trigger_cues(
    cues: &[String],
    require_dream_count: bool,
) -> Result<(Vec<String>, Vec<CurationLink>), KernelError> {
    if cues.is_empty() {
        if require_dream_count {
            return Err(KernelError::InvalidInput(
                "DeepDream procedural deltas require 2..=3 trigger_cues".to_owned(),
            ));
        }
        return Ok((Vec::new(), Vec::new()));
    }
    if !(2..=3).contains(&cues.len()) {
        return Err(KernelError::InvalidInput(format!(
            "procedural trigger_cues must contain 2..=3 entries when present, got {}",
            cues.len()
        )));
    }

    let mut clean_cues = Vec::with_capacity(cues.len());
    let mut links = Vec::with_capacity(cues.len());
    let mut seen_slugs = BTreeSet::new();

    for raw in cues {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_TRIGGER_CUE_BYTES
            || trimmed.chars().any(char::is_control)
        {
            return Err(KernelError::InvalidInput(
                "trigger_cues entries must be 1..=512 non-control bytes".to_owned(),
            ));
        }
        let slug = slugify_entity_cue(trimmed)?;
        if !seen_slugs.insert(slug.clone()) {
            return Err(KernelError::InvalidInput(
                "trigger_cues entries must be distinct".to_owned(),
            ));
        }
        clean_cues.push(trimmed.to_owned());
        links.push(CurationLink {
            rel: "about".to_owned(),
            dst_id: format!("entity:{slug}"),
            weight: 1.0,
            meta: json!({ "trigger_cue": trimmed }),
        });
    }
    Ok((clean_cues, links))
}

fn slugify_entity_cue(cue: &str) -> Result<String, KernelError> {
    let mut slug = String::new();
    let mut prev_sep = false;
    for ch in cue.chars() {
        if ch.is_alphanumeric() {
            for lower in ch.to_lowercase() {
                if slug.len() + lower.len_utf8() <= 128 {
                    slug.push(lower);
                }
            }
            prev_sep = false;
        } else if matches!(ch, '/' | '.' | '-' | '_') && !slug.is_empty() && !prev_sep {
            if slug.len() < 128 {
                slug.push(ch);
                prev_sep = true;
            }
        } else if !slug.is_empty() && !prev_sep && slug.len() < 128 {
            slug.push('_');
            prev_sep = true;
        }
    }
    let trimmed = slug
        .trim_matches(|c: char| matches!(c, '_' | '.' | '/' | '-'))
        .to_owned();
    if trimmed.is_empty() {
        return Err(KernelError::InvalidInput(
            "trigger_cue must contain at least one alphanumeric character".to_owned(),
        ));
    }
    Ok(trimmed)
}

fn combine_tags_and_cues(tags: &str, cues: &[String]) -> String {
    let mut parts = Vec::new();
    let trimmed_tags = tags.trim();
    if !trimmed_tags.is_empty() {
        parts.push(trimmed_tags.to_owned());
    }
    for cue in cues {
        parts.push(cue.clone());
    }
    parts.join(", ")
}

fn compile_delta_links(
    explicit: &[ProposedLink],
    cue_links: Vec<CurationLink>,
    clean_events: &CleanEventOrigins,
    visible_items: &BTreeMap<ItemId, ItemRecord>,
    rem_ctx: Option<&RemProvenanceContext>,
    batch_constraint: Option<&BatchEvidenceConstraint<'_>>,
) -> Result<Vec<CurationLink>, KernelError> {
    let mut seen_edges: BTreeSet<(String, String)> = BTreeSet::new();
    let mut out = Vec::with_capacity(explicit.len() + cue_links.len());

    for link in explicit {
        validate_proposed_link(link, clean_events, visible_items, rem_ctx, batch_constraint)?;
        if !seen_edges.insert((link.rel.clone(), link.dst_id.clone())) {
            return Err(KernelError::InvalidInput(format!(
                "duplicate link ({}, {}) on curation delta",
                link.rel, link.dst_id
            )));
        }
        out.push(CurationLink {
            rel: link.rel.clone(),
            dst_id: link.dst_id.clone(),
            weight: link.weight,
            meta: link.meta.clone(),
        });
    }

    for cue_link in cue_links {
        if seen_edges.insert((cue_link.rel.clone(), cue_link.dst_id.clone())) {
            out.push(cue_link);
        }
    }

    if out.len() > MAX_LINKS_PER_DELTA {
        return Err(KernelError::InvalidInput(format!(
            "curation delta links exceed limit of {MAX_LINKS_PER_DELTA}"
        )));
    }
    Ok(out)
}

fn validate_proposed_link(
    link: &ProposedLink,
    clean_events: &CleanEventOrigins,
    visible_items: &BTreeMap<ItemId, ItemRecord>,
    rem_ctx: Option<&RemProvenanceContext>,
    batch_constraint: Option<&BatchEvidenceConstraint<'_>>,
) -> Result<(), KernelError> {
    let rel_ok = !link.rel.is_empty()
        && link.rel.len() <= MAX_LINK_REL_BYTES
        && link.rel.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b':' | b'-')
        });
    if !rel_ok {
        return Err(KernelError::InvalidInput(format!(
            "link rel '{}' must be 1..={MAX_LINK_REL_BYTES} ASCII [a-z0-9_:-]",
            link.rel
        )));
    }

    let dst = link.dst_id.as_str();
    if dst.is_empty()
        || dst.trim() != dst
        || dst.len() > MAX_LINK_ENDPOINT_BYTES
        || dst.chars().any(char::is_control)
    {
        return Err(KernelError::InvalidInput(
            "link dst_id must be non-empty, trimmed, <= 256 bytes, and control-free".to_owned(),
        ));
    }
    if let Some(rest) = dst.strip_prefix("entity:") {
        if rest.is_empty() || rest.chars().any(char::is_whitespace) {
            return Err(KernelError::InvalidInput(format!(
                "entity link dst_id '{dst}' must be non-empty without whitespace"
            )));
        }
    } else if dst.starts_with("ev_") {
        EventId::parse(dst)?;
        if let Some(constraint) = batch_constraint
            && !constraint.event_ids.contains(dst)
        {
            return Err(KernelError::InvalidInput(format!(
                "link Event target '{dst}' was absent from batch input"
            )));
        }
        if !clean_events.contains_key(dst) {
            return Err(KernelError::InvalidInput(format!(
                "link Event target '{dst}' is invisible or tainted"
            )));
        }
    } else if dst.starts_with("it_") {
        let item_id = ItemId::parse(dst)?;
        validate_target_item(&item_id, visible_items, rem_ctx, batch_constraint)?;
    } else {
        return Err(KernelError::InvalidInput(format!(
            "link dst_id '{dst}' must be an EventId, ItemId, or entity:<key>"
        )));
    }

    if !link.weight.is_finite() || link.weight <= 0.0 || link.weight > MAX_LINK_WEIGHT {
        return Err(KernelError::InvalidInput(format!(
            "link weight must be finite and in (0.0, {MAX_LINK_WEIGHT}]"
        )));
    }
    if !link.meta.is_object() {
        return Err(KernelError::InvalidInput(
            "link meta must be a JSON object".to_owned(),
        ));
    }
    let meta_bytes = serde_json::to_string(&link.meta)?.len();
    if meta_bytes > MAX_LINK_META_BYTES {
        return Err(KernelError::InvalidInput(format!(
            "link meta exceeds {MAX_LINK_META_BYTES} bytes"
        )));
    }
    Ok(())
}

fn delta_sources_and_links(delta: &CurationDelta) -> (&[String], &[ProposedLink]) {
    match delta {
        CurationDelta::SessionDigest(d) => (&d.source_ids, &d.links),
        CurationDelta::CanonicalState(d) => (&d.source_ids, &d.links),
        CurationDelta::Procedural(d) => (&d.source_ids, &d.links),
        CurationDelta::Correction(d) => (&d.source_ids, &d.links),
        CurationDelta::RemStateMerge(d) => (&d.source_ids, &d.links),
        CurationDelta::RemPlaybookMerge(d) => (&d.source_ids, &d.links),
    }
}

fn extract_delta_fields(
    scope_chain: &ScopeChainRequest,
    enforced_tier: Option<CurationTier>,
    delta: &CurationDelta,
) -> NormalizedDeltaFields {
    let primary = &scope_chain.primary;
    match delta {
        CurationDelta::SessionDigest(d) => NormalizedDeltaFields {
            target_scope: primary.clone(),
            kind: "session_digest",
            title: d.title.clone(),
            body: d.body.clone(),
            tags: d.tags.clone(),
            pinned: d.pinned,
            supersedes_id: None,
            corrects_id: None,
            source_ids: d.source_ids.clone(),
            relies_on: Vec::new(),
            valid_from: d.valid_from,
            valid_to: d.valid_to,
            ruled_out_paths: Vec::new(),
            trigger_cues: Vec::new(),
            require_dream_procedural_cues: false,
            explicit_links: d.links.clone(),
        },
        CurationDelta::CanonicalState(d) => NormalizedDeltaFields {
            target_scope: d.target_scope.clone().unwrap_or_else(|| primary.clone()),
            kind: d.kind.as_str(),
            title: d.title.clone(),
            body: d.body.clone(),
            tags: d.tags.clone(),
            pinned: d.pinned,
            supersedes_id: d.supersedes_id.clone(),
            corrects_id: d.corrects_id.clone(),
            source_ids: d.source_ids.clone(),
            relies_on: d.relies_on.clone(),
            valid_from: d.valid_from,
            valid_to: d.valid_to,
            ruled_out_paths: Vec::new(),
            trigger_cues: Vec::new(),
            require_dream_procedural_cues: false,
            explicit_links: d.links.clone(),
        },
        CurationDelta::Procedural(d) => NormalizedDeltaFields {
            target_scope: d.target_scope.clone().unwrap_or_else(|| primary.clone()),
            kind: d.kind.as_str(),
            title: d.title.clone(),
            body: d.body.clone(),
            tags: d.tags.clone(),
            pinned: d.pinned,
            supersedes_id: d.supersedes_id.clone(),
            corrects_id: d.corrects_id.clone(),
            source_ids: d.source_ids.clone(),
            relies_on: d.relies_on.clone(),
            valid_from: d.valid_from,
            valid_to: d.valid_to,
            ruled_out_paths: d.ruled_out_paths.clone(),
            trigger_cues: d.trigger_cues.clone(),
            require_dream_procedural_cues: enforced_tier == Some(CurationTier::DeepDream)
                || d.kind == ProceduralKind::Playbook,
            explicit_links: d.links.clone(),
        },
        CurationDelta::Correction(d) => NormalizedDeltaFields {
            target_scope: d.target_scope.clone().unwrap_or_else(|| primary.clone()),
            kind: d.kind.as_str(),
            title: d.title.clone(),
            body: d.body.clone(),
            tags: d.tags.clone(),
            pinned: d.pinned,
            supersedes_id: None,
            corrects_id: Some(d.corrects_id.clone()),
            source_ids: d.source_ids.clone(),
            relies_on: d.relies_on.clone(),
            valid_from: d.valid_from,
            valid_to: d.valid_to,
            ruled_out_paths: Vec::new(),
            trigger_cues: Vec::new(),
            require_dream_procedural_cues: false,
            explicit_links: d.links.clone(),
        },
        CurationDelta::RemStateMerge(d) => NormalizedDeltaFields {
            target_scope: d.target_scope.clone().unwrap_or_else(|| primary.clone()),
            kind: d.kind.as_str(),
            title: d.title.clone(),
            body: d.body.clone(),
            tags: d.tags.clone(),
            pinned: d.pinned,
            supersedes_id: d.supersedes_id.clone(),
            corrects_id: d.corrects_id.clone(),
            source_ids: d.source_ids.clone(),
            relies_on: d.relies_on.clone(),
            valid_from: d.valid_from,
            valid_to: d.valid_to,
            ruled_out_paths: Vec::new(),
            trigger_cues: Vec::new(),
            require_dream_procedural_cues: false,
            explicit_links: d.links.clone(),
        },
        CurationDelta::RemPlaybookMerge(d) => NormalizedDeltaFields {
            target_scope: d.target_scope.clone().unwrap_or_else(|| primary.clone()),
            kind: d.kind.as_str(),
            title: d.title.clone(),
            body: d.body.clone(),
            tags: d.tags.clone(),
            pinned: d.pinned,
            supersedes_id: d.supersedes_id.clone(),
            corrects_id: d.corrects_id.clone(),
            source_ids: d.source_ids.clone(),
            relies_on: d.relies_on.clone(),
            valid_from: d.valid_from,
            valid_to: d.valid_to,
            ruled_out_paths: d.ruled_out_paths.clone(),
            trigger_cues: d.trigger_cues.clone(),
            require_dream_procedural_cues: false,
            explicit_links: d.links.clone(),
        },
    }
}
