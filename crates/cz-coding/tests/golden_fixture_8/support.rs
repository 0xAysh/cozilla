//! Shared world, redaction, and stub-reranker helpers for Golden Fixture 8.

use std::collections::BTreeMap;

use cz_coding::{CodingHarness, GateRequest, GateResponse, coding_kernel_config};
use cz_core::{
    AuthorId, ChannelName, EpochMs, EventId, IngestRequest, ItemId, KernelError, LinkInput,
    LinkRecord, ListLinksRequest, MmrMode, RecallReranker, RequestContext, RerankCandidate,
    RerankScore, SaveItemRequest, ScopeChainRequest, ScopeId, SearchHit, SearchRequest,
    SearchResponse, SearchSortOrder, SessionId, UpsertLinksRequest,
};
use cz_testkit::kernel_fixtures::{
    START_MS, SimKernel, chain, ctx, ensure_scope_ticking, item_request, open_sim_kernel,
};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use regex::Regex;
use serde::Serialize;
use serde_json::json;
use tempfile::TempDir;

// ============================================================================
// Calendar (UTC). The Sim clock starts at 2025-12-06 (`START_MS`).
// ============================================================================

pub(crate) const DAY_MS: i64 = 86_400_000;
/// 2025-03-01.
pub(crate) const MARCH: i64 = 1_740_787_200_000;
/// 2025-04-01.
pub(crate) const APRIL: i64 = MARCH + 31 * DAY_MS;
/// 2025-06-01.
pub(crate) const JUNE: i64 = 1_748_736_000_000;
/// 2025-11-01.
pub(crate) const NOV: i64 = 1_761_955_200_000;
/// 2025-12-01.
pub(crate) const DEC: i64 = 1_764_547_200_000;

pub(crate) const SEED: u64 = 0x0000_00F8_2026_0008;
pub(crate) const REPO: &str = "repo:helios";
pub(crate) const WS: &str = "ws:main";
pub(crate) const SIBLING: &str = "ws:alice";

// ============================================================================
// Redaction
// ============================================================================

/// Real generated id → stable alias; every snapshot is checked for leftover ULIDs.
#[derive(Default)]
pub(crate) struct AliasMap {
    aliases: BTreeMap<String, String>,
}

impl AliasMap {
    pub(crate) fn register(&mut self, real_id: &str, alias: &str) {
        let previous = self.aliases.insert(real_id.to_owned(), alias.to_owned());
        assert!(previous.is_none(), "{real_id} registered twice");
    }

    pub(crate) fn alias(&self, id: &str) -> String {
        self.aliases
            .get(id)
            .cloned()
            .unwrap_or_else(|| format!("<unmapped:{id}>"))
    }

    pub(crate) fn aliases_of<'a>(&self, ids: impl IntoIterator<Item = &'a str>) -> Vec<String> {
        ids.into_iter().map(|id| self.alias(id)).collect()
    }

    pub(crate) fn redact(&self, value: &impl Serialize) -> String {
        let mut out = serde_json::to_string_pretty(value).unwrap();
        for (real_id, alias) in &self.aliases {
            out = out.replace(real_id, alias);
        }
        let ulid = Regex::new(r"(?:it|ev|tr|an|lk)_[0-7][0-9A-HJKMNP-TV-Z]{25}").unwrap();
        assert!(
            !ulid.is_match(&out),
            "unredacted ULID remained in golden snapshot text:\n{out}"
        );
        assert!(
            !out.contains("<unmapped:"),
            "unmapped id in snapshot:\n{out}"
        );
        out
    }
}

pub(crate) fn round4(value: f64) -> f64 {
    (value * 10_000.0).round() / 10_000.0
}

// ============================================================================
// World helpers
// ============================================================================

pub(crate) struct World {
    pub(crate) _dir: TempDir,
    pub(crate) kernel: SimKernel,
    pub(crate) aliases: AliasMap,
}

pub(crate) fn world() -> World {
    let dir = TempDir::new().unwrap();
    let mut config = coding_kernel_config(dir.path().join("store.db"));
    config.default_model_id = "claude-opus-5-5".to_owned();
    let kernel = open_sim_kernel(config, START_MS, SEED);
    ensure_scope_ticking(&kernel, REPO, None);
    ensure_scope_ticking(&kernel, WS, Some(REPO));
    ensure_scope_ticking(&kernel, SIBLING, Some(REPO));
    World {
        _dir: dir,
        kernel,
        aliases: AliasMap::default(),
    }
}

pub(crate) fn ws_chain() -> ScopeChainRequest {
    chain(WS, &[])
}

pub(crate) fn ws_ctx(session: &str) -> RequestContext {
    ctx(Some(session), ws_chain())
}

/// Ingest one Event on `channel` in `session` at `event_time`, after a 10 ms tick.
pub(crate) fn ingest(
    kernel: &SimKernel,
    scope: &str,
    channel: &str,
    session: &str,
    event_time: i64,
    title: &str,
    body: &str,
) -> EventId {
    kernel.clock().advance_ms(10);
    kernel
        .ingest(vec![IngestRequest {
            scope: ScopeId::parse(scope).unwrap(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse(channel).unwrap(),
            event_time: EpochMs(event_time),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: Some(SessionId::parse(session).unwrap()),
            bound_session_id: None,
            external_ref: None,
            entities: String::new(),
            title: title.to_owned(),
            body: body.to_owned(),
            raw: String::new(),
            kind: "note".to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap()
        .remove(0)
        .event_id
        .unwrap()
}

/// Save one Item after a 10 ms tick.
pub(crate) fn save(kernel: &SimKernel, req: SaveItemRequest) -> ItemId {
    kernel.clock().advance_ms(10);
    kernel.save_item(req).unwrap().item.id
}

/// A `fact` Item in `scope` with an optional validity window.
pub(crate) fn fact(
    session: &str,
    scope: &str,
    title: &str,
    body: &str,
    valid: (Option<i64>, Option<i64>),
) -> SaveItemRequest {
    SaveItemRequest {
        kind: "fact".to_owned(),
        body: body.to_owned(),
        tags: "helios".to_owned(),
        valid_from: valid.0.map(EpochMs),
        valid_to: valid.1.map(EpochMs),
        ..item_request(&ctx(Some(session), chain(scope, &[])), scope, title)
    }
}

pub(crate) fn search_req(query: &str) -> SearchRequest {
    SearchRequest {
        ctx: ws_ctx("sess_reader"),
        scope_chain: ws_chain(),
        query: query.to_owned(),
        kind: None,
        limit: 25,
        include_events: true,
        include_items: true,
        verify_anchors: false,
        since: None,
        until: None,
        sort_by: SearchSortOrder::Relevance,
        mmr_mode: MmrMode::Auto,
        compact: false,
        external_candidates: Vec::new(),
        as_of: None,
        include_historical: false,
        expand_links: true,
    }
}

pub(crate) fn hit_ids(resp: &SearchResponse) -> Vec<&str> {
    resp.hits.iter().map(|h| h.id.as_str()).collect()
}

pub(crate) fn hit<'a>(resp: &'a SearchResponse, id: &str) -> &'a SearchHit {
    let found = resp.hits.iter().find(|h| h.id == id);
    assert!(found.is_some(), "{id} not in {:?}", hit_ids(resp));
    found.unwrap()
}

/// `(id, score bits, bm25_norm bits)` + `total_candidates`: exact response comparison that
/// ignores only the per-call Trace id.
pub(crate) fn fingerprint(resp: &SearchResponse) -> (Vec<(String, u64, u64)>, usize, bool) {
    (
        resp.hits
            .iter()
            .map(|h| (h.id.clone(), h.score.to_bits(), h.bm25_norm.to_bits()))
            .collect(),
        resp.total_candidates,
        resp.reranked,
    )
}

pub(crate) fn edge(src: &str, rel: &str, dst: &str) -> LinkInput {
    LinkInput {
        src_id: src.to_owned(),
        rel: rel.to_owned(),
        dst_id: dst.to_owned(),
        weight: 1.0,
        meta: json!({}),
    }
}

pub(crate) fn upsert(
    kernel: &SimKernel,
    ctx: RequestContext,
    links: Vec<LinkInput>,
) -> Result<Vec<LinkRecord>, KernelError> {
    kernel.clock().advance_ms(2);
    kernel.upsert_links(UpsertLinksRequest {
        ctx,
        scope_id: ScopeId::parse(WS).unwrap(),
        links,
    })
}

pub(crate) fn links_from(kernel: &SimKernel, src: &str) -> Vec<LinkRecord> {
    kernel
        .list_links(ListLinksRequest {
            ctx: ws_ctx("sess_reader"),
            scope_chain: ws_chain(),
            src_id: Some(src.to_owned()),
            dst_id: None,
            rel: None,
            limit: 200,
            as_of: None,
            include_historical: false,
        })
        .unwrap()
}

pub(crate) fn gate(
    harness: &CodingHarness<'_, SimClock, SimWorkspaceFs, SimEntropy>,
    session: &str,
    prompt: &str,
    turn: &str,
) -> GateResponse {
    harness
        .run_gate(GateRequest {
            ctx: ws_ctx(session),
            scope_chain: ws_chain(),
            prompt: prompt.to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: Some(turn.to_owned()),
            turn_cursor: None,
            external_candidates: Vec::new(),
        })
        .unwrap()
}

/// Deterministic offline `RecallReranker`: a candidate's relevance is the highest cue weight
/// whose (lowercase) cue occurs in its title or body, else `floor`.
pub(crate) struct CueReranker {
    cues: Vec<(&'static str, f64)>,
    floor: f64,
    /// Extra scores for IDs the Kernel never offered (hostile probe, `RT-47`).
    foreign: Vec<(String, f64)>,
}

impl CueReranker {
    pub(crate) fn new(cues: &[(&'static str, f64)], floor: f64) -> Self {
        Self {
            cues: cues.to_vec(),
            floor,
            foreign: Vec::new(),
        }
    }

    pub(crate) fn with_foreign(mut self, foreign: Vec<(String, f64)>) -> Self {
        self.foreign = foreign;
        self
    }
}

impl RecallReranker for CueReranker {
    fn rerank(
        &self,
        _query: &str,
        candidates: &[RerankCandidate],
    ) -> Result<Vec<RerankScore>, KernelError> {
        let mut out: Vec<RerankScore> = self
            .foreign
            .iter()
            .map(|(id, relevance)| RerankScore {
                id: id.clone(),
                relevance: *relevance,
            })
            .collect();
        for cand in candidates {
            let text = format!("{} {}", cand.title, cand.body).to_lowercase();
            let relevance = self
                .cues
                .iter()
                .filter(|(cue, _)| text.contains(cue))
                .map(|(_, weight)| *weight)
                .fold(self.floor, f64::max);
            out.push(RerankScore {
                id: cand.id.clone(),
                relevance,
            });
        }
        Ok(out)
    }
}
