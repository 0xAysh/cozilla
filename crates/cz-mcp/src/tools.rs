//! `M4b` 6-tool MCP registry and strict `serde(deny_unknown_fields)` handlers (`MCP-01`, `MCP-02`, `CON-08`).

use std::io::Write;

use serde::Deserialize;
use serde_json::{Value, json};

use cz_coding::{
    CodingHarness, ResumeRequest, VerifyRequest, enrich_similar_active, similar_item_exclude_ids,
    similar_item_query_text,
};
use cz_core::{
    AnchorInput, Clock, Entropy, EpochMs, EventId, ItemId, Kernel, KernelError,
    MAX_ANCHORS_PER_ITEM, MmrMode, QuerySqlRequest, RecallReranker, RequestContext,
    SaveItemRequest, ScopeChainRequest, ScopeId, SearchRequest, SearchSortOrder, SliceRequest,
    WorkspaceFs, WorkspaceSnapshot,
};

use crate::{SemanticCandidates, SimilarItemLookup};

/// Optional launch-injected seams passed into tool dispatch (`MCP-03`, `SRC-05`, `SRC-08b`).
pub(crate) struct ToolServices<'a, C: Clock, F: WorkspaceFs, E: Entropy> {
    pub semantic: Option<&'a dyn SemanticCandidates<C, F, E>>,
    pub reranker: Option<&'a dyn RecallReranker>,
    pub similar_items: Option<&'a dyn SimilarItemLookup<C, F, E>>,
}

/// Return the MCP `tools/list` schema array advertising the 6 `M4b` tools (`MCP-01`).
pub fn list_tools_json() -> Value {
    json!([
        {
            "name": "memory_search",
            "description": "Search scoped L0/L1 curated Items and L2 Events using 4-slot weighted FTS5 and lexical MMR.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["query", "scope"],
                "properties": {
                    "query": { "type": "string" },
                    "scope": { "type": "string" },
                    "parent_scopes": { "type": "array", "items": { "type": "string" } },
                    "kind": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 25, "default": 8 },
                    "include_events": { "type": "boolean", "default": true },
                    "include_items": { "type": "boolean", "default": true },
                    "verify_anchors": { "type": "boolean", "default": true },
                    "compact": { "type": "boolean", "default": true },
                    "since": { "type": "integer", "minimum": 0, "description": "Inclusive lower bound (epoch ms) on Event event_time / Item updated_at." },
                    "until": { "type": "integer", "minimum": 0, "description": "Inclusive upper bound (epoch ms) on Event event_time / Item updated_at." },
                    "sort_by": { "type": "string", "enum": ["relevance", "chronological"], "default": "relevance" },
                    "mmr_mode": { "type": "string", "enum": ["auto", "on", "off"], "default": "auto" },
                    "as_of": { "type": "integer", "minimum": 0, "description": "Bi-temporal read timestamp (epoch ms) evaluating valid_from/valid_to windows." },
                    "include_historical": { "type": "boolean", "default": false, "description": "Include Items whose valid_to has already elapsed when as_of is omitted." },
                    "expand_links": { "type": "boolean", "default": true, "description": "Expand top hits 1 hop through scoped_links before reranking." }
                }
            }
        },
        {
            "name": "memory_slice",
            "description": "Retrieve a scoped causal window of raw L2 Events surrounding a given event_id.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["event_id", "scope"],
                "properties": {
                    "event_id": { "type": "string" },
                    "scope": { "type": "string" },
                    "parent_scopes": { "type": "array", "items": { "type": "string" } },
                    "window": { "type": "integer", "minimum": 0, "maximum": 20, "default": 6 }
                }
            }
        },
        {
            "name": "memory_save",
            "description": "Save a curated L0/L1 Item with optional Supersession/Correction lineage. Privileged writes (pinned or protected-scope rules) enter non-blocking Quarantine.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["scope", "kind", "title", "body"],
                "properties": {
                    "scope": { "type": "string" },
                    "kind": { "type": "string" },
                    "title": { "type": "string" },
                    "body": { "type": "string" },
                    "tags": { "type": "string", "default": "" },
                    "pinned": { "type": "boolean", "default": false },
                    "supersedes_id": { "type": "string" },
                    "corrects_id": { "type": "string" },
                    "source_ids": { "type": "array", "items": { "type": "string" } },
                    "relies_on": { "type": "array", "items": { "type": "string" } },
                    "root_id": { "type": "string" },
                    "anchors": {
                        "type": "array", "maxItems": MAX_ANCHORS_PER_ITEM,
                        "items": {
                            "type": "object", "additionalProperties": false,
                            "required": ["verifier", "ref_json"],
                            "properties": {
                                "verifier": { "type": "string", "pattern": "^[a-z0-9_]{1,64}$" },
                                "ref_json": { "type": "object" },
                                "fingerprint": { "type": ["string", "null"], "pattern": "^[a-f0-9]{64}$" }
                            }
                        }
                    },
                    "valid_from": { "type": "integer", "minimum": 0, "description": "Optional inclusive start of Bi-Temporal validity (epoch ms)." },
                    "valid_to": { "type": "integer", "minimum": 0, "description": "Optional exclusive end of Bi-Temporal validity (epoch ms; must exceed valid_from)." },
                    "meta": { "type": "object" }
                }
            }
        },
        {
            "name": "memory_resume",
            "description": "Compile a Resume Packet with the worktree Checkpoint, verified Anchors and recent Event pointers.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["scope"],
                "properties": {
                    "scope": { "type": "string" },
                    "parent_scopes": { "type": "array", "items": { "type": "string" } },
                    "workspace_snapshot": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["status_lines"],
                        "properties": {
                            "branch": { "type": ["string", "null"] },
                            "head_sha": { "type": ["string", "null"] },
                            "status_lines": { "type": "array", "items": { "type": "string" } },
                            "last_test_summary": { "type": ["string", "null"] }
                        }
                    }
                }
            }
        },
        {
            "name": "memory_verify",
            "description": "Check Anchor Freshness for visible Items against the bound worktree.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["item_ids", "scope"],
                "properties": {
                    "item_ids": { "type": "array", "minItems": 1, "maxItems": 50, "items": { "type": "string" } },
                    "scope": { "type": "string" },
                    "parent_scopes": { "type": "array", "items": { "type": "string" } }
                }
            }
        },
        {
            "name": "memory_query",
            "description": "Run one read-only SQL SELECT over the sandboxed scoped_events, scoped_items, and scoped_links views (<= 50 rows, <= 16 KiB JSON, 500 ms).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["sql", "scope"],
                "properties": {
                    "sql": { "type": "string", "minLength": 1, "maxLength": 16384 },
                    "scope": { "type": "string" },
                    "parent_scopes": { "type": "array", "items": { "type": "string" } },
                    "as_of": { "type": "integer", "minimum": 0, "description": "Bi-temporal read timestamp (epoch ms) filtering scoped_items." }
                }
            }
        }
    ])
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemorySearchArgs {
    query: String,
    scope: String,
    #[serde(default)]
    parent_scopes: Vec<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default = "default_search_limit")]
    limit: usize,
    #[serde(default = "default_true")]
    include_events: bool,
    #[serde(default = "default_true")]
    include_items: bool,
    #[serde(default = "default_true")]
    verify_anchors: bool,
    #[serde(default = "default_true")]
    compact: bool,
    #[serde(default)]
    since: Option<i64>,
    #[serde(default)]
    until: Option<i64>,
    #[serde(default)]
    sort_by: SearchSortOrder,
    #[serde(default)]
    mmr_mode: MmrMode,
    #[serde(default)]
    as_of: Option<i64>,
    #[serde(default)]
    include_historical: bool,
    #[serde(default = "default_true")]
    expand_links: bool,
}

fn default_search_limit() -> usize {
    8
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemorySliceArgs {
    event_id: String,
    scope: String,
    #[serde(default)]
    parent_scopes: Vec<String>,
    #[serde(default = "default_slice_window")]
    window: usize,
}

fn default_slice_window() -> usize {
    6
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemorySaveArgs {
    scope: String,
    kind: String,
    title: String,
    body: String,
    #[serde(default)]
    tags: String,
    #[serde(default)]
    pinned: bool,
    #[serde(default)]
    supersedes_id: Option<String>,
    #[serde(default)]
    corrects_id: Option<String>,
    #[serde(default)]
    source_ids: Vec<String>,
    #[serde(default)]
    relies_on: Vec<String>,
    #[serde(default)]
    root_id: Option<String>,
    #[serde(default)]
    anchors: Vec<AnchorInput>,
    #[serde(default)]
    valid_from: Option<i64>,
    #[serde(default)]
    valid_to: Option<i64>,
    #[serde(default)]
    meta: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemoryResumeArgs {
    scope: String,
    #[serde(default)]
    parent_scopes: Vec<String>,
    workspace_snapshot: Option<WorkspaceSnapshot>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemoryVerifyArgs {
    scope: String,
    #[serde(default)]
    parent_scopes: Vec<String>,
    item_ids: Vec<ItemId>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemoryQueryArgs {
    sql: String,
    scope: String,
    #[serde(default)]
    parent_scopes: Vec<String>,
    #[serde(default)]
    as_of: Option<i64>,
}

fn parse_args<T: serde::de::DeserializeOwned>(name: &str, args: Value) -> Result<T, KernelError> {
    serde_json::from_value(args)
        .map_err(|e| KernelError::InvalidInput(format!("invalid {name} args: {e}")))
}

/// Dispatch a single `tools/call` invocation against `Kernel` using transport-bound `ctx` (`MCP-01`..`MCP-05`).
pub(crate) fn dispatch_tool_call<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    tool_name: &str,
    raw_args: Value,
    services: ToolServices<'_, C, F, E>,
) -> Result<Value, KernelError> {
    // Reject caller-supplied `trust_tier` with ERR_PRIVILEGE_VIOLATION before serde (MCP-01, CON-07).
    if let Some(obj) = raw_args.as_object() {
        if obj.contains_key("trust_tier") {
            return Err(KernelError::PrivilegeViolation(
                "caller-supplied 'trust_tier' is prohibited".to_owned(),
            ));
        }
    } else {
        return Err(KernelError::InvalidInput(
            "tool arguments must be a JSON object".to_owned(),
        ));
    }

    match tool_name {
        "memory_search" => {
            let args: MemorySearchArgs = parse_args(tool_name, raw_args)?;
            if args.limit == 0 || args.limit > 25 {
                return Err(KernelError::InvalidInput("limit must be 1..=25".to_owned()));
            }
            let since = args.since.map(EpochMs::parse_non_negative).transpose()?;
            let until = args.until.map(EpochMs::parse_non_negative).transpose()?;
            let as_of = args.as_of.map(EpochMs::parse_non_negative).transpose()?;
            let scope_chain = parse_scope_chain(&args.scope, &args.parent_scopes)?;
            let external_candidates = services.semantic.map_or_else(Vec::new, |semantic| {
                let hints = semantic.candidates(kernel, ctx, &scope_chain, &args.query);
                if let Some(reason) = hints.warning {
                    // Diagnostics go to stderr only, never into tool output (MCP-04).
                    let _ = writeln!(
                        std::io::stderr(),
                        "warning: semantic recall degraded: {reason}"
                    );
                }
                hints.candidates
            });
            let external_ids: Vec<_> = external_candidates
                .iter()
                .map(|candidate| candidate.id.clone())
                .collect();
            let harness = CodingHarness::with_default_policy(kernel)?;
            let mut resp = harness.search_with_reranker(
                SearchRequest {
                    ctx: ctx.clone(),
                    scope_chain,
                    query: args.query,
                    kind: args.kind,
                    limit: args.limit,
                    include_events: args.include_events,
                    include_items: args.include_items,
                    verify_anchors: args.verify_anchors,
                    compact: args.compact,
                    external_candidates,
                    since,
                    until,
                    sort_by: args.sort_by,
                    mmr_mode: args.mmr_mode,
                    as_of,
                    include_historical: args.include_historical,
                    expand_links: args.expand_links,
                },
                services.reranker,
            )?;
            // Prefix Missing hit titles with `[STALE · MISSING] ` only in the MCP output layer (`CON-08`).
            for hit in &mut resp.hits {
                if let Some(ref badge) = hit.stale_badge {
                    let prefix = format!("{badge} ");
                    if !hit.title.starts_with(&prefix) {
                        hit.title = format!("{prefix}{}", hit.title);
                    }
                }
            }
            // Only acknowledge hints for hits already revalidated and present in the response.
            let hybrid_used = resp.hits.iter().any(|hit| external_ids.contains(&hit.id));
            let mut payload = serde_json::Map::new();
            payload.insert("hits".to_owned(), serde_json::to_value(resp.hits)?);
            payload.insert("total_candidates".to_owned(), json!(resp.total_candidates));
            payload.insert("hybrid_used".to_owned(), json!(hybrid_used));
            payload.insert("trace_id".to_owned(), json!(resp.trace_id));
            // Keep pre-M4b wire shape when no reranker rescored the pool (`CON-08`).
            if resp.reranked {
                payload.insert("reranked".to_owned(), json!(true));
            }
            Ok(Value::Object(payload))
        }
        "memory_slice" => {
            let args: MemorySliceArgs = parse_args(tool_name, raw_args)?;
            let scope_chain = parse_scope_chain(&args.scope, &args.parent_scopes)?;
            let event_id = EventId::parse(args.event_id)?;
            let resp = kernel.slice_events(SliceRequest {
                ctx: ctx.clone(),
                scope_chain,
                event_id,
                window: args.window,
            })?;
            Ok(serde_json::to_value(resp)?)
        }
        "memory_save" => {
            // Serde also accepts positional arrays for structs. Require named fields on the wire.
            if raw_args
                .get("anchors")
                .and_then(Value::as_array)
                .is_some_and(|anchors| anchors.iter().any(|a| !a.is_object()))
            {
                return Err(KernelError::InvalidInput(
                    "each anchor must be an object".to_owned(),
                ));
            }
            let args: MemorySaveArgs = parse_args(tool_name, raw_args)?;
            let scope = ScopeId::parse(args.scope)?;
            let supersedes_id = args.supersedes_id.map(ItemId::parse).transpose()?;
            let corrects_id = args.corrects_id.map(ItemId::parse).transpose()?;
            let valid_from = args
                .valid_from
                .map(EpochMs::parse_non_negative)
                .transpose()?;
            let valid_to = args.valid_to.map(EpochMs::parse_non_negative).transpose()?;
            let mut relies_on = Vec::with_capacity(args.relies_on.len());
            for id in args.relies_on {
                relies_on.push(ItemId::parse(id)?);
            }
            let meta = args.meta.unwrap_or_else(|| json!({}));
            let anchors = CodingHarness::with_default_policy(kernel)?
                .fingerprint_anchors(ctx, args.anchors)?;
            let mut receipt = kernel.save_item(SaveItemRequest {
                ctx: ctx.clone(),
                scope: scope.clone(),
                kind: args.kind,
                title: args.title,
                body: args.body,
                tags: args.tags,
                pinned: args.pinned,
                supersedes_id: supersedes_id.clone(),
                corrects_id: corrects_id.clone(),
                source_ids: args.source_ids,
                relies_on,
                root_id: args.root_id,
                anchors,
                meta,
                approval: None,
                valid_from,
                valid_to,
            })?;
            if let Some(lookup) = services.similar_items {
                let exclude_ids = similar_item_exclude_ids(
                    &receipt.item.id,
                    supersedes_id.as_ref(),
                    corrects_id.as_ref(),
                );
                let query_text = similar_item_query_text(&receipt.item);
                let hints = lookup.similar_active(
                    kernel,
                    ctx,
                    &ScopeChainRequest::single(scope.clone()),
                    &query_text,
                    &exclude_ids,
                );
                if let Some(reason) = hints.warning {
                    // Diagnostics go to stderr only, never into tool output (MCP-04).
                    let _ = writeln!(
                        std::io::stderr(),
                        "warning: similar-item lookup degraded: {reason}"
                    );
                }
                let candidate_ids: Vec<ItemId> =
                    hints.items.into_iter().map(|hit| hit.item_id).collect();
                enrich_similar_active(
                    kernel,
                    ctx,
                    &scope,
                    &mut receipt,
                    supersedes_id.as_ref(),
                    corrects_id.as_ref(),
                    &candidate_ids,
                    3,
                )?;
            }
            Ok(serde_json::to_value(receipt)?)
        }
        "memory_resume" => {
            if raw_args
                .get("workspace_snapshot")
                .is_some_and(|s| !s.is_object())
            {
                return Err(KernelError::InvalidInput(
                    "workspace_snapshot must be an object".to_owned(),
                ));
            }
            let args: MemoryResumeArgs = parse_args(tool_name, raw_args)?;
            let resp = CodingHarness::with_default_policy(kernel)?.resume(ResumeRequest {
                ctx: ctx.clone(),
                scope_chain: parse_scope_chain(&args.scope, &args.parent_scopes)?,
                workspace_snapshot: args.workspace_snapshot,
            })?;
            Ok(serde_json::to_value(resp)?)
        }
        "memory_verify" => {
            let args: MemoryVerifyArgs = parse_args(tool_name, raw_args)?;
            let resp = CodingHarness::with_default_policy(kernel)?.verify_items(VerifyRequest {
                ctx: ctx.clone(),
                scope_chain: parse_scope_chain(&args.scope, &args.parent_scopes)?,
                item_ids: args.item_ids,
            })?;
            Ok(serde_json::to_value(resp)?)
        }
        "memory_query" => {
            let args: MemoryQueryArgs = parse_args(tool_name, raw_args)?;
            let as_of = args.as_of.map(EpochMs::parse_non_negative).transpose()?;
            let resp = kernel.query_sql(QuerySqlRequest {
                ctx: ctx.clone(),
                scope_chain: parse_scope_chain(&args.scope, &args.parent_scopes)?,
                sql: args.sql,
                as_of,
            })?;
            Ok(serde_json::to_value(resp)?)
        }
        other => Err(KernelError::InvalidInput(format!(
            "unknown or unavailable tool: '{other}'"
        ))),
    }
}

fn parse_scope_chain(
    scope: &str,
    parent_scopes: &[String],
) -> Result<ScopeChainRequest, KernelError> {
    let primary = ScopeId::parse(scope)?;
    let mut extra_roots = Vec::with_capacity(parent_scopes.len());
    for ps in parent_scopes {
        extra_roots.push(ScopeId::parse(ps)?);
    }
    Ok(ScopeChainRequest {
        primary,
        extra_roots,
    })
}
