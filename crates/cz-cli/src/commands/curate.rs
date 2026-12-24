//! Explicit, surprise-routed curation over a launch-bound Session (CUR-01..06).

mod jobs;
mod transport;

use cz_coding::{
    ApplyReservedCurationRequest, CodingHarness, CrossScopePromotionRequest, CurationBatch,
    CurationBatchRequest, CurationInputSet, MAX_REM_ITEMS, MAX_SEMANTIC_SIMILAR_HINTS,
    MAX_SESSION_EVENTS, MIN_SIMILAR_HINT_SCORE, OutcomeReviewRequest, RemSynthesisRequest,
    SimilarItemHint, SurpriseCheckRequest, curator_context, default_reasoning_effort,
};
use cz_core::{
    AdvanceSurpriseWatermarkRequest, ChannelName, Clock, CurationCursors, CurationRunId,
    CurationSettlement, CurationTier, Entropy, EventId, Kernel, KernelError, RequestContext,
    ReserveCurationRunRequest, ScopeChainRequest, SessionId, SettleCurationRunRequest, WorkspaceFs,
};
use serde_json::{Value, json};

use super::CommandEnv;
use crate::config::{CurationConfig, LaunchBinding};
use crate::io::write_stdout_line;
use transport::{Failure, Transport};

/// Explicit curation modes. Automatic routing never schedules REM (D13).
#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum CurateMode {
    Auto,
    Digest,
    Dream,
    Rem,
    PostMortem,
}

/// Operator opt-in for one bounded curation run (CON-11).
#[derive(Debug, clap::Args)]
pub struct CurateArgs {
    #[arg(long)]
    pub(crate) scope: Option<String>,
    #[arg(long, value_enum, default_value = "auto")]
    mode: CurateMode,
    /// Review bound direct children for promotion and include them in REM synthesis.
    #[arg(long)]
    include_children: bool,
    /// Submit an OpenAI or Anthropic batch, or collect it on a later run.
    #[arg(long)]
    pub(crate) batch: bool,
    /// Preview the tier, batch size and cost ceiling without sending or writing.
    #[arg(long)]
    dry_run: bool,
    /// Digest routine Events instead of skipping them in auto mode.
    #[arg(long)]
    force: bool,
    /// Override this run's USD cap, subject to the rolling 24-hour cap.
    #[arg(long, allow_negative_numbers = true)]
    budget_usd: Option<f64>,
}

enum Plan {
    Session(CurationBatchRequest),
    Rem(RemSynthesisRequest),
}

impl Plan {
    fn preview<C: Clock, F: WorkspaceFs, E: Entropy>(
        &self,
        harness: &CodingHarness<'_, C, F, E>,
    ) -> Result<CurationBatch, KernelError> {
        match self {
            Self::Session(req) => harness.prepare_curation_batch(req.clone()),
            Self::Rem(req) => harness.prepare_rem_synthesis_batch(req.clone()),
        }
    }

    fn capture<C: Clock, F: WorkspaceFs, E: Entropy>(
        self,
        harness: &CodingHarness<'_, C, F, E>,
        expected: &CurationBatch,
    ) -> Result<CurationInputSet, KernelError> {
        let (batch, input) = match self {
            Self::Session(req) => harness.prepare_reserved_curation_batch(req)?,
            Self::Rem(req) => harness.prepare_reserved_rem_synthesis_batch(req)?,
        };
        if batch != *expected {
            return Err(KernelError::Conflict(
                "curation batch changed during reservation".into(),
            ));
        }
        Ok(input)
    }
}

fn semantic_hints<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    req: &CurationBatchRequest,
    batch: &CurationBatch,
) -> Vec<SimilarItemHint> {
    let hints = || {
        let query = env.launch.semantic_query().ok()??;
        let text = batch
            .events
            .iter()
            .map(|event| format!("{}\n{}", event.title, event.body))
            .collect::<Vec<_>>()
            .join("\n");
        let outcome = query.similar_active_candidates(
            env.kernel,
            &req.ctx,
            &req.scope_chain,
            &text,
            MIN_SIMILAR_HINT_SCORE,
            MAX_SEMANTIC_SIMILAR_HINTS,
        );
        match outcome.degraded {
            None => Some(
                outcome
                    .candidates
                    .iter()
                    .filter_map(SimilarItemHint::from_external_candidate)
                    .collect(),
            ),
            // No qualifying neighbour is a healthy lookup, not a degradation.
            Some(cz_embed::DegradeReason::Empty) => Some(Vec::new()),
            Some(_) => None,
        }
    };
    hints().unwrap_or_else(|| {
        let _ = writeln!(
            env.io.stderr,
            "warning: semantic conflict lookup degraded, using lexical hints"
        );
        Vec::new()
    })
}

pub(crate) fn cmd_curate<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    binding: LaunchBinding,
    args: CurateArgs,
) -> Result<i32, KernelError> {
    let chain = ScopeChainRequest::single(binding.chain.primary.clone());
    let session = match env.launch.resolve_session_with_pid_fallback() {
        Some(session) => session,
        None => {
            let id = EventId::generate(env.kernel.clock(), env.kernel.entropy());
            SessionId::parse(format!("curate_{}", &id.as_str()[3..]))?
        }
    };
    let ctx = curator_context(&env.launch.build_request_context(
        binding.chain,
        ChannelName::parse("cli")?,
        Some(session),
        None,
    )?)?;
    if !args.dry_run {
        env.kernel.ensure_clean_curator(&ctx)?;
    }
    let harness = CodingHarness::with_default_policy(env.kernel)?;
    let cursors = env
        .kernel
        .read_curation_state(&chain.primary)?
        .as_ref()
        .map(CurationCursors::from)
        .unwrap_or_default();
    let since = cursors
        .last_curated_lamport_ts
        .max(cursors.surprise_watermark_ts);
    let surprise = harness.detect_session_surprise(SurpriseCheckRequest {
        ctx: ctx.clone(),
        scope_chain: chain.clone(),
        since_lamport_ts: since,
    })?;
    let tier = match args.mode {
        CurateMode::Auto => surprise.recommended_tier,
        CurateMode::Digest => CurationTier::Digest,
        CurateMode::Dream => CurationTier::DeepDream,
        CurateMode::PostMortem => CurationTier::PostMortem,
        CurateMode::Rem => CurationTier::RemSynthesis,
    };
    let mut summary = json!({
        "scope": chain.primary,
        "tier": tier,
        "surprise": surprise,
        "skipped": true,
        "dry_run": args.dry_run,
        "batch_size": 0,
        "upper_bound_micros": 0,
        "reasoning_effort": default_reasoning_effort(tier),
    });
    let pending = if args.dry_run {
        jobs::Pending::default()
    } else {
        jobs::resume(env, &ctx, args.batch, args.include_children, &mut summary)?
    };
    if pending.stop {
        return report(env, summary);
    }
    if args.batch {
        CurationConfig::provider(env.launch, tier, true)?;
    }
    let mut include_children = args.include_children;
    if include_children
        && env
            .kernel
            .list_child_scopes(&ctx, &chain.primary)?
            .is_empty()
    {
        let _ = writeln!(
            env.io.stderr,
            "warning: no direct child Scopes bound through MEM_EXTRA_ROOTS; continuing on the parent"
        );
        include_children = false;
    }
    if matches!(args.mode, CurateMode::Auto) && !args.force && !surprise.should_curate {
        if !args.dry_run && surprise.newest_lamport_ts > since {
            env.kernel
                .advance_surprise_watermark(AdvanceSurpriseWatermarkRequest {
                    ctx: ctx.clone(),
                    scope_id: chain.primary.clone(),
                    expected_cursors: cursors,
                    surprise_watermark_ts: surprise.newest_lamport_ts,
                })?;
        }
        if !args.dry_run {
            reviews(&harness, &ctx, include_children, &mut summary)?;
        }
        return report(env, summary);
    }

    let mut plan = if tier == CurationTier::RemSynthesis {
        Plan::Rem(RemSynthesisRequest {
            ctx: ctx.clone(),
            scope_chain: chain.clone(),
            include_children,
            max_items: MAX_REM_ITEMS,
        })
    } else {
        Plan::Session(CurationBatchRequest {
            ctx: ctx.clone(),
            scope_chain: chain.clone(),
            tier,
            max_events: MAX_SESSION_EVENTS,
            similar_active_hints: Vec::new(),
        })
    };
    let mut batch = plan.preview(&harness)?;
    let mut size = if tier == CurationTier::RemSynthesis {
        batch.existing_items.len()
    } else {
        batch.events.len()
    };
    if size == 0 {
        if !args.dry_run {
            reviews(&harness, &ctx, include_children, &mut summary)?;
        }
        return report(env, summary);
    }
    if args.batch && pending.duplicate(&chain.primary, &batch) {
        return report(env, summary);
    }
    let config = CurationConfig::from_launch(env.launch, tier, args.budget_usd, args.batch, None)?;
    let transport = Transport::new(&config)?;
    // An oversized oldest slice would fail on every run, so halve it until the per-run cap admits
    // it. The Events left out stay after the cursor for a later run. One Event still over the cap
    // is denied by the reservation below.
    let (body, bound) = loop {
        if !args.dry_run
            && env.launch.embedding.is_some()
            && let Plan::Session(req) = &mut plan
        {
            req.similar_active_hints = semantic_hints(env, req, &batch);
            if !req.similar_active_hints.is_empty() {
                let enriched = plan.preview(&harness)?;
                if enriched.events != batch.events {
                    return Err(KernelError::Conflict(
                        "curation Events changed during lookup".into(),
                    ));
                }
                batch = enriched;
            }
        }
        let prepared = transport.prepare(&batch, args.batch);
        let oversized = match &prepared {
            Ok((_, bound)) => bound.estimated_cost_micros > config.run_cap,
            Err(err) => matches!(err, KernelError::PayloadTooLarge(_)),
        };
        let Plan::Session(req) = &mut plan else {
            break prepared?;
        };
        if !oversized || size <= 1 {
            break prepared?;
        }
        req.max_events = size / 2;
        req.similar_active_hints.clear();
        batch = plan.preview(&harness)?;
        size = batch.events.len();
        if args.batch && pending.duplicate(&chain.primary, &batch) {
            return report(env, summary);
        }
    };
    summary["batch_size"] = json!(size);
    summary["upper_bound_micros"] = json!(bound.estimated_cost_micros);
    summary["skipped"] = json!(false);
    if args.dry_run {
        return report(env, summary);
    }

    // The Kernel checks both caps under the same writer lock as the ledger insert.
    let run_id = env.kernel.reserve_curation_run(ReserveCurationRunRequest {
        ctx: ctx.clone(),
        scope_id: chain.primary,
        tier,
        model_id: config.model.clone(),
        reasoning_effort: default_reasoning_effort(tier).map(str::to_owned),
        upper_bound: bound,
        per_run_cap_micros: config.run_cap,
        rolling_24h_cap_micros: config.rolling_cap,
    })?;
    let input = match plan.capture(&harness, &batch) {
        Ok(input) => input,
        Err(err) => {
            env.kernel.release_unsent_curation_run(&ctx, &run_id)?;
            return Err(err);
        }
    };
    if args.batch {
        let submission = jobs::Jobs::open(&env.launch.mem_home, &env.launch.db_path)
            .map_err(Failure::Unsent)
            .and_then(|jobs| jobs.submit(&config, &transport, run_id.clone(), input, &body));
        match submission {
            Ok(()) => {
                summary["batch_status"] = json!("submitted");
                return report(env, summary);
            }
            Err(Failure::Unsent(err)) => {
                env.kernel.release_unsent_curation_run(&ctx, &run_id)?;
                return Err(err);
            }
            Err(Failure::PossiblyBilled(err)) => {
                let _ = writeln!(
                    env.io.stderr,
                    "batch creation unresolved; reservation retained"
                );
                return Err(err);
            }
        }
    }
    let response = match transport.send(body) {
        Ok(response) => Ok(response),
        Err(Failure::Unsent(error)) => {
            env.kernel.release_unsent_curation_run(&ctx, &run_id)?;
            return Err(error);
        }
        Err(Failure::PossiblyBilled(error)) => Err(error),
    };
    if settle(
        &harness,
        env.kernel,
        &ctx,
        run_id,
        input,
        response,
        &mut summary,
    )? {
        reviews(&harness, &ctx, include_children, &mut summary)?;
    }
    report(env, summary)
}

// A parsed proposal goes through exactly one guarded application, including its
// validation failures. A transport or parse failure can only settle cost.
fn settle<C: Clock, F: WorkspaceFs, E: Entropy>(
    harness: &CodingHarness<'_, C, F, E>,
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    run_id: CurationRunId,
    input_set: CurationInputSet,
    response: Result<transport::Response, KernelError>,
    summary: &mut Value,
) -> Result<bool, KernelError> {
    let (usage, proposal) = match response {
        Ok(response) => (response.usage, response.proposal),
        Err(error) => (None, Err(error)),
    };
    let proposal = match proposal {
        Ok(proposal) => proposal,
        Err(error) => {
            let settlement = kernel.settle_curation_run(SettleCurationRunRequest {
                ctx: ctx.clone(),
                run_id,
                usage,
                application: None,
            })?;
            if matches!(settlement, CurationSettlement::AlreadySettled) {
                return Ok(false);
            }
            return Err(error);
        }
    };
    let applied = harness.apply_reserved_curation(ApplyReservedCurationRequest {
        ctx: ctx.clone(),
        run_id,
        input_set,
        usage,
        deltas: proposal.deltas,
        policy_candidate: proposal.policy_candidate,
    })?;
    if applied.already_settled {
        return Ok(false);
    }
    summary["skipped"] = json!(false);
    summary["usage"] = json!(applied.usage);
    summary["suggested_policy"] = json!(applied.suggested_policy);
    summary["rejected_policy"] = json!(applied.report.rejected_policy);
    summary["report"] = json!(applied.report);
    Ok(true)
}

fn reviews<C: Clock, F: WorkspaceFs, E: Entropy>(
    harness: &CodingHarness<'_, C, F, E>,
    ctx: &RequestContext,
    include_children: bool,
    summary: &mut Value,
) -> Result<(), KernelError> {
    let scope_chain = ScopeChainRequest::single(ctx.binding().primary.clone());
    let outcomes = harness.propose_outcome_reviews(OutcomeReviewRequest {
        ctx: ctx.clone(),
        scope_chain: scope_chain.clone(),
        config: Default::default(),
    })?;
    if outcomes != Default::default() {
        summary["outcome_reviews"] = json!(outcomes);
    }
    if include_children {
        summary["promotions"] = json!(harness.propose_cross_scope_promotions(
            CrossScopePromotionRequest {
                ctx: ctx.clone(),
                scope_chain,
                include_children,
            }
        )?);
    }
    Ok(())
}

fn report<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    summary: Value,
) -> Result<i32, KernelError> {
    if env.as_json {
        write_stdout_line(env.io.stdout, &serde_json::to_string(&summary)?)?;
    } else {
        write_stdout_line(
            env.io.stdout,
            &format!(
                "tier={} batch_size={} upper_bound_micros={} dry_run={} skipped={}",
                summary["tier"].as_str().unwrap_or_default(),
                summary["batch_size"],
                summary["upper_bound_micros"],
                summary["dry_run"],
                summary["skipped"]
            ),
        )?;
        if let Some(status) = summary["batch_status"].as_str() {
            write_stdout_line(env.io.stdout, &format!("batch {status}"))?;
        }
        for key in ["outcome_reviews", "promotions"] {
            if let Some(value) = summary.get(key) {
                write_stdout_line(env.io.stdout, &format!("{key}={value}"))?;
            }
        }
        if let Some(result) = summary.get("report") {
            write_stdout_line(
                env.io.stdout,
                &format!(
                    "{result} usage={} suggested_policy={}",
                    summary["usage"], summary["suggested_policy"]
                ),
            )?;
        }
    }
    Ok(if summary["dry_run"] == true { 2 } else { 0 })
}
