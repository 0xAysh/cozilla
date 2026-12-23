//! Explicit, surprise-routed curation over a launch-bound Session (CUR-01..06).

mod transport;

use cz_coding::{
    ApplyReservedCurationRequest, CodingHarness, CurationBatch, CurationBatchRequest,
    CurationInputSet, MAX_REM_ITEMS, MAX_SEMANTIC_SIMILAR_HINTS, MAX_SESSION_EVENTS,
    MIN_SIMILAR_HINT_SCORE, RemSynthesisRequest, SimilarItemHint, SurpriseCheckRequest,
    curator_context, default_reasoning_effort,
};
use cz_core::{
    AdvanceSurpriseWatermarkRequest, ChannelName, Clock, CurationCursors, CurationTier, Entropy,
    KernelError, ReserveCurationRunRequest, ScopeChainRequest, SettleCurationRunRequest,
    WorkspaceFs,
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
    /// Include bound direct children in REM synthesis.
    #[arg(long)]
    include_children: bool,
    /// Request asynchronous processing (currently unavailable).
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
        if outcome.degraded.is_some() {
            return None;
        }
        Some(
            outcome
                .candidates
                .iter()
                .filter_map(SimilarItemHint::from_external_candidate)
                .collect(),
        )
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
    if args.batch {
        return Err(KernelError::InvalidInput("--batch is unavailable".into()));
    }
    let chain = ScopeChainRequest::single(binding.chain.primary.clone());
    let ctx = curator_context(&env.launch.build_request_context(
        binding.chain,
        ChannelName::parse("cli")?,
        env.launch.resolve_session_with_pid_fallback(),
        None,
    )?)?;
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
    if matches!(args.mode, CurateMode::Auto) && !args.force && !surprise.should_curate {
        if !args.dry_run && surprise.newest_lamport_ts > since {
            env.kernel
                .advance_surprise_watermark(AdvanceSurpriseWatermarkRequest {
                    ctx,
                    scope_id: chain.primary,
                    expected_cursors: cursors,
                    surprise_watermark_ts: surprise.newest_lamport_ts,
                })?;
        }
        return report(env, summary);
    }

    let mut plan = if tier == CurationTier::RemSynthesis {
        Plan::Rem(RemSynthesisRequest {
            ctx: ctx.clone(),
            scope_chain: chain.clone(),
            include_children: args.include_children,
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
    let size = if tier == CurationTier::RemSynthesis {
        batch.existing_items.len()
    } else {
        batch.events.len()
    };
    if size == 0 {
        return report(env, summary);
    }
    let config = CurationConfig::from_env(tier, args.budget_usd)?;
    let transport = Transport::new(&config)?;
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
    let (body, bound) = transport.prepare(&batch)?;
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
    let sent = plan
        .capture(&harness, &batch)
        .map_err(Failure::Unsent)
        .and_then(|input| transport.send(body).map(|response| (input, response)));
    let (error, usage) = match sent {
        Err(Failure::Unsent(error)) => {
            env.kernel.release_unsent_curation_run(&ctx, &run_id)?;
            return Err(error);
        }
        Err(Failure::PossiblyBilled(error)) => (error, None),
        Ok((input_set, response)) => match response.proposal {
            Err(error) => (error, response.usage),
            Ok(proposal) => {
                // This call also settles validation failures. Never settle them twice.
                let applied = harness.apply_reserved_curation(ApplyReservedCurationRequest {
                    ctx,
                    run_id,
                    input_set,
                    usage: response.usage,
                    deltas: proposal.deltas,
                    policy_candidate: proposal.policy_candidate,
                })?;
                summary["usage"] = json!(applied.usage);
                summary["suggested_policy"] = json!(applied.suggested_policy);
                summary["rejected_policy"] = json!(applied.report.rejected_policy);
                summary["report"] = json!(applied.report);
                return report(env, summary);
            }
        },
    };
    env.kernel.settle_curation_run(SettleCurationRunRequest {
        ctx,
        run_id,
        usage,
        application: None,
    })?;
    Err(error)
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
