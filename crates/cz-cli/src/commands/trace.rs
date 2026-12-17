//! Trace inspection, operator feedback, and offline non-regression replay (`CON-11`, `TRC-03`, `US-23`, `US-24`).

use std::io::Write;

use cz_coding::{CodingHarness, GatePolicy, ReplayRequest};
use cz_core::{
    Clock, Entropy, Kernel, KernelError, ScopeId, TraceFeedback, TraceId, TraceOpKind, TraceRecord,
    TraceStats, WorkspaceFs,
};

use crate::io::{CliIo, write_stdout_line as write_line};

use super::CommandEnv;

/// Parsed arguments for `mem trace`.
pub(crate) struct TraceArgs {
    pub last: Option<usize>,
    pub scope: Option<ScopeId>,
    pub op_kind: Option<TraceOpKind>,
    pub explain: Option<TraceId>,
    pub stats: bool,
}

/// Parsed arguments for `mem replay`.
pub(crate) struct ReplayArgs {
    pub last: usize,
    pub threshold: Option<f64>,
    pub margin: Option<f64>,
    pub mmr_lambda: Option<f64>,
    pub max_card_tokens: Option<u32>,
}

/// Run `mem trace` (`CON-11`, `US-24`): list traces, `--explain <trace_id>`, or `--stats` summary.
pub(crate) fn cmd_trace<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    args: TraceArgs,
) -> Result<i32, KernelError> {
    if let Some(tid) = args.explain {
        if args.stats || args.op_kind.is_some() || args.scope.is_some() || args.last.is_some() {
            return Err(KernelError::InvalidInput(
                "--explain cannot be combined with --stats, --op, --scope, or --last".to_owned(),
            ));
        }
        let trace = env.kernel.get_trace(&tid)?;
        if env.as_json {
            write_line(env.io.stdout, &serde_json::to_string(&trace)?)?;
        } else {
            write_trace_explanation(env.io.stdout, &trace)?;
        }
        return Ok(0);
    }

    if args.stats {
        let effective_last = args.last.unwrap_or(200);
        let summary = env
            .kernel
            .trace_stats(effective_last, args.scope.as_ref(), args.op_kind)?;
        if env.as_json {
            write_line(env.io.stdout, &serde_json::to_string(&summary)?)?;
        } else {
            write_trace_stats(env.io.stdout, &summary)?;
        }
        return Ok(0);
    }

    let effective_last = args.last.unwrap_or(20);
    let traces =
        env.kernel
            .list_traces_filtered(effective_last, args.scope.as_ref(), args.op_kind)?;
    if env.as_json {
        write_line(env.io.stdout, &serde_json::to_string(&traces)?)?;
    } else if traces.is_empty() {
        write_line(env.io.stdout, "(no traces)")?;
    } else {
        for t in &traces {
            let reason_tag = t
                .gate_payload()
                .and_then(|p| p.decision_reason)
                .map(|r| format!(" reason={}", r.short_summary()))
                .unwrap_or_default();
            write_line(
                env.io.stdout,
                &format!(
                    "{} [{}] scope={} ch={} model={} fired={} tok={} cited={:?} fb={:?}{} ({:.2}ms)",
                    t.trace_id,
                    t.op_kind,
                    t.scope_id,
                    t.channel,
                    t.model_id,
                    t.gate_fired,
                    t.injected_tokens,
                    t.cited,
                    t.feedback,
                    reason_tag,
                    t.latency_ms
                ),
            )?;
        }
    }
    Ok(0)
}

/// Run `mem feedback <trace_id> <helped|hurt>` (`TRC-03`, `US-23`).
pub(crate) fn cmd_feedback<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    trace_id: TraceId,
    feedback: TraceFeedback,
    as_json: bool,
    io: &mut CliIo<'_>,
) -> Result<i32, KernelError> {
    let receipt = kernel.record_feedback(&trace_id, feedback)?;
    if as_json {
        write_line(io.stdout, &serde_json::to_string(&receipt)?)?;
    } else {
        write_line(
            io.stdout,
            &format!(
                "recorded feedback={} for {} (op={})",
                receipt.feedback.as_str(),
                receipt.trace_id,
                receipt.op_kind
            ),
        )?;
        if !receipt.affects_replay {
            write_line(
                io.stdout,
                &format!(
                    "note: feedback on '{}' traces is stored for stats, while `mem replay` evaluates 'gate' traces only",
                    receipt.op_kind
                ),
            )?;
        }
    }
    Ok(0)
}

fn write_trace_explanation(out: &mut dyn Write, t: &TraceRecord) -> Result<(), KernelError> {
    write_line(out, &format!("Trace:    {}", t.trace_id))?;
    write_line(
        out,
        &format!(
            "Op:       {}  |  Scope: {}  |  Channel: {}  |  Model: {}",
            t.op_kind, t.scope_id, t.channel, t.model_id
        ),
    )?;
    write_line(
        out,
        &format!(
            "Latency:  {:.2} ms (kernel pre-commit)  |  Gate fired: {}  |  Injected tokens: {}",
            t.latency_ms, t.gate_fired, t.injected_tokens
        ),
    )?;
    write_line(
        out,
        &format!(
            "Outcome:  cited={:?}  cited_ids={:?}  feedback={:?}",
            t.cited, t.cited_ids, t.feedback
        ),
    )?;
    if !t.emitted_ids.is_empty() {
        write_line(out, &format!("Emitted:  {:?}", t.emitted_ids))?;
    }

    if let Some(payload) = t.gate_payload() {
        if let Some(ref reason) = payload.decision_reason {
            write_line(out, &format!("Decision: {}", reason.short_summary()))?;
        }
        if let Some(ref trig) = payload.trigger_candidate_id {
            let emitted_note = if t.emitted_ids.contains(trig) {
                ""
            } else {
                " (omitted by card budget)"
            };
            write_line(out, &format!("Trigger:  {trig}{emitted_note}"))?;
        }
        if payload.erasure_affected {
            write_line(
                out,
                "Erasure:  affected by ForgetMode::Purge (excluded from mem replay)",
            )?;
        }
        if let Some(recompiled) = payload.zone1_recompiled {
            write_line(
                out,
                &format!(
                    "Zone 1:   {} (kernel reuse={}; critical_invalidation={:?}, hash={:?})",
                    if recompiled { "RECOMPILED" } else { "WARM" },
                    !recompiled,
                    payload.zone1_critical_invalidation,
                    t.zone1_hash.as_deref().map(|h| &h[..h.len().min(12)])
                ),
            )?;
        }
        write_line(
            out,
            &format!("Top candidates ({}):", payload.candidates.len()),
        )?;
        for (idx, c) in payload.candidates.iter().enumerate() {
            let emitted_mark = if t.emitted_ids.contains(&c.id) {
                "*"
            } else {
                " "
            };
            write_line(
                out,
                &format!(
                    " {emitted_mark} #{:<2} {} ({:?} d={}) score={:.3} [bm25={:.3} ent={:.3} scope={:.3} kind={:.3} trust={:.2} exact={}] tok={}",
                    idx + 1,
                    c.id,
                    c.source,
                    c.scope_depth,
                    c.score,
                    c.bm25_norm,
                    c.entity_boost,
                    c.scope_bonus,
                    c.kind_bonus,
                    c.trust_mult,
                    c.has_exact_entity_hit,
                    c.token_cost
                ),
            )?;
        }
    } else if let Some(ref val) = t.candidates_json {
        write_line(out, &format!("Details:  {val}"))?;
    }
    Ok(())
}

fn write_trace_stats(out: &mut dyn Write, s: &TraceStats) -> Result<(), KernelError> {
    write_line(
        out,
        &format!(
            "=== Cozilla Observability Stats (last {} traces) ===",
            s.total_traces
        ),
    )?;
    write_line(out, &format!("Ops:          {:?}", s.counts_by_op))?;
    write_line(out, &format!("Models:       {:?}", s.counts_by_model))?;
    write_line(out, &format!("Channels:     {:?}", s.counts_by_channel))?;
    let silence_str = match s.gate_silence_rate {
        Some(r) => format!("{:.1}% silent", r * 100.0),
        None => "n/a (0 gate samples)".to_owned(),
    };
    let avg_tok_str = match s.avg_injected_tokens_when_fired {
        Some(v) => format!("{v:.1}"),
        None => "n/a".to_owned(),
    };
    write_line(
        out,
        &format!(
            "Gate:         {}/{} fired ({}) | avg_tokens_when_fired={} | total_tokens={}",
            s.gate_fired, s.gate_total, silence_str, avg_tok_str, s.total_injected_tokens
        ),
    )?;
    if !s.gate_decision_counts.is_empty() {
        write_line(out, &format!("Decisions:    {:?}", s.gate_decision_counts))?;
    }
    if let Some(rate) = s.gate_citation_rate {
        write_line(
            out,
            &format!(
                "Citations:    {:.1}% of fired turns with outcome ({}/{} fired outcomes; {} total gate outcomes)",
                rate * 100.0,
                s.gate_fired_cited,
                s.gate_fired_with_outcome,
                s.gate_turns_with_outcome
            ),
        )?;
    } else {
        write_line(
            out,
            &format!(
                "Citations:    n/a (0 fired outcomes; {} total gate outcomes)",
                s.gate_turns_with_outcome
            ),
        )?;
    }
    write_line(
        out,
        &format!(
            "Feedback:     helped={}  hurt={}",
            s.feedback_helped, s.feedback_hurt
        ),
    )?;
    if let Some(warm_rate) = s.zone1_warm_rate {
        write_line(
            out,
            &format!(
                "Zone 1 reuse: {:.1}% kernel warm ({} warm, {} recompiled, {} critical invalidations)",
                warm_rate * 100.0,
                s.zone1_warm_turns,
                s.zone1_recompiled_turns,
                s.zone1_critical_invalidations
            ),
        )?;
    }
    if s.gate_latency.count > 0 {
        write_line(
            out,
            &format!(
                "Gate Latency (kernel pre-commit): p50={:.2}ms  p95={:.2}ms  p99={:.2}ms  max={:.2}ms  (n={})",
                s.gate_latency.p50_ms,
                s.gate_latency.p95_ms,
                s.gate_latency.p99_ms,
                s.gate_latency.max_ms,
                s.gate_latency.count
            ),
        )?;
    }
    Ok(())
}

/// Run `mem replay` (`CON-11`, `TRC-03`).
pub(crate) fn cmd_replay<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    args: ReplayArgs,
) -> Result<i32, KernelError> {
    let mut policy = GatePolicy::default();
    if let Some(v) = args.threshold {
        policy.score_threshold = v;
    }
    if let Some(v) = args.margin {
        policy.margin_threshold = v;
    }
    if let Some(v) = args.mmr_lambda {
        policy.mmr_lambda = v;
    }
    if let Some(v) = args.max_card_tokens {
        policy.max_card_tokens = v;
    }

    let report = CodingHarness::with_default_policy(env.kernel)?
        .replay_traces(ReplayRequest::new(args.last, policy))?;
    if env.as_json {
        write_line(env.io.stdout, &serde_json::to_string(&report)?)?;
    } else {
        write_line(
            env.io.stdout,
            &format!(
                "replay total={} erasure_excluded={} unevaluable={} baseline_fired={} candidate_fired={} helped_retained={} helped_lost={} hurt_eliminated={} token_delta={} passed={}",
                report.total_traces,
                report.erasure_excluded_traces,
                report.unevaluable_traces,
                report.baseline_fired,
                report.candidate_fired,
                report.helped_retained,
                report.helped_lost,
                report.hurt_eliminated,
                report.token_delta_total,
                report.passed_non_regression
            ),
        )?;
    }
    if report.passed_non_regression {
        Ok(0)
    } else {
        Ok(6)
    }
}
