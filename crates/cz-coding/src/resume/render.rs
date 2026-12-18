//! Pure `RES-02` / `RES-03` XML rendering, relative-age formatting, and `<= 650`-token
//! strict-priority tier packing for `CodingHarness::resume`.

use cz_core::{
    AnchorStatus, EpochMs, EventRecord, KernelError, ScopeId, TokenCount, WorkspaceSnapshot,
    compact_snippet, verify_invariant,
};
use serde_json::Value;

use crate::types::{EventPointer, ItemSummary, WorkspaceSource};

pub(super) const RESUME_HARD_TOKEN_CAP: u32 = 650;
pub(super) const CHECKPOINT_BODY_MAX_TOKENS: u32 = 320;
pub(super) const WITHHELD_CHECKPOINT_BODY: &str =
    "[withheld: checkpoint anchors are missing in this worktree]";
pub(super) const MAX_TITLE_BYTES: usize = 200;
pub(super) const MAX_ANTI_PATTERN_TITLE_BYTES: usize = 160;
const MAX_EVENT_TITLE_BYTES: usize = 140;
const MAX_WORKSPACE_BRANCH_BYTES: usize = 80;
const MAX_WORKSPACE_STATUS_LINE_BYTES: usize = 120;
const MAX_WORKSPACE_TESTS_BYTES: usize = 120;
const MAX_EMITTED_L2_POINTERS: usize = 32;
const MAX_SOURCE_REF_BYTES: usize = 512;
const MAX_AUTHOR_BYTES: usize = 128;
const CUT_MARKER: &str = "...[cut by kernel]";
const WRAPPER_TAG: &str = "mem-recall";
const WRAPPER_CLOSE: &str = "</mem-recall>";

/// Inputs assembled by `resume::resume` for pure `RES-02`/`RES-03` rendering.
pub(super) struct RenderInputs<'a> {
    pub primary_scope: &'a ScopeId,
    pub now_ms: EpochMs,
    pub checkpoint: Option<ItemSummary>,
    pub last_recorded_turn: Option<&'a EventRecord>,
    pub workspace: Option<&'a WorkspaceSnapshot>,
    pub workspace_source: Option<WorkspaceSource>,
    pub has_workspace_root: bool,
    pub anti_patterns: Vec<(ItemSummary, Option<String>)>,
    pub l2_pointers: Vec<EventPointer>,
}

/// Rendered packet and the exact subset of items/pointers that fit within `<= 650` tokens.
pub(super) struct RenderedResume {
    pub packet_xml: String,
    pub token_count: TokenCount,
    pub checkpoint: Option<ItemSummary>,
    pub anti_patterns: Vec<ItemSummary>,
    pub l2_pointers: Vec<EventPointer>,
}

/// Pack tiers strictly in `RES-02` priority order and enforce `token_count <= 650` (`ENG-04`).
pub(super) fn render_resume_packet(
    inputs: RenderInputs<'_>,
) -> Result<RenderedResume, KernelError> {
    let wrapper_open = format!(
        "<mem-recall op=\"resume\" scope=\"{}\">\n",
        inputs.primary_scope.as_str()
    );

    // Tier 1: Primary-scope Checkpoint, or unverified Last Recorded Turn, or explicit absence.
    let (checkpoint, tier1_block) = match inputs.checkpoint {
        Some(mut summary) => {
            let block = fit_checkpoint_tier(
                &wrapper_open,
                &mut summary,
                inputs.now_ms,
                RESUME_HARD_TOKEN_CAP,
            );
            (Some(summary), block)
        }
        None => match inputs.last_recorded_turn {
            Some(ev) => (
                None,
                fit_last_turn_tier(&wrapper_open, ev, inputs.now_ms, RESUME_HARD_TOKEN_CAP),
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
        inputs.workspace,
        inputs.workspace_source,
        inputs.has_workspace_root,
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
    if workspace_included && !inputs.anti_patterns.is_empty() {
        let mut ap_lines: Vec<String> = Vec::new();
        for (summary, source_ref) in inputs.anti_patterns {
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
    if workspace_included && !tier4_truncated && !inputs.l2_pointers.is_empty() {
        let mut ptr_lines: Vec<String> = Vec::new();
        for ptr in inputs.l2_pointers.into_iter().take(MAX_EMITTED_L2_POINTERS) {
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

    Ok(RenderedResume {
        packet_xml,
        token_count,
        checkpoint,
        anti_patterns: emitted_anti_patterns,
        l2_pointers: emitted_l2_pointers,
    })
}

pub(super) fn is_prompt_only_event(ev: &EventRecord) -> bool {
    ev.meta.get("capture").and_then(Value::as_str) == Some("prompt_only")
        || ev.meta.get("prompt_only").and_then(Value::as_bool) == Some(true)
}

pub(super) fn event_pointer_title(ev: &EventRecord) -> String {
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
    sanitize_inline(&ev.kind, MAX_EVENT_TITLE_BYTES)
}

/// Fold caller text onto one line (`RES-03`): whitespace and control characters collapse to single
/// spaces, so interpolated text can never start a new header line.
pub(super) fn sanitize_inline(text: &str, max_bytes: usize) -> String {
    let collapsed = text
        .split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if collapsed.len() <= max_bytes {
        collapsed
    } else {
        compact_snippet(&collapsed, max_bytes)
    }
}

/// Normalize a multi-line body: every vertical break becomes `\n` (so `format_indented_body` indents
/// it) and every other control character becomes a space.
pub(super) fn normalize_multiline(text: &str) -> String {
    text.replace("\r\n", "\n")
        .chars()
        .map(|c| match c {
            '\r' | '\u{0b}' | '\u{0c}' | '\u{85}' | '\u{2028}' | '\u{2029}' => '\n',
            c if c.is_control() && c != '\n' => ' ',
            c => c,
        })
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Escape the `<` of every `<mem-recall` / `</mem-recall` (ASCII case-insensitive) in interpolated
/// text so it can neither close nor reopen the packet wrapper; re-ingest stays echo-only (`P1`).
fn neutralize_wrapper_tags(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find('<') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 1..];
        let name = after.strip_prefix('/').unwrap_or(after);
        if name
            .get(..WRAPPER_TAG.len())
            .is_some_and(|n| n.eq_ignore_ascii_case(WRAPPER_TAG))
        {
            out.push_str("&lt;");
        } else {
            out.push('<');
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Truncate `text` with `"...[cut by kernel]"` only if the body itself exceeds `max_tokens`
/// (`RES-02`); indentation overhead counts against the packet cap, not this threshold.
pub(super) fn truncate_body_to_tokens(text: &str, max_tokens: u32) -> String {
    if TokenCount::estimate(text).0 <= max_tokens {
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
        if TokenCount::estimate(&candidate).0 <= max_tokens {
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
    let author = summary.author_id.as_ref().map_or_else(
        || "unknown".to_owned(),
        |a| sanitize_inline(a.as_str(), MAX_AUTHOR_BYTES),
    );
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
        ev.id,
        sanitize_inline(ev.author_id.as_str(), MAX_AUTHOR_BYTES),
        age,
        prompt_tag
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
                let mut end = sha.len().min(12);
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
    match source_ref.map(|src| sanitize_inline(src, MAX_SOURCE_REF_BYTES)) {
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
    let body = neutralize_wrapper_tags(&sections.join("\n"));
    format!("{wrapper_open}{body}\n{WRAPPER_CLOSE}")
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
