//! Deterministic echo-loop stripping, narrow secret redaction, and `raw` truncation (`ING-02`, `ING-03`).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

use crate::error::KernelError;

const RAW_MAX_STORED_BYTES: usize = 65_536;
const RAW_TRUNC_MARKER: &str = "\n[...truncated by kernel...]\n"; // 29 bytes
const RAW_HALF_BYTES: usize = 32_752; // 32_752 + 29 + 32_752 = 65_533 <= 65_536

struct CompiledPatterns {
    echo_blocks: Vec<Regex>,
    redactors: Vec<(Regex, &'static str)>,
}

fn compile_all_patterns() -> Result<CompiledPatterns, String> {
    let compile = |pat: &str| Regex::new(pat).map_err(|e| format!("invalid regex '{pat}': {e}"));

    let echo_blocks = vec![
        compile(r"(?is)<mem-recall\b[^>]*>.*?</mem-recall>")?,
        compile(r"(?is)<cozilla-recall\b[^>]*>.*?</cozilla-recall>")?,
        compile(r"(?is)<memkernel-recall\b[^>]*>.*?</memkernel-recall>")?,
        compile(r"(?is)<debrief-recall\b[^>]*>.*?</debrief-recall>")?,
        compile(r"(?s)<!--\s*MEM L0 TOC\b.*?<!--\s*/MEM L0 TOC\s*-->")?,
        compile(r"(?s)<!--\s*MEMKERNEL L0 TOC\b.*?-->")?,
    ];

    let redactors: Vec<(Regex, &'static str)> = vec![
        // Private key PEM blocks (both complete and truncated/unclosed PEM blocks)
        (
            compile(
                r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            )?,
            "[REDACTED:PRIVATE_KEY]",
        ),
        (
            compile(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{16,}")?,
            "[REDACTED:PRIVATE_KEY]",
        ),
        // Provider API keys & tokens (Anthropic first so sk-ant- is matched whole)
        (compile(r"sk-ant-[A-Za-z0-9_-]{20,}")?, "[REDACTED:TOKEN]"),
        (compile(r"sk-[A-Za-z0-9_-]{20,}")?, "[REDACTED:TOKEN]"),
        (
            compile(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}")?,
            "[REDACTED:TOKEN]",
        ),
        (compile(r"gh[pousr]_[A-Za-z0-9]{36}")?, "[REDACTED:TOKEN]"),
        (
            compile(r"github_pat_[A-Za-z0-9_]{22,}")?,
            "[REDACTED:TOKEN]",
        ),
        (compile(r"glpat-[A-Za-z0-9_-]{20,}")?, "[REDACTED:TOKEN]"),
        (compile(r"npm_[A-Za-z0-9]{36}")?, "[REDACTED:TOKEN]"),
        (compile(r"AKIA[0-9A-Z]{16}")?, "[REDACTED:TOKEN]"),
        (
            compile(r"xox[abeprs]-[A-Za-z0-9-]{10,}")?,
            "[REDACTED:TOKEN]",
        ),
        (compile(r"AIza[A-Za-z0-9_-]{35}")?, "[REDACTED:TOKEN]"),
        (
            compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")?,
            "[REDACTED:TOKEN]",
        ),
        // Bearer / Basic auth headers (skip already-redacted placeholders)
        (
            compile(r#"(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)[^\s"'\[][^\s"']*"#)?,
            "${1}[REDACTED:AUTH]",
        ),
        // Env-style UPPER_SNAKE assignments (case-sensitive, line start, skip already-redacted `[REDACTED:...]`)
        (
            compile(
                r#"(?m)^(\s*(?:export\s+)?[A-Z][A-Z0-9_]*(?:SECRET|TOKEN|API_KEY|APIKEY|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*\s*[:=]\s*)(?:"[^"\n\[]{8,}"|'[^'\n\[]{8,}'|[^\s"'#\[]{8,})"#,
            )?,
            "${1}[REDACTED:SECRET]",
        ),
        // Quoted config values (>= 16 non-space chars, skip already-redacted `[REDACTED:...]`)
        (
            compile(
                r#"(?i)(["']?\b[\w.-]*(?:secret|token|api_?key|password|passwd|private_?key|access_?key)[\w.-]*["']?\s*[:=]\s*)(?:"[^"\s\[]{16,}"|'[^'\s\[]{16,}')"#,
            )?,
            r#"${1}"[REDACTED:SECRET]""#,
        ),
        // URLs with embedded userinfo
        (
            compile(r"(https?|postgres|postgresql|mysql|redis|mongodb)://[^/\s:@\[]+:[^/\s@]+@")?,
            "${1}://[REDACTED:CRED]@",
        ),
    ];

    Ok(CompiledPatterns {
        echo_blocks,
        redactors,
    })
}

/// Return compiled redaction/echo patterns, failing closed with `InvariantViolation` if compilation ever fails.
fn patterns() -> Result<&'static CompiledPatterns, KernelError> {
    static PATTERNS: OnceLock<Result<CompiledPatterns, String>> = OnceLock::new();
    match PATTERNS.get_or_init(compile_all_patterns) {
        Ok(compiled) => Ok(compiled),
        Err(msg) => Err(KernelError::InvariantViolation(format!(
            "redaction/echo pattern compilation failed closed: {msg}"
        ))),
    }
}

/// Strip `<mem-recall>` / legacy recall wrappers and Zone 1 TOC comments (`ING-02`).
pub(crate) fn strip_echo_str(input: &str) -> Result<String, KernelError> {
    let compiled = patterns()?;
    let mut current = input.to_owned();
    for re in &compiled.echo_blocks {
        if re.is_match(&current) {
            current = re.replace_all(&current, "").into_owned();
        }
    }
    Ok(current)
}

/// Recursively strip echo blocks from all string leaves of a JSON value (`ING-02`).
pub(crate) fn strip_echo_json(value: &Value) -> Result<Value, KernelError> {
    match value {
        Value::String(s) => Ok(Value::String(strip_echo_str(s)?)),
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(strip_echo_json(item)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), strip_echo_json(v)?);
            }
            Ok(Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

/// Apply narrow deterministic secret redaction to `input`, returning `(redacted, count)` (`ING-03`).
pub(crate) fn redact_secrets_str(input: &str) -> Result<(String, usize), KernelError> {
    let compiled = patterns()?;
    let mut current = input.to_owned();
    let mut count = 0usize;
    for (re, replacement) in &compiled.redactors {
        let matches = re.find_iter(&current).count();
        if matches > 0 {
            count += matches;
            current = re.replace_all(&current, *replacement).into_owned();
        }
    }
    Ok((current, count))
}

/// Recursively redact secrets from all string values of a JSON value (`ING-03`).
pub(crate) fn redact_secrets_json(value: &Value) -> Result<(Value, usize), KernelError> {
    match value {
        Value::String(s) => {
            let (redacted, c) = redact_secrets_str(s)?;
            Ok((Value::String(redacted), c))
        }
        Value::Array(arr) => {
            let mut total = 0usize;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let (v, c) = redact_secrets_json(item)?;
                total += c;
                out.push(v);
            }
            Ok((Value::Array(out), total))
        }
        Value::Object(map) => {
            let mut total = 0usize;
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let (rv, c) = redact_secrets_json(v)?;
                total += c;
                out.insert(k.clone(), rv);
            }
            Ok((Value::Object(out), total))
        }
        other => Ok((other.clone(), 0)),
    }
}

/// Truncate oversized `raw` payload to `<= 65_536` UTF-8 bytes including the kernel marker (`ING-03`).
pub(crate) fn truncate_raw(raw: &str) -> String {
    if raw.len() <= RAW_MAX_STORED_BYTES {
        return raw.to_owned();
    }
    let mut head_end = RAW_HALF_BYTES.min(raw.len());
    while head_end > 0 && !raw.is_char_boundary(head_end) {
        head_end -= 1;
    }

    let mut tail_start = raw.len().saturating_sub(RAW_HALF_BYTES);
    while tail_start < raw.len() && !raw.is_char_boundary(tail_start) {
        tail_start += 1;
    }

    let mut out =
        String::with_capacity(head_end + RAW_TRUNC_MARKER.len() + (raw.len() - tail_start));
    out.push_str(&raw[..head_end]);
    out.push_str(RAW_TRUNC_MARKER);
    out.push_str(&raw[tail_start..]);
    out
}
