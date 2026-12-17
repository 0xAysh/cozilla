//! Deterministic echo-loop stripping, narrow secret redaction, and `raw` truncation (`ING-02`, `ING-03`).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

use crate::error::KernelError;
use crate::types::{EchoMarker, MAX_ECHO_MARKERS};

/// Deepest container nesting `serde_json` (default settings, no `unbounded_depth`) can both write
/// and read back as a [`Value`]: its decoder aborts with `RecursionLimitExceeded` once a 128th
/// array/object is open. Scalars do not count, so `{"k":{"k":1}}` is depth 2. Proven by
/// `meta_depth_bound_is_the_exact_serde_json_round_trip_limit`.
pub(crate) const META_MAX_DEPTH: usize = 127;

const RAW_MAX_STORED_BYTES: usize = 65_536;
const RAW_TRUNC_MARKER: &str = "\n[...truncated by kernel...]\n"; // 29 bytes
const RAW_HALF_BYTES: usize = 32_752; // 32_752 + 29 + 32_752 = 65_533 <= 65_536

struct CompiledPatterns {
    redactors: Vec<(Regex, &'static str)>,
}

fn compile_all_patterns() -> Result<CompiledPatterns, String> {
    let compile = |pat: &str| Regex::new(pat).map_err(|e| format!("invalid regex '{pat}': {e}"));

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

    Ok(CompiledPatterns { redactors })
}

/// Return compiled redaction patterns, failing closed with `InvariantViolation` if compilation ever fails.
fn patterns() -> Result<&'static CompiledPatterns, KernelError> {
    static PATTERNS: OnceLock<Result<CompiledPatterns, String>> = OnceLock::new();
    match PATTERNS.get_or_init(compile_all_patterns) {
        Ok(compiled) => Ok(compiled),
        Err(msg) => Err(KernelError::InvariantViolation(format!(
            "redaction pattern compilation failed closed: {msg}"
        ))),
    }
}

/// Echo-block stripper compiled once per Kernel from `KernelConfig::echo_markers` (`ING-02`).
pub(crate) struct EchoStripper {
    blocks: Vec<Regex>,
}

impl EchoStripper {
    /// Validate every marker and compile its regex once, preserving marker order.
    pub(crate) fn compile(markers: &[EchoMarker]) -> Result<Self, KernelError> {
        if markers.len() > MAX_ECHO_MARKERS {
            return Err(KernelError::InvalidInput(format!(
                "at most {MAX_ECHO_MARKERS} echo markers are supported, got {}",
                markers.len()
            )));
        }
        let mut blocks = Vec::with_capacity(markers.len());
        for marker in markers {
            marker.validate()?;
            let pattern = marker.pattern();
            let re = Regex::new(&pattern).map_err(|e| {
                KernelError::InvalidInput(format!("echo marker regex '{pattern}' is invalid: {e}"))
            })?;
            blocks.push(re);
        }
        Ok(Self { blocks })
    }

    /// Strip every configured echo block from `input`, one marker at a time in configured order (`ING-02`).
    pub(crate) fn strip_str(&self, input: &str) -> String {
        let mut current = input.to_owned();
        for re in &self.blocks {
            if re.is_match(&current) {
                current = re.replace_all(&current, "").into_owned();
            }
        }
        current
    }

    /// Recursively strip echo blocks from all string leaves of a JSON value (`ING-02`).
    pub(crate) fn strip_json(&self, value: &Value) -> Value {
        match value {
            Value::String(s) => Value::String(self.strip_str(s)),
            Value::Array(arr) => {
                Value::Array(arr.iter().map(|item| self.strip_json(item)).collect())
            }
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(k, v)| (k.clone(), self.strip_json(v)))
                    .collect::<serde_json::Map<String, Value>>(),
            ),
            other => other.clone(),
        }
    }
}

/// Reject `meta` that `serde_json` could not read back from storage (`CON-13`): more than
/// [`META_MAX_DEPTH`] nested arrays/objects. Iterative, so hostile depth cannot overflow the stack;
/// it MUST run before any recursive pass over the value (echo strip, redaction, serialization).
pub(crate) fn ensure_meta_depth(meta: &Value, what: &str) -> Result<(), KernelError> {
    let mut stack = vec![(meta, 1usize)];
    while let Some((v, depth)) = stack.pop() {
        if matches!(v, Value::Array(_) | Value::Object(_)) && depth > META_MAX_DEPTH {
            return Err(KernelError::InvalidInput(format!(
                "{what} nesting exceeds {META_MAX_DEPTH} levels"
            )));
        }
        match v {
            Value::Array(items) => stack.extend(items.iter().map(|c| (c, depth + 1))),
            Value::Object(map) => stack.extend(map.values().map(|c| (c, depth + 1))),
            _ => {}
        }
    }
    Ok(())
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    /// `{"k":{"k":…{}}}` with exactly `depth` nested objects.
    fn nested(depth: usize) -> Value {
        (1..depth).fold(
            serde_json::json!({}),
            |inner, _| serde_json::json!({ "k": inner }),
        )
    }

    fn round_trips(v: &Value) -> bool {
        let wire = serde_json::to_string(v).unwrap();
        serde_json::from_str::<Value>(&wire).is_ok()
    }

    #[test]
    fn meta_depth_bound_is_the_exact_serde_json_round_trip_limit() {
        let max = (1..=300)
            .take_while(|&d| round_trips(&nested(d)))
            .last()
            .unwrap();
        assert_eq!(
            META_MAX_DEPTH, max,
            "META_MAX_DEPTH must equal the measured limit"
        );
        assert!(round_trips(&nested(META_MAX_DEPTH)));
        assert!(!round_trips(&nested(META_MAX_DEPTH + 1)));
        // Arrays and mixed nesting count the same; scalar leaves add no level.
        let arrays =
            (1..META_MAX_DEPTH).fold(Value::Array(Vec::new()), |v, _| Value::Array(vec![v]));
        assert!(round_trips(&arrays));
        assert!(!round_trips(&Value::Array(vec![arrays])));
        assert!(round_trips(
            &serde_json::json!({ "a": nested(META_MAX_DEPTH - 1), "b": 1 })
        ));
    }

    #[test]
    fn ensure_meta_depth_accepts_the_limit_and_rejects_one_more() {
        assert!(ensure_meta_depth(&nested(META_MAX_DEPTH), "meta").is_ok());
        let err = ensure_meta_depth(&nested(META_MAX_DEPTH + 1), "meta").unwrap_err();
        assert!(matches!(err, KernelError::InvalidInput(_)), "{err:?}");
        // Far beyond any recursion limit must still be rejected without recursing.
        let hostile = (1..100_000).fold(Value::Array(Vec::new()), |v, _| Value::Array(vec![v]));
        assert!(ensure_meta_depth(&hostile, "meta").is_err());
        // Avoid a recursive drop of the 100k-deep value.
        std::mem::forget(hostile);
    }

    #[test]
    fn marker_variants_compile_to_the_expected_regexes() {
        assert_eq!(
            EchoMarker::xml_tag("scratch-pad").unwrap().pattern(),
            r"(?is)<scratch-pad\b[^>]*>.*?</scratch-pad>"
        );
        assert_eq!(
            EchoMarker::html_comment_block("NOTES BLOCK")
                .unwrap()
                .pattern(),
            r"(?s)<!--\s*NOTES BLOCK\b.*?<!--\s*/NOTES BLOCK\s*-->"
        );
        assert_eq!(
            EchoMarker::html_comment_single("NOTE").unwrap().pattern(),
            r"(?s)<!--\s*NOTE\b.*?-->"
        );
    }

    #[test]
    fn strip_json_strips_string_leaves_recursively_and_keeps_other_values() {
        let stripper =
            EchoStripper::compile(&[EchoMarker::xml_tag("scratch-pad").unwrap()]).unwrap();
        let input = serde_json::json!({
            "a": "x<scratch-pad>y</scratch-pad>z",
            "n": 7,
            "b": [true, null, "<scratch-pad>q</scratch-pad>keep", {"deep": "1<scratch-pad>2</scratch-pad>3"}],
        });
        let expected = serde_json::json!({
            "a": "xz",
            "n": 7,
            "b": [true, null, "keep", {"deep": "13"}],
        });
        assert_eq!(stripper.strip_json(&input), expected);
    }

    #[test]
    fn empty_marker_list_strips_nothing() {
        let stripper = EchoStripper::compile(&[]).unwrap();
        let input =
            "<scratch-pad>stays</scratch-pad> <!-- NOTES BLOCK x --> y <!-- /NOTES BLOCK -->";
        assert_eq!(stripper.strip_str(input), input);
    }

    #[test]
    fn compile_rejects_too_many_markers_and_malformed_variants() {
        let one = EchoMarker::xml_tag("scratch-pad").unwrap();
        assert!(EchoStripper::compile(&vec![one.clone(); MAX_ECHO_MARKERS]).is_ok());
        assert!(EchoStripper::compile(&vec![one; MAX_ECHO_MARKERS + 1]).is_err());

        let bad_tag = |tag: &str| {
            EchoStripper::compile(&[EchoMarker::XmlTag {
                tag: tag.to_owned(),
            }])
            .is_err()
        };
        assert!(bad_tag(""));
        assert!(bad_tag("1tag"));
        assert!(bad_tag("-tag"));
        assert!(bad_tag("ta g"));
        assert!(bad_tag("ta.g"));
        assert!(bad_tag("ta(g"));
        assert!(bad_tag("tag\u{e9}"));
        assert!(bad_tag(&"a".repeat(65)));
        assert!(!bad_tag(&"a".repeat(64)));

        let bad_label = |label: &str| {
            EchoStripper::compile(&[EchoMarker::HtmlCommentBlock {
                label: label.to_owned(),
            }])
            .is_err()
                && EchoStripper::compile(&[EchoMarker::HtmlCommentSingle {
                    label: label.to_owned(),
                }])
                .is_err()
        };
        assert!(bad_label(""));
        assert!(bad_label("   "));
        assert!(bad_label("a.b"));
        assert!(bad_label("a|b"));
        assert!(bad_label("a(b"));
        assert!(bad_label("a\nb"));
        assert!(bad_label("label\u{e9}"));
        assert!(bad_label(&"a".repeat(65)));
        assert!(!bad_label("NOTES BLOCK"));
        assert!(!bad_label(&"a".repeat(64)));
    }

    #[test]
    fn checked_constructors_apply_the_same_grammar() {
        assert!(EchoMarker::xml_tag("scratch-pad").is_ok());
        assert!(EchoMarker::xml_tag("9bad").is_err());
        assert!(EchoMarker::html_comment_block("NOTES BLOCK").is_ok());
        assert!(EchoMarker::html_comment_block("a+b").is_err());
        assert!(EchoMarker::html_comment_single("NOTE").is_ok());
        assert!(EchoMarker::html_comment_single("").is_err());
    }
}
