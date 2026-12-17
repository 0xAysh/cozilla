//! Deterministic echo-loop stripping, narrow secret redaction, and `raw` truncation (`ING-02`, `ING-03`).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

use crate::error::KernelError;
use crate::types::{EchoMarker, MAX_ECHO_MARKERS};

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
    use crate::types::KernelConfig;
    use proptest::prelude::*;

    /// Historical hard-coded echo patterns, in their historical strip order.
    ///
    /// PV2-A Step 1 oracle: the differential proptest below compares the configurable
    /// `EchoStripper` against these literals. Once `cz-coding` owns the markers, delete the
    /// oracle and the proptest but keep `default_markers_compile_to_the_historical_regexes`.
    const LEGACY_ECHO_PATTERNS: [&str; 6] = [
        r"(?is)<mem-recall\b[^>]*>.*?</mem-recall>",
        r"(?is)<cozilla-recall\b[^>]*>.*?</cozilla-recall>",
        r"(?is)<memkernel-recall\b[^>]*>.*?</memkernel-recall>",
        r"(?is)<debrief-recall\b[^>]*>.*?</debrief-recall>",
        r"(?s)<!--\s*MEM L0 TOC\b.*?<!--\s*/MEM L0 TOC\s*-->",
        r"(?s)<!--\s*MEMKERNEL L0 TOC\b.*?-->",
    ];

    fn legacy_strip(input: &str) -> String {
        let mut current = input.to_owned();
        for pattern in LEGACY_ECHO_PATTERNS {
            let re = Regex::new(pattern).unwrap();
            if re.is_match(&current) {
                current = re.replace_all(&current, "").into_owned();
            }
        }
        current
    }

    fn default_stripper() -> EchoStripper {
        EchoStripper::compile(&KernelConfig::for_db("unused.db").echo_markers).unwrap()
    }

    #[test]
    fn default_markers_compile_to_the_historical_regexes() {
        let markers = KernelConfig::for_db("unused.db").echo_markers;
        let patterns: Vec<String> = markers.iter().map(EchoMarker::pattern).collect();
        assert_eq!(patterns, LEGACY_ECHO_PATTERNS);
    }

    #[test]
    fn fixed_vectors_strip_each_marker_family_like_the_historical_stripper() {
        let stripper = default_stripper();
        let vectors: [(&str, &str); 9] = [
            ("a <mem-recall op=\"gate\">leak</mem-recall> b", "a  b"),
            ("a <MEM-RECALL>x\ny</Mem-Recall> b", "a  b"),
            ("<cozilla-recall v=1>x</cozilla-recall>keep", "keep"),
            (
                "<memkernel-recall>x</memkernel-recall>k<debrief-recall z>y</debrief-recall>",
                "k",
            ),
            (
                "h <!-- MEM L0 TOC (scope: x) -->\n## Hard Invariants\n<!-- /MEM L0 TOC --> t",
                "h  t",
            ),
            ("h <!--  MEMKERNEL L0 TOC old header --> t", "h  t"),
            // Unclosed paired comment, unrelated comment, and look-alike tag names must survive.
            (
                "x <!-- MEM L0 TOC unclosed --> y <!-- other --> <mem-recallx>z</mem-recallx>",
                "x <!-- MEM L0 TOC unclosed --> y <!-- other --> <mem-recallx>z</mem-recallx>",
            ),
            // Markers run in configured order, one pass each: nesting leaves the tail of an outer match.
            (
                "<mem-recall>a<mem-recall>b</mem-recall>c</mem-recall>d",
                "c</mem-recall>d",
            ),
            ("", ""),
        ];
        for (input, expected) in vectors {
            assert_eq!(stripper.strip_str(input), expected, "input {input:?}");
            assert_eq!(legacy_strip(input), expected, "oracle input {input:?}");
        }
    }

    #[test]
    fn strip_json_strips_string_leaves_recursively_and_keeps_other_values() {
        let stripper = default_stripper();
        let input = serde_json::json!({
            "a": "x<mem-recall>y</mem-recall>z",
            "n": 7,
            "b": [true, null, "<cozilla-recall>q</cozilla-recall>keep", {"deep": "1<debrief-recall>2</debrief-recall>3"}],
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
        let input = "<mem-recall>stays</mem-recall> <!-- MEM L0 TOC x --> y <!-- /MEM L0 TOC -->";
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
        assert!(!bad_label("MEM L0 TOC"));
        assert!(!bad_label(&"a".repeat(64)));
    }

    #[test]
    fn checked_constructors_apply_the_same_grammar() {
        assert!(EchoMarker::xml_tag("mem-recall").is_ok());
        assert!(EchoMarker::xml_tag("9bad").is_err());
        assert!(EchoMarker::html_comment_block("MEM L0 TOC").is_ok());
        assert!(EchoMarker::html_comment_block("a+b").is_err());
        assert!(EchoMarker::html_comment_single("MEMKERNEL L0 TOC").is_ok());
        assert!(EchoMarker::html_comment_single("").is_err());
    }

    fn fragment() -> impl Strategy<Value = String> {
        let fixed = prop::sample::select(vec![
            "<mem-recall>",
            "<MEM-RECALL op=\"gate\" scope=\"x\">",
            "</mem-recall>",
            "</Mem-Recall>",
            "<mem-recallx>",
            "<cozilla-recall v=\"1\">",
            "</cozilla-recall>",
            "<memkernel-recall>",
            "</memkernel-recall>",
            "<debrief-recall x>",
            "</debrief-recall>",
            "<!-- MEM L0 TOC",
            "<!--MEM L0 TOC (scope: x)",
            "<!-- /MEM L0 TOC -->",
            "<!--  /MEM L0 TOC",
            "<!-- MEMKERNEL L0 TOC",
            "<!-- MEMKERNEL L0 TOC old header -->",
            "MEM L0 TOC",
            "<!--",
            "-->",
            " -->",
            "\n",
            " ",
            "<",
            ">",
        ])
        .prop_map(str::to_owned);
        prop_oneof![3 => fixed, 1 => "[a-zA-Z0-9 _<>/!-]{0,8}"]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn configurable_stripper_matches_the_historical_stripper(
            parts in prop::collection::vec(fragment(), 0..24)
        ) {
            let input: String = parts.concat();
            let stripper = default_stripper();
            prop_assert_eq!(stripper.strip_str(&input), legacy_strip(&input));
        }
    }
}
