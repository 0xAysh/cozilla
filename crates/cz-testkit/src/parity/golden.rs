//! Golden document normalization (prefix-preserving id labels) and the tolerant comparator.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde_json::{Map, Value};

/// `f64` fields derived from SQLite FTS5 BM25. Bundled SQLite calls the platform `log()` and the C
/// compiler may fuse multiply-adds, so these compare with `|a-b| <= 1e-12 * max(1, |expected|)`.
/// `score`, `top_score`, `second_unrelated_score` and `margin` are sums/differences of BM25-derived
/// terms. Every other field (ids, ordering, decision reasons, XML, hashes, integers, strings, the
/// lexical Jaccard matrix, policy constants and constant bonuses) compares exactly.
const BM25_DERIVED_FIELDS: [&str; 6] = [
    "raw_bm25",
    "bm25_norm",
    "score",
    "top_score",
    "second_unrelated_score",
    "margin",
];

const REL_TOLERANCE: f64 = 1e-12;

/// One differing location between the golden and the actual document.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct GoldenMismatch {
    /// JSONPath including array positions.
    pub path: String,
    /// Rendered expected value (golden).
    pub expected: String,
    /// Rendered actual value.
    pub actual: String,
}

impl fmt::Display for GoldenMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "  {}\n    expected: {}\n    actual:   {}",
            self.path, self.expected, self.actual
        )
    }
}

/// Compare two documents; BM25-derived `f64` fields use the relative tolerance, everything else
/// must be exactly equal. Returns every differing path (empty when the documents match).
pub(super) fn compare_golden(expected: &Value, actual: &Value) -> Vec<GoldenMismatch> {
    let mut out = Vec::new();
    walk(expected, actual, "$", "", &mut out);
    out
}

fn walk(expected: &Value, actual: &Value, path: &str, key: &str, out: &mut Vec<GoldenMismatch>) {
    match (expected, actual) {
        (Value::Object(e), Value::Object(a)) => {
            let keys: BTreeSet<&String> = e.keys().chain(a.keys()).collect();
            for k in keys {
                let child_path = join_key(path, k);
                match (e.get(k), a.get(k)) {
                    (Some(ev), Some(av)) => walk(ev, av, &child_path, k, out),
                    (Some(ev), None) => out.push(GoldenMismatch {
                        path: child_path,
                        expected: render(ev),
                        actual: "<missing>".to_owned(),
                    }),
                    (None, Some(av)) => out.push(GoldenMismatch {
                        path: child_path,
                        expected: "<missing>".to_owned(),
                        actual: render(av),
                    }),
                    (None, None) => {}
                }
            }
        }
        (Value::Array(e), Value::Array(a)) => {
            if e.len() != a.len() {
                out.push(GoldenMismatch {
                    path: format!("{path} (array length)"),
                    expected: e.len().to_string(),
                    actual: a.len().to_string(),
                });
            }
            for (i, (ev, av)) in e.iter().zip(a).enumerate() {
                walk(ev, av, &format!("{path}[{i}]"), "", out);
            }
        }
        (Value::Number(e), Value::Number(a)) => {
            if e == a {
                return;
            }
            if BM25_DERIVED_FIELDS.contains(&key)
                && e.is_f64()
                && a.is_f64()
                && let (Some(x), Some(y)) = (e.as_f64(), a.as_f64())
                && x.is_finite()
                && y.is_finite()
            {
                let tolerance = REL_TOLERANCE * x.abs().max(1.0);
                if (x - y).abs() <= tolerance {
                    return;
                }
                out.push(GoldenMismatch {
                    path: path.to_owned(),
                    expected: format!("{e}"),
                    actual: format!(
                        "{a} (|diff| {:e} > tolerance {:e})",
                        (x - y).abs(),
                        tolerance
                    ),
                });
                return;
            }
            out.push(GoldenMismatch {
                path: path.to_owned(),
                expected: format!("{e}"),
                actual: format!("{a}"),
            });
        }
        (Value::String(e), Value::String(a)) => {
            if e != a {
                out.push(GoldenMismatch {
                    path: path.to_owned(),
                    expected: render_str_diff(e, a, true),
                    actual: render_str_diff(e, a, false),
                });
            }
        }
        (e, a) => {
            if e != a {
                out.push(GoldenMismatch {
                    path: path.to_owned(),
                    expected: render(e),
                    actual: render(a),
                });
            }
        }
    }
}

fn join_key(path: &str, key: &str) -> String {
    format!("{path}[{key:?}]")
}

fn render(value: &Value) -> String {
    let text = value.to_string();
    if text.len() > 240 {
        let mut end = 240;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}... ({} bytes)", &text[..end], text.len())
    } else {
        text
    }
}

/// Show the first differing byte offset with a little context from the requested side.
fn render_str_diff(expected: &str, actual: &str, want_expected: bool) -> String {
    let at = expected
        .bytes()
        .zip(actual.bytes())
        .position(|(x, y)| x != y)
        .unwrap_or_else(|| expected.len().min(actual.len()));
    let side = if want_expected { expected } else { actual };
    let mut start = at.saturating_sub(24);
    while !side.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (at + 48).min(side.len());
    while !side.is_char_boundary(end) {
        end += 1;
    }
    format!(
        "{:?} (len {}, first difference at byte {at}: {:?})",
        if side.len() > 80 {
            format!("{}...", &side[..floor_boundary(side, 80)])
        } else {
            side.to_owned()
        },
        side.len(),
        &side[start..end]
    )
}

fn floor_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

// ---------------------------------------------------------------------------------------------
// Normalization
// ---------------------------------------------------------------------------------------------

/// Label all generated ids once, in document order. Retain the original seed table
/// separately so a change to deterministic seeding or a tie-break cannot be hidden.
pub(super) fn normalize(doc: Value) -> Value {
    assert_typed_id_fields(&doc, "$");
    let ids = regex::Regex::new(r"(it_|ev_|tr_|an_)[0-7][0-9A-HJKMNP-TV-Z]{25}").unwrap();
    let mut labels = BTreeMap::new();
    let text = serde_json::to_string(&doc).unwrap();
    let normalized = ids.replace_all(&text, |m: &regex::Captures<'_>| {
        let next = labels.len() + 1;
        let n = labels.entry(m[0].to_owned()).or_insert(next);
        format!("{}ID#{n}", &m[1])
    });
    let mut out: Value = serde_json::from_str(&normalized).unwrap();
    let mut seeded = Map::new();
    for (group, section) in doc.as_object().unwrap() {
        if let Some(table) = section.get("01_seeded_ids") {
            seeded.insert(group.clone(), table.clone());
        }
    }
    out["seed_ulids"] = Value::Object(seeded);
    out
}

fn allowed_prefixes(key: &str) -> Option<&'static [&'static str]> {
    match key {
        "trace_id"
        | "trace_ids"
        | "evaluated_trace_ids"
        | "newly_fired_ids"
        | "newly_silenced_ids"
        | "dropped_cited_trace_ids" => Some(&["tr_"]),
        "pinned_ids"
        | "omitted_pinned_ids"
        | "suggested_unpin_ids"
        | "item_id"
        | "supersedes_id"
        | "corrects_id"
        | "dependent_item_ids" => Some(&["it_"]),
        "event_id" | "center_event_id" | "purge_audit_event_id" => Some(&["ev_"]),
        "id"
        | "target_id"
        | "emitted_ids"
        | "cited_ids"
        | "source_ids"
        | "trigger_candidate_id" => Some(&["it_", "ev_"]),
        _ => None,
    }
}

fn check_id_string(key: &str, id: &str, path: &str, prefixes: &[&str]) {
    assert!(
        prefixes.iter().any(|p| match *p {
            "tr_" => cz_core::TraceId::parse(id).is_ok(),
            "it_" => cz_core::ItemId::parse(id).is_ok(),
            "ev_" => cz_core::EventId::parse(id).is_ok(),
            _ => false,
        }),
        "field `{key}` at {path} holds `{id}`, expected a generated id with prefix {prefixes:?}"
    );
}

/// Every id-carrying field must hold ids of the right type, never repeat an id inside one list, and
/// trace dumps must not contain two rows with one trace id.
fn assert_typed_id_fields(value: &Value, path: &str) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let child_path = join_key(path, key);
                let expected = match (key.as_str(), value["source"].as_str()) {
                    ("id", Some("item")) => Some(&["it_"][..]),
                    ("id", Some("event")) => Some(&["ev_"][..]),
                    _ => allowed_prefixes(key),
                };
                if let Some(prefixes) = expected {
                    match child {
                        Value::String(s) => check_id_string(key, s, &child_path, prefixes),
                        Value::Array(items) => {
                            let mut seen = BTreeSet::new();
                            for item in items {
                                if let Value::String(s) = item {
                                    check_id_string(key, s, &child_path, prefixes);
                                    assert!(
                                        seen.insert(s.as_str()),
                                        "field `{key}` at {child_path} repeats id {s}"
                                    );
                                }
                            }
                        }
                        _ => {}
                    }
                }
                assert_typed_id_fields(child, &child_path);
            }
        }
        Value::Array(items) => {
            let mut trace_ids = BTreeSet::new();
            for (i, item) in items.iter().enumerate() {
                if let Some(Value::String(tid)) = item.get("trace_id")
                    && item.get("op_kind").is_some()
                {
                    assert!(
                        trace_ids.insert(tid.as_str()),
                        "trace dump at {path} contains trace {tid} twice"
                    );
                }
                assert_typed_id_fields(item, &format!("{path}[{i}]"));
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ULID_A: &str = "01KT0K4GV6RZ0Q3VD2P8QXTH5A";
    const ULID_B: &str = "01KT0K4GV7M3Y6N9C4B7WXAE2F";

    #[test]
    fn bm25_fields_tolerate_one_ulp_but_nothing_else_does() {
        let x = 0.633_913_282_154_233_3_f64;
        let one_ulp = f64::from_bits(x.to_bits() + 1);
        let expected = json!({ "a": { "score": x, "entity_boost": 0.2, "margin": 0.125 } });
        let actual = json!({ "a": { "score": one_ulp, "entity_boost": f64::from_bits(0.2_f64.to_bits() + 1), "margin": 0.125 } });
        let diffs = compare_golden(&expected, &actual);
        assert_eq!(diffs.len(), 1, "{diffs:?}");
        assert_eq!(diffs[0].path, r#"$["a"]["entity_boost"]"#);
    }

    #[test]
    fn bm25_tolerance_is_relative_to_expected_with_a_floor_of_one() {
        let base = json!({ "raw_bm25": -3.0e-13 });
        assert!(compare_golden(&base, &json!({ "raw_bm25": -3.0e-13 + 9.0e-13 })).is_empty());
        let far = compare_golden(&base, &json!({ "raw_bm25": -3.0e-13 + 2.0e-12 }));
        assert_eq!(far.len(), 1);
        assert_eq!(far[0].path, r#"$["raw_bm25"]"#);
        let big = json!({ "score": 1000.0 });
        assert!(compare_golden(&big, &json!({ "score": 1000.0 + 5.0e-10 })).is_empty());
        assert_eq!(
            compare_golden(&big, &json!({ "score": 1000.0 + 5.0e-9 })).len(),
            1
        );
    }

    #[test]
    fn mismatches_name_the_exact_path_including_array_indices() {
        let expected = json!({ "base": { "turns": [ { "xml": "abc" }, { "xml": "abd" } ] } });
        let actual = json!({ "base": { "turns": [ { "xml": "abc" }, { "xml": "abX" } ] } });
        let diffs = compare_golden(&expected, &actual);
        assert_eq!(diffs.len(), 1);
        assert_eq!(diffs[0].path, r#"$["base"]["turns"][1]["xml"]"#);
        assert!(diffs[0].actual.contains("first difference at byte 2"));
        let missing = compare_golden(&json!({ "a": 1 }), &json!({ "a": 1, "b": 2 }));
        assert_eq!(missing[0].path, r#"$["b"]"#);
        assert_eq!(missing[0].expected, "<missing>");
    }

    #[test]
    fn integer_floats_and_non_bm25_numbers_stay_exact() {
        assert_eq!(
            compare_golden(&json!({ "score": 1 }), &json!({ "score": 1.0 })).len(),
            1
        );
        assert_eq!(
            compare_golden(
                &json!({ "silence_rate_baseline": 0.5 }),
                &json!({ "silence_rate_baseline": 0.5 + 1e-15 })
            )
            .len(),
            1
        );
    }

    #[test]
    fn only_derived_scalars_are_approximate() {
        for key in BM25_DERIVED_FIELDS {
            assert!(compare_golden(&json!({key:0.0}), &json!({key:1e-12})).is_empty());
            assert_eq!(
                compare_golden(&json!({key:0.0}), &json!({key:1.01e-12})).len(),
                1
            );
        }
        for key in [
            "threshold",
            "score_threshold",
            "margin_threshold",
            "mmr_lambda",
            "trust_mult",
        ] {
            assert_eq!(
                compare_golden(&json!({key:0.5}), &json!({key:0.5+1e-15})).len(),
                1
            );
        }
        assert_eq!(
            compare_golden(
                &json!({"pairwise_jaccard":[0.5]}),
                &json!({"pairwise_jaccard":[0.5+1e-15]})
            )
            .len(),
            1
        );
    }

    #[test]
    fn normalization_preserves_the_id_prefix_and_numbers_by_first_appearance() {
        let doc = json!({
            "a": { "trace_id": format!("tr_{ULID_B}"), "turn_id": format!("turn_tr_{ULID_B}") },
            "b": { "emitted_ids": [format!("it_{ULID_A}"), format!("ev_{ULID_A}")] },
        });
        let out = normalize(doc);
        assert_eq!(out["a"]["trace_id"], "tr_ID#1");
        assert_eq!(out["a"]["turn_id"], "turn_tr_ID#1");
        assert_eq!(out["b"]["emitted_ids"], json!(["it_ID#2", "ev_ID#3"]));
    }

    #[test]
    #[should_panic(expected = "expected a generated id with prefix")]
    fn a_trace_field_holding_an_item_id_is_rejected() {
        normalize(json!({ "trace_id": format!("it_{ULID_A}") }));
    }

    #[test]
    #[should_panic(expected = "repeats id")]
    fn a_repeated_id_inside_one_list_is_rejected() {
        let id = format!("it_{ULID_A}");
        normalize(json!({ "pinned_ids": [id.clone(), id] }));
    }
}
