//! TRC-03. Feed replay real persisted Traces, including evidence no current writer emits.
use super::*;

pub(super) fn run<E: CodingEntry>(dir: &Path) -> Value {
    let entry = E::open(&dir.join("history"), START_MS, SEED + 5, MODEL, json!({}));
    let k = entry.kernel();
    ensure_scope(k, REPO, None);
    let mut names = Names::default();
    seed(
        k,
        &mut names,
        item("erased", "obsoleteKeyPath", "Remove this."),
    );
    seed(
        k,
        &mut names,
        item("retained", "currentTokenRule", "Keep this."),
    );
    let erased = run_turn(&entry, &turn("purge", "obsoleteKeyPath"));
    tick(k);
    k.forget(
        TombstoneTarget::Item(names.item("erased")),
        ForgetMode::Purge,
        "erase evidence",
        approval(),
    )
    .unwrap();
    let excluded = entry.replay(1, json!({}));
    assert_eq!(excluded["report"]["erasure_excluded_traces"], 1);
    assert_eq!(excluded["report"]["passed_non_regression"], false);
    let mut history = Vec::new();
    for id in ["old", "middle", "latest"] {
        let fired = run_turn(&entry, &turn(id, "currentTokenRule"));
        assert_eq!(fired.response["gate_fired"], true);
        let stop = finalize(k, SESSION, id, "irrelevant");
        assert_eq!(stop["receipt"]["cited"], false);
        history.push(json!({"turn":fired.record,"stop":stop}));
    }
    let recent = entry.replay(2, json!({"max_hits_in_card":0}));
    assert_eq!(recent["report"]["hurt_eliminated"], 2);
    assert_eq!(
        recent["report"]["newly_silenced_ids"],
        json!([
            history[2]["turn"]["gate_response"]["trace_id"],
            history[1]["turn"]["gate_response"]["trace_id"]
        ])
    );
    names.section(json!({
        "purged_turn": erased.record,
        "all_erased": excluded,
        "history": history,
        "recent": recent,
        "full": entry.replay(50, json!({})),
        "traces": gate_traces(k),
        "legacy": altered::<E>(&dir.join("legacy"), true),
        "malformed": altered::<E>(&dir.join("malformed"), false)
    }))
}

// Each scratch store has one small Gate payload. After closing the last handle, replace
// that exact serialized value once with shorter JSON padded with spaces to the same width.
// No SQL, page offsets, live file edits, subprocesses or extra storage dependencies.
// Reopen and read it back through Kernel before accepting the replay result.
fn altered<E: CodingEntry>(path: &Path, legacy: bool) -> Value {
    let entropy_seed = SEED + if legacy { 51 } else { 52 };
    let entry = E::open(path, START_MS, entropy_seed, MODEL, json!({}));
    let k = entry.kernel();
    ensure_scope(k, REPO, None);
    let mut names = Names::default();
    seed(k, &mut names, item("first", "probeReplay", "one"));
    seed(k, &mut names, item("second", "probeReplay", "two"));
    let live = run_turn(&entry, &turn("probe", "probeReplay"));
    let row = k.get_trace(&live.trace_id).unwrap();
    let original = serde_json::to_vec(&row.gate_payload().unwrap()).unwrap();
    let mut changed = row.candidates_json.unwrap();
    assert_eq!(changed["pairwise_jaccard"].as_array().unwrap().len(), 1);
    if legacy {
        changed
            .as_object_mut()
            .unwrap()
            .remove("card_overhead_bytes");
        for candidate in changed["candidates"].as_array_mut().unwrap() {
            candidate.as_object_mut().unwrap().remove("byte_cost");
        }
    } else {
        changed["pairwise_jaccard"] = json!([]);
    }
    let now = k.clock().now_ms().0;
    drop(entry);
    let mut bytes = std::fs::read(path).unwrap();
    let mut matches = bytes
        .windows(original.len())
        .enumerate()
        .filter(|(_, window)| *window == original);
    let (start, _) = matches
        .next()
        .expect("expected one contiguous v3 Trace payload");
    assert!(matches.next().is_none());
    let mut replacement = serde_json::to_vec(&changed).unwrap();
    assert!(replacement.len() < original.len());
    replacement.resize(original.len(), b' ');
    bytes[start..start + original.len()].copy_from_slice(&replacement);
    std::fs::write(path, bytes).unwrap();

    let reopened = E::open(path, now + 2, entropy_seed + 100, MODEL, json!({}));
    let trace = reopened.kernel().get_trace(&live.trace_id).unwrap();
    assert_eq!(trace.candidates_json.as_ref(), Some(&changed));
    let replay = reopened.replay(1, json!({}));
    assert_eq!(
        replay["report"]["unevaluable_traces"],
        if legacy { 0 } else { 1 }
    );
    names.section(json!({"trace":trace,"replay":replay}))
}
