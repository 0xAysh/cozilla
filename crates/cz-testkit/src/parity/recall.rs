//! Ranked candidates, live policy limits, and warm turn rendering.
use super::*;

pub(super) fn retrieval(entry: &dyn CodingEntry) -> Value {
    let k = entry.kernel();
    ensure_scope(k, REPO, None);
    ensure_scope(k, "repo:foreign", None);
    let mut names = Names::default();
    for (name, scope, session) in [
        ("foreign", "repo:foreign", "other"),
        ("hidden", REPO, "other"),
        ("own", REPO, SESSION),
        ("safe", REPO, "other"),
    ] {
        let mut event = simple_event(name, scope, "note", "", "source", "supporting evidence");
        event.session = Some(session);
        seed_event(k, &mut names, event);
    }
    let query = "rotateSigningKeys";
    let mut primary = item("primary", query, "");
    primary.tags = "provenance".to_owned();
    primary.source_ids = ["foreign", "hidden", "own", "safe"]
        .map(|name| names.raw(name).to_owned())
        .to_vec();
    seed(k, &mut names, primary);
    seed(k, &mut names, item("pin", query, "").pinned());
    for name in ["copy", "winner", "tie_a", "tie_b", "provisional"] {
        let mut hit = item(name, query, "signed");
        if matches!(name, "copy" | "winner") {
            hit.root = Some("shared-root".to_owned());
        }
        if name == "provisional" {
            hit.approved = false;
            hit.channel = "mcp-tool";
        }
        seed(k, &mut names, hit);
    }
    // The body-only hits exceed the candidate cap, even after Origin Root deduplication.
    for i in 0..11 {
        seed(
            k,
            &mut names,
            item(&format!("body{i}"), &format!("detail{i}"), query),
        );
    }
    for i in 0..24 {
        seed(
            k,
            &mut names,
            item(&format!("noise{i}"), &format!("noise{i}"), "unrelated"),
        );
    }
    tick(k);
    k.forget(
        TombstoneTarget::Event(names.event("hidden")),
        ForgetMode::Hide,
        "obsolete",
        approval(),
    )
    .unwrap();
    let search = search_json(k, human_ctx(None, CHAIN), CHAIN, query, None, 25);
    assert!(search["response"]["hits"].as_array().unwrap().len() > 10);
    let result = run_turn(entry, &turn("ranked", "rotateSigningKeys provenance"));
    let trace = k.get_trace(&result.trace_id).unwrap();
    let payload = trace.gate_payload().unwrap();
    assert_eq!(payload.candidates.len(), 10);
    assert_eq!(payload.pairwise_jaccard.len(), 45);
    let ids = candidate_ids(k, &result.trace_id);
    assert_eq!(payload.candidates[1].score, payload.candidates[2].score);
    for name in ["pin", "copy"] {
        assert!(!ids.iter().any(|id| id == names.raw(name)));
    }
    for name in ["winner", "tie_a", "tie_b", "provisional"] {
        assert!(
            ids.iter().any(|id| id == names.raw(name)),
            "missing {name}: {ids:?}"
        );
    }
    assert!(payload.candidates.iter().any(|c| c.trust_mult == 0.85));
    let xml = result.response["zone2_xml"].as_str().unwrap();
    assert!(
        xml.contains(&format!("slice {}", names.raw("safe"))),
        "{xml}"
    );
    for id in ["hidden", "own", "foreign"] {
        assert!(!xml.contains(names.raw(id)));
    }
    names.section(json!({"search":search,"turn":result.record,"trace":trace}))
}

pub(super) fn policy<E: CodingEntry>(dir: &Path) -> Value {
    std::fs::create_dir(dir).unwrap();
    let mut cases = Map::new();
    for (index, (name, cap, hits)) in [
        ("disabled", 180, 0),
        ("tiny", 1, 3),
        ("exact_fit", 31, 3),
        ("one_byte_over", 31, 3),
        ("skip_long", 31, 3),
        ("hard_cap", 999, 8),
    ]
    .into_iter()
    .enumerate()
    {
        let overrides = json!({"max_card_tokens":cap,"max_hits_in_card":hits});
        let entry = E::open(
            &dir.join(name),
            START_MS,
            SEED + 30 + index as u64,
            MODEL,
            overrides.clone(),
        );
        let k = entry.kernel();
        ensure_scope(k, REPO, None);
        let mut names = Names::default();
        let query = "frameBudgetFit";
        if name == "hard_cap" {
            for i in 0..6 {
                seed(
                    k,
                    &mut names,
                    item(
                        &format!("large{i}"),
                        &format!("{query} {}z", "phrase ".repeat(4)),
                        &"overflow ".repeat(18),
                    ),
                );
            }
        } else {
            if name == "skip_long" {
                let mut long = item("long", query, &"padding ".repeat(30));
                long.tags = query.to_owned();
                seed(k, &mut names, long);
            }
            let mut short = item(
                "short",
                query,
                if name == "one_byte_over" { "ok!" } else { "ok" },
            );
            if name == "skip_long" {
                short.kind = "fact";
            }
            seed(k, &mut names, short);
        }
        let live = run_turn(&entry, &turn(name, query));
        let trace = k.get_trace(&live.trace_id).unwrap();
        let payload = trace.gate_payload().unwrap();
        let replay = entry.replay(1, overrides);
        assert_eq!(replay["report"]["token_delta_total"], 0);
        assert_eq!(replay["report"]["passed_non_regression"], true);
        let outcome = &live.record["decision"]["outcome"];
        match name {
            "disabled" => assert_eq!(outcome, "disabled_by_policy"),
            "tiny" | "one_byte_over" => assert_eq!(outcome, "token_budget_exceeded"),
            "skip_long" => {
                assert_eq!(
                    payload.trigger_candidate_id.as_deref(),
                    Some(names.raw("long"))
                );
                assert_eq!(trace.emitted_ids, [names.raw("short")]);
            }
            "hard_cap" => {
                assert_eq!(trace.injected_tokens, 250);
                assert!(trace.emitted_ids.len() < payload.candidates.len());
            }
            _ => assert_eq!(live.response["zone2_xml"].as_str().unwrap().len(), 124),
        }
        if name == "one_byte_over" {
            assert_eq!(
                payload.card_overhead_bytes.unwrap() + payload.candidates[0].byte_cost.unwrap(),
                125
            );
        }
        cases.insert(
            name.to_owned(),
            names.section(json!({"turn":live.record,"trace":trace,"replay":replay})),
        );
    }
    Value::Object(cases)
}

pub(super) fn warm(entry: &dyn CodingEntry) -> Value {
    let k = entry.kernel();
    ensure_scope(k, REPO, None);
    ensure_scope(k, "user:extra", None);
    let mut names = Names::default();
    seed(
        k,
        &mut names,
        item("pin", "Always validate input", "").pinned(),
    );
    seed(k, &mut names, item("hint", "lib/clockwork.rs", ""));
    seed_event(
        k,
        &mut names,
        simple_event(
            "empty",
            REPO,
            "contract",
            "emptyEventBody",
            "emptyEventBody",
            "",
        ),
    );
    seed(
        k,
        &mut names,
        item(
            "utf8",
            &format!("unicodeLimit {}", "界".repeat(42)),
            &"🎯".repeat(50),
        ),
    );
    for (name, word) in [("east", "east"), ("west", "west")] {
        seed(
            k,
            &mut names,
            item(
                name,
                &format!("quasar partition {word}"),
                "quasar partition rules for internal storage",
            ),
        );
    }
    for i in 0..12 {
        seed(
            k,
            &mut names,
            item(&format!("filler{i}"), &format!("filler{i}"), "volume"),
        );
    }
    let control = run_turn(entry, &turn("control", "zzzzunrelated"));
    assert_eq!(control.record["decision"]["outcome"], "no_candidates");
    let mut files = turn("files", "zzzzunrelated");
    files.open_files = &["lib/clockwork.rs"];
    files.delay_ms = 299_999;
    let hint = run_turn(entry, &files);
    assert_eq!(hint.record["decision"]["outcome"], "fired_exact_entity");
    assert!(hint.response["zone1"].is_null());
    let mut ttl = turn("ttl", "emptyEventBody");
    ttl.delay_ms = 300_000;
    let expired = run_turn(entry, &ttl);
    assert_eq!(expired.response["zone1"], control.response["zone1"]);
    let mut change = turn("chain", "unicodeLimit");
    change.binding = Chain {
        primary: REPO,
        extras: &["user:extra"],
    };
    change.chain = change.binding;
    let changed = run_turn(entry, &change);
    let zone = &changed.response["zone1"];
    assert_eq!(zone["critical_invalidation"], false);
    assert_eq!(zone["pinned_ids"], control.response["zone1"]["pinned_ids"]);
    assert!(
        changed.response["zone2_xml"]
            .as_str()
            .unwrap()
            .contains("...")
    );
    let mut related = turn("related", "quasar absent");
    related.binding = change.binding;
    related.chain = change.chain;
    let pair = run_turn(entry, &related);
    assert_eq!(pair.record["decision"]["outcome"], "fired_uncontested");
    let data = k.get_trace(&pair.trace_id).unwrap().gate_payload().unwrap();
    assert_eq!(data.candidates.len(), 2);
    assert!(data.candidates.iter().all(|c| !c.has_exact_entity_hit));
    assert!(data.pairwise_jaccard[0] >= 0.30);
    names.section(json!({
        "control": control.record,
        "open_files_only": hint.record,
        "ttl_equality": expired.record,
        "chain_change": changed.record,
        "related": pair.record,
        "traces": gate_traces(k)
    }))
}
