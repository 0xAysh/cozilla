//! Original PV2-A corpus, including Echo, taint, narrowing, Pin invalidation and Purge.
use super::*;

pub(super) fn run(entry: &dyn CodingEntry) -> Value {
    let kernel = entry.kernel();
    let mut names = Names::default();
    let mut doc: Map<String, Value> = Map::new();

    doc.insert(
        "00_meta".to_owned(),
        json!({
            "scenario": "pv2a-parity-baseline-v1",
            "start_ms": START_MS,
            "seed": SEED,
            "default_model_id": "claude-opus-5-5",
        }),
    );

    // ---- Scopes ----
    ensure_scope(kernel, "org:acme", None);
    ensure_scope(kernel, "repo:payments", Some("org:acme"));
    ensure_scope(kernel, "ws:feat-jwt", Some("repo:payments"));
    ensure_scope(kernel, "repo:events-only", None);
    ensure_scope(kernel, "user:private", None);
    ensure_scope(kernel, "repo:sibling", None);
    ensure_scope(kernel, "repo:echo", None);
    ensure_scope(kernel, "ws:overflow", None);

    // ---- Events (seeded first so Items can cite them via source_ids) ----
    let mut event_receipts: Vec<Value> = Vec::new();
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        EventSpec {
            meta: json!({ "resources": ["file:src/auth/jwt.ts"] }),
            ..simple_event(
                "ev_orig",
                "ws:feat-jwt",
                "file_change",
                "src/auth/jwt.ts jwtSkewWindow",
                "Adjusted jwtSkewWindow in src/auth/jwt.ts",
                "Adjusted jwtSkewWindow to 30 seconds.",
            )
        },
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        EventSpec {
            session: Some("sess_main"),
            ..simple_event(
                "ev_same_sess",
                "ws:feat-jwt",
                "file_change",
                "sameSessionEchoGuard",
                "Edit touching sameSessionEchoGuard",
                "Edited sameSessionEchoGuard in current session.",
            )
        },
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_outcome",
            "repo:payments",
            "outcome",
            "retryBackoffJitter",
            "Benchmark outcome for retryBackoffJitter",
            "Benchmark passed.",
        ),
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_hidden",
            "ws:feat-jwt",
            "note",
            "jwtSkewWindow hiddenLeakCanary",
            "Hidden note about jwtSkewWindow hiddenLeakCanary",
            "This event is tombstoned before any read.",
        ),
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        EventSpec {
            session: None,
            channel: "web",
            author: "web:fetcher",
            ..simple_event(
                "ev_tainted",
                "ws:feat-jwt",
                "note",
                "jwtSkewWindow taintedLeakCanary",
                "Tainted web note about jwtSkewWindow taintedLeakCanary",
                "Untrusted web content must never be visible.",
            )
        },
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_sibling",
            "repo:sibling",
            "file_change",
            "jwtSkewWindow siblingLeakCanary",
            "Sibling repo change for jwtSkewWindow siblingLeakCanary",
            "Out-of-chain scope must never be visible.",
        ),
    );
    // Entity-fallback scope: zero Items, six Events with distinct entity slots.
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_fb1",
            "repo:events-only",
            "note",
            "a httpClientRetryPool src/net/pool.rs",
            "Pool tuning",
            "Tuned the pool.",
        ),
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_fb2",
            "repo:events-only",
            "turn",
            "httpClientRetryPool connectionDrain",
            "Drain on shutdown",
            "Added drain on shutdown.",
        ),
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_fb3",
            "repo:events-only",
            "contract",
            "tlsHandshakeTimeout httpClientRetryPool",
            "Handshake timeout contract",
            "tlsHandshakeTimeout is 5 seconds.",
        ),
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_fb4",
            "repo:events-only",
            "note",
            "x7 y z httpClientRetryPool",
            "Digit and single-letter tokens",
            "Tokens x7 y z.",
        ),
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_fb5",
            "repo:events-only",
            "note",
            "alpha beta gamma delta epsilon zeta eta theta",
            "Greek letters",
            "More than five entity tokens in one slot.",
        ),
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_fb6",
            "repo:events-only",
            "turn",
            "connectionDrain tlsHandshakeTimeout",
            "Drain and handshake",
            "Combined drain and handshake note.",
        ),
    );
    // Echo-loop stripping coverage: every current echo marker, in title / body / entities.
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_echo_mem",
            "repo:echo",
            "note",
            "echoSurvivorAlpha",
            "Echo note <MEM-RECALL op=\"gate\" scope=\"x\">[RECALL title leak]</mem-recall> kept",
            "before <mem-recall op=\"gate\" scope=\"ws:x\">\n[RECALL · it_LEAK] leaked line\n</mem-recall> after echoSurvivorAlpha <cozilla-recall v=\"1\">cz leak</cozilla-recall> mid <memkernel-recall>mk leak</memkernel-recall> and <debrief-recall x>db leak</debrief-recall> end",
        ),
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_echo_toc",
            "repo:echo",
            "note",
            "echoSurvivorBeta <mem-recall>entity leak</mem-recall>",
            "Toc echo",
            "head <!-- MEM L0 TOC (scope: x · hash: abc) -->\n## Hard Invariants\n- leak\n<!-- /MEM L0 TOC --> mid <!--  MEMKERNEL L0 TOC old header leak --> tail echoSurvivorBeta <!-- MEM L0 TOC unclosed stays -->",
        ),
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_echo_only",
            "repo:echo",
            "note",
            "",
            "<mem-recall>only echo</mem-recall>",
            "<cozilla-recall>nothing else</cozilla-recall>",
        ),
    );
    tick(kernel);
    let hidden = kernel
        .forget(
            TombstoneTarget::Event(names.event("ev_hidden")),
            ForgetMode::Hide,
            "seed-time tombstone",
            approval(),
        )
        .unwrap();
    doc.insert(
        "01b_seed_forget_hide_event".to_owned(),
        serde_json::to_value(&hidden).unwrap(),
    );

    // ---- Items ----
    let mut item_receipts: Vec<Value> = Vec::new();
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "pin_org",
            "org:acme",
            "rule",
            "Always verify TLS certificates for outbound calls",
            "Never disable certificate verification, not even in tests.",
            "security tls",
        )
        .pinned(),
    );
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "pin_repo",
            "repo:payments",
            "rule",
            "Verify JWT audience on every request",
            "All payment endpoints must validate the audience claim before touching state.",
            "jwt auth",
        )
        .pinned(),
    );
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "pin_ws",
            "ws:feat-jwt",
            "rule",
            "Retries must be idempotent",
            "Every retried call carries an idempotency key so replays are harmless.",
            "retry idempotency",
        )
        .pinned(),
    );
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "pin_private",
            "user:private",
            "rule",
            "Personal reminder about commit hygiene",
            "Keep commits small and run the formatter before pushing.",
            "personal",
        )
        .pinned(),
    );
    {
        let mut spec = ItemSpec::new(
            "it_anti",
            "ws:feat-jwt",
            "anti_pattern",
            "Never skip jwtSkewWindow check in src/auth/jwt.ts",
            "Token verification fails across nodes unless jwtSkewWindow >= 30s.",
            "jwtSkewWindow src/auth/jwt.ts",
        );
        spec.source_ids = vec![names.raw("ev_orig").to_owned()];
        save_item(kernel, &mut names, &mut item_receipts, spec);
    }
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "it_warn",
            "repo:payments",
            "warning",
            "Bound retryBackoffJitter in src/net/retry.rs",
            "Unbounded retryBackoffJitter triggers thundering herd.",
            "retryBackoffJitter src/net/retry.rs",
        ),
    );
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "it_fact_a",
            "repo:payments",
            "fact",
            "cachePolicy for session store",
            "Session entries expire after 900 seconds; pgbouncer pool exhaustion is unrelated.",
            "cachePolicy",
        ),
    );
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "it_fact_b",
            "repo:payments",
            "fact",
            "cachePolicy for thumbnail blobs",
            "Thumbnails evict least recently used blobs first.",
            "cachePolicy",
        ),
    );
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "it_superseded_old",
            "ws:feat-jwt",
            "fact",
            "sessionCookieName is sid",
            "The session cookie is called sid and is set by the legacy middleware.",
            "sessionCookieName",
        ),
    );
    {
        let mut spec = ItemSpec::new(
            "it_superseded_new",
            "ws:feat-jwt",
            "fact",
            "sessionCookieName is cz_sid",
            "The session cookie is called cz_sid and is set by the auth gateway.",
            "sessionCookieName",
        );
        spec.supersedes = Some(names.item("it_superseded_old"));
        save_item(kernel, &mut names, &mut item_receipts, spec);
    }
    {
        // Unapproved high-blast write: lands in Quarantine and must stay invisible everywhere.
        let mut spec = ItemSpec::new(
            "it_quarantined",
            "ws:feat-jwt",
            "rule",
            "pendingApprovalCanary must never be recalled",
            "Quarantined pending human approval pendingApprovalCanary.",
            "pendingApprovalCanary",
        )
        .pinned();
        spec.approved = false;
        save_item(kernel, &mut names, &mut item_receipts, spec);
    }
    // Margin / uncontested scenarios (no exact code-token hits: plain lowercase words only).
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "it_rate_deep",
            "repo:payments",
            "anti_pattern",
            "ratelimit tokens refill continuously",
            "Refill the bucket continuously instead of per interval to avoid burst spikes.",
            "",
        ),
    );
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "it_rate_shallow",
            "ws:feat-jwt",
            "anti_pattern",
            "ratelimit headers expose remaining quota",
            "Return remaining quota headers so clients can smooth traffic during burst windows.",
            "",
        ),
    );
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "it_solo",
            "ws:feat-jwt",
            "fact",
            "zebrafish serialization quirk",
            "The zebrafish codec rounds half to even when serializing durations.",
            "",
        ),
    );
    // Echo-loop stripping coverage for Items (title, body, tags, source of `echoSurvivorItem`).
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "it_echo",
            "repo:echo",
            "fact",
            "Item title <cozilla-recall>title leak</cozilla-recall> echoSurvivorItem",
            "body <!-- MEM L0 TOC (scope: x · hash: 1) -->\n## Hard Invariants\n- leak\n<!-- /MEM L0 TOC --> keep <!-- MEMKERNEL L0 TOC header leak --> echoSurvivorItem <debrief-recall>x</debrief-recall>",
            "echoSurvivorItem <mem-recall>tag leak</mem-recall>",
        ),
    );
    // Pin-overflow scope: 20 pinned rules with long bodies.
    for n in 1..=20 {
        let name = format!("ov_{n:02}");
        let title = format!("Overflow rule {n:02} overflowRule{n:02}");
        let body = format!(
            "Rule {n:02} body padding words one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty end{n:02}"
        );
        save_item(
            kernel,
            &mut names,
            &mut item_receipts,
            ItemSpec::new(&name, "ws:overflow", "rule", &title, &body, "overflow").pinned(),
        );
    }

    doc.insert(
        "02_seed_event_receipts".to_owned(),
        Value::Array(event_receipts),
    );
    doc.insert(
        "03_seed_item_receipts".to_owned(),
        Value::Array(item_receipts),
    );

    // ---- Seed-time scoring coverage via `Kernel::search` (session-less: no turn-ledger side effects) ----
    kernel.clock().advance_ms(1_000);
    let mut searches: Vec<Value> = Vec::new();
    let wide_ctx = || human_ctx(None, WIDE);
    searches.push(search_json(
        kernel,
        wide_ctx(),
        WIDE,
        "jwtSkewWindow src/auth/jwt.ts",
        None,
        8,
    ));
    searches.push(search_json(
        kernel,
        wide_ctx(),
        WIDE,
        "retryBackoffJitter",
        None,
        8,
    ));
    searches.push(search_json(
        kernel,
        wide_ctx(),
        WIDE,
        "cachePolicy",
        Some("fact"),
        8,
    ));
    searches.push(search_json(
        kernel,
        wide_ctx(),
        WIDE,
        "sessionCookieName",
        None,
        8,
    ));
    searches.push(search_json(
        kernel,
        wide_ctx(),
        WIDE,
        "ratelimit burst",
        None,
        2,
    ));
    searches.push(search_json(
        kernel,
        wide_ctx(),
        WIDE,
        "jwtSkewWindow hiddenLeakCanary taintedLeakCanary siblingLeakCanary pendingApprovalCanary",
        None,
        8,
    ));
    let events_only = Chain::single("repo:events-only");
    searches.push(search_json(
        kernel,
        human_ctx(None, events_only),
        events_only,
        "httpClientRetryPool tlsHandshakeTimeout connectionDrain",
        None,
        8,
    ));
    let echo_chain = Chain::single("repo:echo");
    for q in [
        "echoSurvivorAlpha",
        "echoSurvivorBeta",
        "echoSurvivorItem",
        "leak",
    ] {
        searches.push(search_json(
            kernel,
            human_ctx(None, echo_chain),
            echo_chain,
            q,
            None,
            8,
        ));
    }
    doc.insert("04_seed_searches".to_owned(), Value::Array(searches));

    // ---- Gate turns (session `sess_main`) ----
    let mut turns: Vec<Value> = Vec::new();
    let mut finals: Vec<Value> = Vec::new();
    let mut decisions: Vec<(String, String)> = Vec::new();
    let mut note = |label: &str, out: &TurnOutcome| {
        let reason = out.record["decision"]["outcome"]
            .as_str()
            .unwrap_or("none")
            .to_owned();
        decisions.push((label.to_owned(), reason));
    };

    // Turn 1: cold Zone 1 + Gate fires via exact entity hit; then a mid-turn MCP-style search is
    // attributed to the open turn before finalize.
    let t1 = {
        let mut t = Turn::new(
            "turn_01 cold zone1 + gate fires (exact entity)",
            "How should we configure jwtSkewWindow in src/auth/jwt.ts?",
            "turn_01",
        );
        t.open_files = &["src/auth/jwt.ts"];
        t.cursor = Some(json!({ "offset": 0 }));
        run_turn(entry, &t)
    };
    note("turn_01", &t1);
    assert!(
        !t1.response["zone1"].is_null(),
        "turn_01 must compile Zone 1"
    );
    assert!(
        t1.response["gate_fired"].as_bool().unwrap(),
        "turn_01 must fire"
    );
    let t1_trace = t1.trace_id;
    let mut t1_record = t1.record;
    t1_record["mid_turn_search"] = search_json(
        kernel,
        human_ctx(Some("sess_main"), WIDE),
        WIDE,
        "jwtSkewWindow",
        None,
        4,
    );
    t1_record["session_turn_after_mid_turn_search"] = latest_unfinalized(kernel, "sess_main");
    turns.push(t1_record);
    finals.push(finalize(
        kernel,
        "sess_main",
        "turn_01",
        "I configured jwtSkewWindow to 30 seconds in src/auth/jwt.ts as recalled.",
    ));
    finals.push(json!({
        "feedback_on": "turn_01 gate trace",
        "receipt": feedback(kernel, &t1_trace, TraceFeedback::Helped),
    }));

    // Turn 2: warm Zone 1, nothing matches.
    let t2 = run_turn(
        entry,
        &Turn::new(
            "turn_02 warm zone1 + silent (no candidates)",
            "qzxjvplugh wvuxyq",
            "turn_02",
        ),
    );
    note("turn_02", &t2);
    assert!(t2.response["zone1"].is_null(), "turn_02 must stay warm");
    assert!(!t2.response["gate_fired"].as_bool().unwrap());
    turns.push(t2.record);

    // Turn 3: same-session Event must be excluded (self-echo suppression).
    let t3 = run_turn(
        entry,
        &Turn::new(
            "turn_03 warm zone1 + self-echo suppressed",
            "inspect sameSessionEchoGuard",
            "turn_03",
        ),
    );
    note("turn_03", &t3);
    assert!(!t3.response["gate_fired"].as_bool().unwrap());
    assert_no_candidate(kernel, &t3.trace_id, names.raw("ev_same_sess"));
    turns.push(t3.record);

    // Turn 3b: the SAME prompt from a different session may see that Event (contrast with turn 3).
    let t3b = {
        let mut t = Turn::new(
            "turn_03b other session sees the event that turn_03 excluded",
            "inspect sameSessionEchoGuard",
            "turn_03b",
        );
        t.session = Some("sess_other");
        run_turn(entry, &t)
    };
    note("turn_03b", &t3b);
    assert_has_candidate(kernel, &t3b.trace_id, names.raw("ev_same_sess"));
    turns.push(t3b.record);

    // Turn 4 (RT-26): scope chain narrows (drops `user:private`) -> Zone 1 recompiles; fires on
    // retryBackoffJitter; a mid-turn slice is attributed; assistant does not cite -> hurt.
    let t4 = {
        let mut t = Turn::new(
            "turn_04 RT-26 narrowed chain recompiles + gate fires",
            "check retryBackoffJitter",
            "turn_04",
        );
        t.chain = NARROW;
        run_turn(entry, &t)
    };
    note("turn_04", &t4);
    let t4_zone1 = &t4.response["zone1"];
    // Narrowing the chain drops the rendered `pin_private`, so the pull-verify also reports it missing.
    assert!(t4_zone1["recompiled"] == true && t4_zone1["critical_invalidation"] == true);
    assert!(
        !t4_zone1["toc_markdown"]
            .as_str()
            .unwrap()
            .contains("Personal reminder")
    );
    assert!(t4.response["gate_fired"].as_bool().unwrap());
    let t4_trace = t4.trace_id;
    let mut t4_record = t4.record;
    {
        tick(kernel);
        let slice = kernel
            .slice_events(SliceRequest {
                ctx: human_ctx(Some("sess_main"), WIDE),
                scope_chain: NARROW.req(),
                event_id: names.event("ev_orig"),
                window: 3,
            })
            .unwrap();
        t4_record["mid_turn_slice"] = serde_json::to_value(&slice).unwrap();
        t4_record["session_turn_after_mid_turn_slice"] = latest_unfinalized(kernel, "sess_main");
    }
    turns.push(t4_record);
    finals.push(finalize(
        kernel,
        "sess_main",
        "turn_04",
        "Unrelated reply that cites nothing from memory.",
    ));
    finals.push(json!({
        "feedback_on": "turn_04 gate trace",
        "receipt": feedback(kernel, &t4_trace, TraceFeedback::Hurt),
    }));

    // Turn 5 (RT-29): forget a rendered Pin while Zone 1 is warm -> pull-verified recompile.
    tick(kernel);
    let forgot_pin = kernel
        .forget(
            TombstoneTarget::Item(names.item("pin_ws")),
            ForgetMode::Hide,
            "obsolete pin",
            approval(),
        )
        .unwrap();
    let t5 = {
        let mut t = Turn::new(
            "turn_05 RT-29 forgotten pin forces critical invalidation",
            "idempotent retries?",
            "turn_05",
        );
        t.chain = NARROW;
        run_turn(entry, &t)
    };
    note("turn_05", &t5);
    let t5_zone1 = &t5.response["zone1"];
    assert!(t5_zone1["recompiled"] == true && t5_zone1["critical_invalidation"] == true);
    assert!(
        !t5_zone1["toc_markdown"]
            .as_str()
            .unwrap()
            .contains("Retries must be idempotent")
    );
    let mut t5_record = t5.record;
    t5_record["forget_pin_receipt"] = serde_json::to_value(&forgot_pin).unwrap();
    turns.push(t5_record);

    // Turn 6 (P6): cold-cache TTL expiry recompiles Zone 1 with byte-identical output.
    kernel.clock().advance_ms(301_000);
    let t6 = {
        let mut t = Turn::new(
            "turn_06 cold-cache TTL expiry recompiles identical bytes",
            "zzzStillUnrelatedTokenQux",
            "turn_06",
        );
        t.chain = NARROW;
        run_turn(entry, &t)
    };
    note("turn_06", &t6);
    let t6_zone1 = &t6.response["zone1"];
    assert!(t6_zone1["recompiled"] == true && t6_zone1["critical_invalidation"] == false);
    assert_eq!(
        t6_zone1["toc_markdown"].as_str().unwrap(),
        t5_zone1["toc_markdown"].as_str().unwrap(),
        "P6: TTL recompile must be byte-identical"
    );
    assert_eq!(t6_zone1["zone1_hash"], t5_zone1["zone1_hash"]);
    turns.push(t6.record);

    // Turn 7: BelowThreshold (body-only weak hit).
    let t7 = {
        let mut t = Turn::new(
            "turn_07 warm zone1 + silent (below threshold: weak body-only hit)",
            "unrelated",
            "turn_07",
        );
        t.chain = NARROW;
        run_turn(entry, &t)
    };
    note("turn_07", &t7);
    assert_eq!(t7.record["decision"]["outcome"], "below_threshold");
    turns.push(t7.record);

    // Turn 8: two unrelated, close-scoring anti_patterns -> margin too small (or cleared).
    let t8 = {
        let mut t = Turn::new(
            "turn_08 two unrelated anti-patterns at different depths (margin decision)",
            "ratelimit burst",
            "turn_08",
        );
        t.chain = NARROW;
        run_turn(entry, &t)
    };
    note("turn_08", &t8);
    turns.push(t8.record);

    // Turn 9: single candidate without exact entity hit.
    let t9 = {
        let mut t = Turn::new(
            "turn_09 single candidate (uncontested)",
            "zebrafish durations rounding",
            "turn_09",
        );
        t.chain = NARROW;
        run_turn(entry, &t)
    };
    note("turn_09", &t9);
    turns.push(t9.record);

    // Turn 10: two near-identical facts sharing a code token (exact entity hit with related candidates).
    let t10 = {
        let mut t = Turn::new(
            "turn_10 supersession + exact entity on sessionCookieName",
            "what is sessionCookieName now?",
            "turn_10",
        );
        t.chain = NARROW;
        run_turn(entry, &t)
    };
    note("turn_10", &t10);
    turns.push(t10.record);

    // Turn 11: hidden / tainted / sibling / quarantined canaries must never surface.
    let t11 = {
        let mut t = Turn::new(
            "turn_11 invisible canaries (tombstoned, tainted, out-of-chain, quarantined)",
            "hiddenLeakCanary taintedLeakCanary siblingLeakCanary pendingApprovalCanary",
            "turn_11",
        );
        t.chain = NARROW;
        run_turn(entry, &t)
    };
    note("turn_11", &t11);
    assert!(
        !t11.response["gate_fired"].as_bool().unwrap(),
        "canaries must not fire the Gate"
    );
    turns.push(t11.record);

    // Turn 12: force_cold_refresh recompiles even though warm; default turn id (no explicit id).
    let t12 = {
        let mut t = Turn::new(
            "turn_12 force_cold_refresh + default turn id",
            "jwtSkewWindow again",
            "unused",
        );
        t.turn_id = None;
        t.chain = NARROW;
        t.force_cold = true;
        run_turn(entry, &t)
    };
    note("turn_12", &t12);
    assert!(!t12.response["zone1"].is_null());
    turns.push(t12.record);

    // Turn 13: unbound (session-less) Gate: Zone 1 recompiles with no persisted warm state, no ledger row.
    let t13 = {
        let mut t = Turn::new(
            "turn_13 unbound session (no ledger, no persisted zone1)",
            "jwtSkewWindow unbound",
            "unused",
        );
        t.session = None;
        t.turn_id = None;
        t.chain = NARROW;
        run_turn(entry, &t)
    };
    note("turn_13", &t13);
    assert!(!t13.response["zone1"].is_null() && t13.response["turn_id"].is_null());
    turns.push(t13.record);

    // Turn 14: entity-fallback scope (zero Items, six Events) in its own session.
    let t14 = {
        let mut t = Turn::new(
            "turn_14 entity-fallback Memory Map (repo:events-only)",
            "tlsHandshakeTimeout httpClientRetryPool",
            "turn_14",
        );
        t.session = Some("sess_events");
        t.binding = events_only;
        t.chain = events_only;
        run_turn(entry, &t)
    };
    note("turn_14", &t14);
    let t14_zone1 = &t14.response["zone1"];
    assert!(
        t14_zone1["toc_markdown"]
            .as_str()
            .unwrap()
            .contains("httpclientretrypool"),
        "entity fallback must render event entity tokens: {}",
        t14_zone1["toc_markdown"].as_str().unwrap()
    );
    turns.push(t14.record);
    finals.push(finalize(
        kernel,
        "sess_events",
        "turn_14",
        "tlsHandshakeTimeout stays 5 seconds.",
    ));

    // ---- Standalone compile_zone1 + pin overflow ----
    let over = Chain::single("ws:overflow");
    let mut zone1_calls: Vec<Value> = Vec::new();
    kernel.clock().advance_ms(30_000);
    // Seed historical citations on overflow pins through a search trace so `suggested_unpin_ids`
    // ranks by 30-day citation count (lowest first, id ASC tiebreak).
    let over_search = kernel
        .search(SearchRequest {
            ctx: human_ctx(Some("sess_over_search"), over),
            scope_chain: over.req(),
            query: "overflow".to_owned(),
            kind: None,
            limit: 25,
            include_events: false,
            include_items: true,
            verify_anchors: false,
            since: None,
            until: None,
            sort_by: cz_core::SearchSortOrder::Relevance,
            mmr_mode: cz_core::MmrMode::Auto,
            compact: true,
            external_candidates: Vec::new(),
            as_of: None,
            include_historical: false,
            expand_links: false,
        })
        .unwrap();
    assert_eq!(over_search.hits.len(), 20, "search must surface every pin");
    let cite = |ids: &[&str]| {
        ids.iter()
            .map(|n| names.raw(n).to_owned())
            .collect::<Vec<_>>()
            .join(" and ")
    };
    // First trace cites every pin except ov_05 / ov_11 / ov_18 (count 0); the second adds a second
    // citation to ov_03 / ov_09 (count 2), so the unpin ranking exercises count-then-id ordering.
    let uncited = ["ov_05", "ov_11", "ov_18"];
    let first_cited: Vec<String> = (1..=20)
        .map(|n| format!("ov_{n:02}"))
        .filter(|n| !uncited.contains(&n.as_str()))
        .collect();
    let first_cited: Vec<&str> = first_cited.iter().map(String::as_str).collect();
    tick(kernel);
    let outcome_a = kernel
        .record_turn_outcome(
            &over_search.trace_id,
            &format!("Following {} now.", cite(&first_cited)),
        )
        .unwrap();
    tick(kernel);
    let over_search_2 = kernel
        .search(SearchRequest {
            ctx: human_ctx(Some("sess_over_search"), over),
            scope_chain: over.req(),
            query: "overflow".to_owned(),
            kind: None,
            limit: 25,
            include_events: false,
            include_items: true,
            verify_anchors: false,
            since: None,
            until: None,
            sort_by: cz_core::SearchSortOrder::Relevance,
            mmr_mode: cz_core::MmrMode::Auto,
            compact: true,
            external_candidates: Vec::new(),
            as_of: None,
            include_historical: false,
            expand_links: false,
        })
        .unwrap();
    tick(kernel);
    let outcome_b = kernel
        .record_turn_outcome(
            &over_search_2.trace_id,
            &format!("Also {} applies.", cite(&["ov_03", "ov_09"])),
        )
        .unwrap();
    zone1_calls.push(json!({
        "label": "citation seeding via search traces on ws:overflow",
        "search_1": serde_json::to_value(&over_search).unwrap(),
        "outcome_1": serde_json::to_value(&outcome_a).unwrap(),
        "search_2": serde_json::to_value(&over_search_2).unwrap(),
        "outcome_2": serde_json::to_value(&outcome_b).unwrap(),
    }));
    kernel.clock().advance_ms(30_000);
    let over_ctx = || human_ctx(Some("sess_over"), over);
    let z_cold = zone1_json(entry, over_ctx(), over, false);
    assert!(
        !z_cold["overflow_warning"].is_null(),
        "20 long pins must overflow the 680-token pin budget"
    );
    zone1_calls.push(json!({ "label": "overflow cold compile (sess_over)", "packet": z_cold }));
    kernel.clock().advance_ms(30_000);
    zone1_calls.push(json!({
        "label": "overflow warm check (sess_over)",
        "packet": zone1_json(entry, over_ctx(), over, false),
    }));
    kernel.clock().advance_ms(30_000);
    zone1_calls.push(json!({
        "label": "overflow force_cold_refresh (sess_over)",
        "packet": zone1_json(entry, over_ctx(), over, true),
    }));
    zone1_calls.push(json!({
        "label": "overflow unbound (no session)",
        "packet": zone1_json(entry, human_ctx(None, over), over, false),
    }));
    zone1_calls.push(json!({
        "label": "standalone compile on wide jwt chain (sess_standalone)",
        "packet": zone1_json(
            entry,
            human_ctx(Some("sess_standalone"), WIDE),
            WIDE,
            false,
        ),
    }));
    zone1_calls.push(json!({
        "label": "standalone compile on entity-fallback scope (unbound)",
        "packet": zone1_json(entry, human_ctx(None, events_only), events_only, false),
    }));

    // ---- Observability and replay (pre-purge) ----
    doc.insert("05_turns".to_owned(), Value::Array(turns));
    doc.insert("06_finalize_and_feedback".to_owned(), Value::Array(finals));
    doc.insert("07_standalone_zone1".to_owned(), Value::Array(zone1_calls));
    let traces_pre_purge = dump_traces(kernel);
    doc.insert("08_traces_pre_purge".to_owned(), traces_pre_purge.clone());
    doc.insert(
        "09_stats_pre_purge".to_owned(),
        json!({
            "all_last_500": serde_json::to_value(kernel.trace_stats(500, None, None).unwrap()).unwrap(),
            "gate_only_last_50": serde_json::to_value(
                kernel.trace_stats(50, None, Some(TraceOpKind::Gate)).unwrap()
            ).unwrap(),
            "jwt_scope_last_50": serde_json::to_value(
                kernel
                    .trace_stats(50, Some(&ScopeId::parse("ws:feat-jwt").unwrap()), None)
                    .unwrap()
            ).unwrap(),
        }),
    );

    let replays_pre = vec![
        replay_json(entry, "default", json!({})),
        replay_json(
            entry,
            "token_cap_12 (every card too large: helped traces lost)",
            json!({"max_card_tokens": 12}),
        ),
        replay_json(
            entry,
            "card_cap_85 (drops later cited ids)",
            json!({"max_card_tokens": 85}),
        ),
        replay_json(entry, "one_hit_per_card", json!({"max_hits_in_card": 1})),
        replay_json(
            entry,
            "disabled (max_hits_in_card = 0)",
            json!({"max_hits_in_card": 0}),
        ),
        replay_json(entry, "threshold_0.95", json!({"score_threshold": 0.95})),
        replay_json(
            entry,
            "lenient (threshold 0.10, margin 0.0, 5 hits, 250 tokens)",
            json!({"score_threshold": 0.10,
                "margin_threshold": 0.0,
                "max_hits_in_card": 5,
                "max_card_tokens": 250}),
        ),
        replay_json(entry, "mmr_lambda_0.2", json!({"mmr_lambda": 0.2})),
    ];
    let lost_somewhere = replays_pre
        .iter()
        .any(|r| r["report"]["helped_lost"].as_u64().unwrap_or(0) >= 1);
    assert!(lost_somewhere, "a stricter policy must lose a helped trace");
    assert_eq!(
        replays_pre[0]["report"]["helped_lost"], 0,
        "default policy replay must retain every helped trace"
    );
    doc.insert("10_replay_pre_purge".to_owned(), Value::Array(replays_pre));

    // ---- Purge a Gate candidate: payload scrub + replay exclusion ----
    tick(kernel);
    let purged = kernel
        .forget(
            TombstoneTarget::Item(names.item("it_rate_deep")),
            ForgetMode::Purge,
            "purge candidate evidence",
            approval(),
        )
        .unwrap();
    doc.insert(
        "11_purge_receipt".to_owned(),
        serde_json::to_value(&purged).unwrap(),
    );
    doc.insert(
        "12_traces_changed_by_purge".to_owned(),
        changed_traces(&traces_pre_purge, &dump_traces(kernel)),
    );
    doc.insert(
        "13_stats_post_purge".to_owned(),
        json!({
            "all_last_500": serde_json::to_value(kernel.trace_stats(500, None, None).unwrap()).unwrap(),
        }),
    );
    let replays_post = vec![
        replay_json(entry, "default (post purge)", json!({})),
        replay_json(
            entry,
            "token_cap_12 (post purge)",
            json!({"max_card_tokens": 12}),
        ),
    ];
    doc.insert(
        "14_replay_post_purge".to_owned(),
        Value::Array(replays_post),
    );

    for expected in [
        "fired_exact_entity",
        "fired_uncontested",
        "fired_margin_cleared",
        "no_candidates",
        "margin_too_small",
        "below_threshold",
    ] {
        assert!(
            decisions.iter().any(|(_, reason)| reason == expected),
            "scenario must exercise Gate decision `{expected}`"
        );
    }
    doc.insert(
        "15_decision_summary".to_owned(),
        Value::Array(
            decisions
                .iter()
                .map(|(label, reason)| json!({ "turn": label, "outcome": reason }))
                .collect(),
        ),
    );

    names.section(Value::Object(doc))
}
