//! RT-39 retries and TRC-02 attribution through the persisted turn ledger.
use super::*;

fn mid_turn(kernel: &TestKernel, query: &str) -> Value {
    search_json(
        kernel,
        make_ctx(Some(SESSION), "mcp-tool", "alice:human", CHAIN),
        CHAIN,
        query,
        None,
        5,
    )
}

pub(super) fn restart<E: CodingEntry>(path: &Path) -> Value {
    let first = E::open(path, START_MS, SEED + 1, MODEL, json!({}));
    let k = first.kernel();
    ensure_scope(k, REPO, None);
    let mut names = Names::default();
    seed(
        k,
        &mut names,
        item("retry", "retryCursorGuard", "Check offsets."),
    );
    seed_event(
        k,
        &mut names,
        simple_event("source", REPO, "note", "", "source", "first attempt"),
    );
    let attempt = |entry: &E, session, offset| {
        let mut t = turn("shared", "retryCursorGuard");
        t.session = Some(session);
        t.cursor = Some(json!({"offset":offset}));
        run_turn(entry, &t)
    };
    let opened = attempt(&first, SESSION, 1);
    let search = mid_turn(k, "retryCursorGuard");
    tick(k);
    let slice = k
        .slice_events(SliceRequest {
            ctx: make_ctx(Some(SESSION), "mcp-tool", "alice:human", CHAIN),
            scope_chain: CHAIN.req(),
            event_id: names.event("source"),
            window: 0,
        })
        .unwrap();
    let before = latest_unfinalized(k, SESSION);
    assert_eq!(before["trace_ids"].as_array().unwrap().len(), 3);
    let now = k.clock().now_ms().0;
    drop(first);

    let reopened = E::open(path, now + 2, SEED + 101, MODEL, json!({}));
    let k = reopened.kernel();
    let after = latest_unfinalized(k, SESSION);
    assert_eq!(before, after);
    let replaced = attempt(&reopened, SESSION, 2);
    let done = finalize(k, SESSION, "shared", "retryCursorGuard");
    assert_eq!(
        done["receipt"]["evaluated_trace_ids"],
        json!([replaced.trace_id])
    );
    let retried = attempt(&reopened, SESSION, 3);
    let other = attempt(&reopened, "peer", 4);
    let peer_done = finalize(k, "peer", "shared", "unrelated");
    let isolated = latest_unfinalized(k, SESSION);
    assert_eq!(isolated["trace_ids"], json!([retried.trace_id]));
    assert_eq!(isolated["cursor"]["offset"], 3);
    assert_eq!(isolated["finalized"], false);
    let traces = dump_traces(k);
    assert_eq!(traces.as_array().unwrap().len(), 7); // save + four Gate calls + search + slice
    names.section(json!({
        "opened": opened.record,
        "mcp_search": search,
        "mcp_slice": slice,
        "before": before,
        "after": after,
        "replacement": replaced.record,
        "finalized": done,
        "reopened": retried.record,
        "peer": other.record,
        "peer_finalized": peer_done,
        "isolated": isolated,
        "traces": traces
    }))
}

pub(super) fn citations(entry: &dyn CodingEntry) -> Value {
    let k = entry.kernel();
    ensure_scope(k, REPO, None);
    let mut names = Names::default();
    seed(
        k,
        &mut names,
        item("cited", "walFlushGuard", "Flush at commit."),
    );
    seed(
        k,
        &mut names,
        item("uncited", "rotateCipherKey", "Rotate each month."),
    );
    let older = run_turn(entry, &turn("older", "rotateCipherKey"));
    let newer = run_turn(entry, &turn("newer", "walFlushGuard"));
    let search = mid_turn(k, "rotateCipherKey");
    let before = latest_unfinalized(k, SESSION);
    let stop = |id: Option<&str>, text: &str, model: &str| {
        tick(k);
        json!(
            k.finalize_turn(FinalizeTurnRequest {
                session_id: SessionId::parse(SESSION).unwrap(),
                turn_id: id.map(str::to_owned),
                assistant_text: text.to_owned(),
                observed_model: Some(model.to_owned()),
            })
            .unwrap()
        )
    };
    let latest = stop(None, names.raw("cited"), "model-a");
    assert_eq!(latest["turn_id"], "newer");
    assert_eq!(latest["model_updated_count"], 2);
    assert_eq!(latest["outcomes"][0]["cited"], true);
    assert_eq!(latest["outcomes"][1]["cited"], false);
    let repeated = stop(Some("newer"), names.raw("uncited"), "model-b");
    let remaining = latest_unfinalized(k, SESSION);
    let blank = stop(None, " \n\t", "model-b");
    assert_eq!(blank["turn_id"], "older");
    assert!(blank["cited"].is_null());
    names.section(json!({
        "older": older.record,
        "newer": newer.record,
        "mcp_search": search,
        "before": before,
        "latest": latest,
        "repeated": repeated,
        "remaining": remaining,
        "blank": blank,
        "after": latest_unfinalized(k, SESSION),
        "traces": dump_traces(k)
    }))
}
