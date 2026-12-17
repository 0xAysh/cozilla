//! ZON-01. The tie at positions 500 and 501 crosses the scoped read page limit.
use super::*;

pub(super) fn overflow(entry: &dyn CodingEntry) -> Value {
    let k = entry.kernel();
    let mut parent = None;
    for i in 0..12 {
        let scope = format!("org:{i:02}/business/payments/system/authorization/long-ancestor");
        ensure_scope(k, &scope, parent.as_deref());
        parent = Some(scope);
    }
    ensure_scope(k, REPO, parent.as_deref());
    let mut names = Names::default();
    for i in 0..504 {
        let name = format!("pin{i:03}");
        let body = if i % 3 == 0 {
            String::new()
        } else {
            "mandatory verification ".repeat(12)
        };
        let mut spec = item(&name, &name, &body).pinned();
        if i == 0 {
            spec.tags = "payments verification auditing".to_owned();
        }
        spec.approved = i != 3;
        seed(k, &mut names, spec);
        if i == 4 {
            // Only updated_at ties. The two Item ULIDs were minted on distinct ticks.
            let approved = k
                .approve_item(&names.item("pin003"), true, approval())
                .unwrap();
            assert_eq!(approved.updated_at, k.clock().now_ms());
        }
    }
    let cite = |name: &str| {
        let search = search_json(k, human_ctx(None, CHAIN), CHAIN, name, None, 1);
        let trace_id = TraceId::parse(search["response"]["trace_id"].as_str().unwrap()).unwrap();
        let created = k.clock().now_ms().0;
        tick(k);
        let outcome = k.record_turn_outcome(&trace_id, names.raw(name)).unwrap();
        assert!(outcome.cited);
        (created, json!(outcome))
    };
    let (outside, expired) = cite("pin000");
    let (cutoff, included) = cite("pin001");
    let now = cutoff + 30 * 86_400_000;
    k.clock().set_now_ms(now);
    let packet = entry.compile_zone1(human_ctx(Some(SESSION), CHAIN), CHAIN.req(), false);
    let warning = &packet["overflow_warning"];
    let pins = packet["pinned_ids"].as_array().unwrap();
    let omitted = warning["omitted_pinned_ids"].as_array().unwrap();
    assert_eq!(pins.len() + omitted.len(), 504);
    assert_eq!(
        warning["suggested_unpin_ids"],
        json!(["pin000", "pin002", "pin003", "pin004", "pin005"].map(|n| names.raw(n)))
    );
    assert_eq!(omitted[omitted.len() - 5], names.raw("pin003"));
    assert_eq!(omitted[omitted.len() - 4], names.raw("pin004"));
    assert!(
        pins.last().unwrap().as_str().unwrap() < omitted[0].as_str().unwrap(),
        "a short Pin must fit after a longer one is skipped"
    );
    let toc = packet["toc_markdown"].as_str().unwrap();
    assert!(toc.contains("(+12 scopes)"));
    assert_eq!(toc.len().div_ceil(4), 800);
    assert!(toc.lines().filter(|s| s.starts_with("- org:")).count() < 12);
    names.section(json!({
        "expired": expired,
        "expired_age_ms": now-outside,
        "included": included,
        "included_age_ms": now-cutoff,
        "packet": packet
    }))
}
