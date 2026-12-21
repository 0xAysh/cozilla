#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

#[test]
fn bucket_count_matches_leading_power_of_ten() {
    let cases = [
        (0, "0"),
        (1, "1+"),
        (9, "1+"),
        (10, "10+"),
        (999, "100+"),
        (1_000, "1k+"),
        (99_999, "10k+"),
        (100_000, "100k+"),
        (1_000_000, "1m+"),
    ];
    for (n, want) in cases {
        assert_eq!(bucket_count(n), want, "n = {n}");
    }
}

#[test]
fn scope_label_is_bounded() {
    let short = vec![(ScopeId::parse("ws:a").unwrap(), 0)];
    assert_eq!(format_bounded_scope_label(&short), "ws:a");
    let long: Vec<(ScopeId, usize)> = (0..12)
        .map(|i| {
            let id = ScopeId::parse(format!("repo:very-long-scope-name-{i:02}")).unwrap();
            (id, i)
        })
        .collect();
    assert_eq!(
        format_bounded_scope_label(&long),
        "repo:very-long-scope-name-00 (+11 scopes)"
    );
}

// ------------------------------------------------------------------------------------------
// `compile_zone1` commit retry loop through the real Kernel (`CON-06`, `RT-36`).
// ------------------------------------------------------------------------------------------

use cz_core::{
    AuthorId, ChannelName, EnsureScopeRequest, ForgetMode, HumanApproval, SaveItemRequest,
    SessionId, TombstoneTarget,
};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::json;
use tempfile::TempDir;

use crate::policy::coding_kernel_config;

type SimKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;

const SCOPE: &str = "ws:zone";
const SESSION: &str = "sess_zone";

fn open_kernel() -> (TempDir, SimKernel) {
    let dir = TempDir::new().unwrap();
    let kernel = Kernel::open(
        coding_kernel_config(dir.path().join("store.db")),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::new(0x20_4E_01),
    )
    .unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: ScopeId::parse(SCOPE).unwrap(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    (dir, kernel)
}

fn chain() -> ScopeChainRequest {
    ScopeChainRequest::single(ScopeId::parse(SCOPE).unwrap())
}

fn ctx(session: Option<&str>) -> RequestContext {
    RequestContext::new(
        session.map(|s| SessionId::parse(s).unwrap()),
        AuthorId::parse("alice:human").unwrap(),
        ChannelName::parse("cli").unwrap(),
        chain(),
        None,
    )
}

fn approval() -> HumanApproval {
    HumanApproval::from_explicit_human(AuthorId::parse("alice:human").unwrap(), "zones").unwrap()
}

fn save_pin(kernel: &SimKernel, title: &str) -> ItemId {
    kernel.clock().advance_ms(2);
    kernel
        .save_item(SaveItemRequest {
            ctx: ctx(Some("sess_seed")),
            scope: ScopeId::parse(SCOPE).unwrap(),
            kind: "rule".to_owned(),
            title: title.to_owned(),
            body: format!("{title} body."),
            tags: String::new(),
            pinned: true,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta: json!({}),
            approval: Some(approval()),
            valid_from: None,
            valid_to: None,
        })
        .unwrap()
        .item
        .id
}

fn zone_req(session: Option<&str>) -> Zone1Request {
    Zone1Request {
        ctx: ctx(session),
        scope_chain: chain(),
        force_cold_refresh: false,
    }
}

fn hide(kernel: &SimKernel, pin: &ItemId) {
    kernel
        .forget(
            TombstoneTarget::Item(pin.clone()),
            ForgetMode::Hide,
            "race",
            approval(),
        )
        .unwrap();
}

/// Persisted warm Zone 1 `(hash, pinned ids)` for the test Session, if any.
fn warm(kernel: &SimKernel) -> Option<(Sha256Hex, Vec<ItemId>)> {
    kernel
        .inspect_zone1_state(&ctx(Some(SESSION)), &chain())
        .unwrap()
        .warm
        .map(|w| (w.zone1_hash, w.pinned_ids))
}

#[test]
fn compile_zone1_conflict_then_success_replans_without_the_vanished_pin() {
    let (_dir, kernel) = open_kernel();
    let pin_a = save_pin(&kernel, "Pinned rule alpha");
    let pin_b = save_pin(&kernel, "Pinned rule beta");
    let mut attempts = Vec::new();
    let packet = compile_zone1_with_hooks(
        &kernel,
        &GatePolicy::default(),
        zone_req(Some(SESSION)),
        |attempt, req| {
            attempts.push(attempt);
            if attempt == 0 {
                assert!(req.update.pinned_ids.contains(&pin_a));
                hide(&kernel, &pin_a);
            } else {
                assert_eq!(req.update.pinned_ids, vec![pin_b.clone()]);
            }
            None
        },
    )
    .unwrap();

    assert_eq!(attempts, vec![0, 1], "one conflict then a clean commit");
    assert!(packet.recompiled);
    assert_eq!(packet.pinned_ids, vec![pin_b.clone()]);
    assert!(!packet.toc_markdown.contains(pin_a.as_str()));
    assert!(packet.toc_markdown.contains(pin_b.as_str()));
    let (hash, pins) = warm(&kernel).expect("the re-planned Zone 1 is persisted");
    assert_eq!(hash, packet.zone1_hash);
    assert_eq!(pins, vec![pin_b]);
}

#[test]
fn compile_zone1_retry_exhaustion_returns_conflict_and_persists_nothing() {
    let (_dir, kernel) = open_kernel();
    save_pin(&kernel, "Pinned rule alpha");
    let mut attempts = Vec::new();
    let err = compile_zone1_with_hooks(
        &kernel,
        &GatePolicy::default(),
        zone_req(Some(SESSION)),
        |attempt, _| {
            attempts.push(attempt);
            Some(KernelError::Conflict("injected".to_owned()))
        },
    )
    .unwrap_err();

    assert!(matches!(err, KernelError::Conflict(_)), "{err:?}");
    assert_eq!(attempts, vec![0, 1, 2, 3], "at most 3 retries");
    assert_eq!(warm(&kernel), None, "nothing persisted");
}

#[test]
fn compile_zone1_busy_returns_the_unpersisted_packet_and_other_errors_propagate() {
    let policy = GatePolicy::default();

    let (_dir_a, committed_kernel) = open_kernel();
    save_pin(&committed_kernel, "Pinned rule alpha");
    let committed = compile_zone1(&committed_kernel, &policy, zone_req(Some(SESSION))).unwrap();
    assert!(warm(&committed_kernel).is_some());

    let (_dir_b, busy_kernel) = open_kernel();
    save_pin(&busy_kernel, "Pinned rule alpha");
    let mut attempts = Vec::new();
    let busy = compile_zone1_with_hooks(
        &busy_kernel,
        &policy,
        zone_req(Some(SESSION)),
        |attempt, _| {
            attempts.push(attempt);
            Some(KernelError::Busy("injected".to_owned()))
        },
    )
    .unwrap();
    assert_eq!(attempts, vec![0], "Busy is not retried");
    assert_eq!(busy, committed, "v3 fallback returns the same packet");
    assert_eq!(warm(&busy_kernel), None, "Busy persists nothing");

    let (_dir_c, other_kernel) = open_kernel();
    save_pin(&other_kernel, "Pinned rule alpha");
    let err = compile_zone1_with_hooks(&other_kernel, &policy, zone_req(Some(SESSION)), |_, _| {
        Some(KernelError::Storage("injected".to_owned()))
    })
    .unwrap_err();
    assert!(matches!(err, KernelError::Storage(_)), "{err:?}");
    assert_eq!(warm(&other_kernel), None);
}

#[test]
fn compile_zone1_without_a_session_never_reaches_commit() {
    let (_dir, kernel) = open_kernel();
    save_pin(&kernel, "Pinned rule alpha");
    let packet =
        compile_zone1_with_hooks(&kernel, &GatePolicy::default(), zone_req(None), |_, _| {
            Some(KernelError::Conflict("must not be called".to_owned()))
        })
        .unwrap();
    assert!(packet.recompiled);
    assert_eq!(packet.pinned_ids.len(), 1);
}
