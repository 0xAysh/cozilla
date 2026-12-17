#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::disallowed_methods
)]

//! PV2-A Step 1: `ScoringProfile` and `EchoMarker` configuration seams on `KernelConfig` (`PRV-07`).

use std::collections::BTreeMap;

use cz_core::{
    AuthorId, ChannelName, EchoMarker, EnsureScopeRequest, EpochMs, GatePolicy, HitSource,
    HumanApproval, IngestRequest, Kernel, KernelConfig, KernelError, RequestContext,
    SaveItemRequest, ScopeChainRequest, ScopeId, ScoringProfile, SearchRequest, SessionId,
};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::json;
use tempfile::TempDir;

type TestKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;

fn open_with(mutate: impl FnOnce(&mut KernelConfig)) -> Result<(TempDir, TestKernel), KernelError> {
    let dir = TempDir::new().unwrap();
    let mut config = KernelConfig::for_db(dir.path().join("store.db"));
    mutate(&mut config);
    let kernel = Kernel::open(
        config,
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::default(),
    )?;
    Ok((dir, kernel))
}

fn open_ok(mutate: impl FnOnce(&mut KernelConfig)) -> (TempDir, TestKernel) {
    open_with(mutate).unwrap()
}

fn ctx(scope: &str) -> RequestContext {
    RequestContext::new(
        Some(SessionId::parse("sess_cfg").unwrap()),
        AuthorId::parse("alice:human").unwrap(),
        ChannelName::parse("claude-code").unwrap(),
        ScopeChainRequest::single(ScopeId::parse(scope).unwrap()),
        None,
    )
}

fn approval() -> HumanApproval {
    HumanApproval::from_explicit_human(AuthorId::parse("alice:human").unwrap(), "cfg-test").unwrap()
}

fn ensure_scope(kernel: &TestKernel, scope: &str) -> ScopeId {
    let id = ScopeId::parse(scope).unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: id.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    id
}

fn save(kernel: &TestKernel, scope: &ScopeId, kind: &str, title: &str, body: &str, tags: &str) {
    kernel.clock().advance_ms(2);
    kernel
        .save_item(SaveItemRequest {
            ctx: ctx(scope.as_str()),
            scope: scope.clone(),
            kind: kind.to_owned(),
            title: title.to_owned(),
            body: body.to_owned(),
            tags: tags.to_owned(),
            pinned: false,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta: json!({}),
            approval: Some(approval()),
        })
        .unwrap();
}

fn ingest(kernel: &TestKernel, scope: &ScopeId, kind: &str, title: &str, body: &str) {
    kernel.clock().advance_ms(2);
    let sid = SessionId::parse("sess_cfg").unwrap();
    kernel
        .ingest(vec![IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("claude-code").unwrap(),
            event_time: EpochMs(1_765_000_000_000),
            author: AuthorId::parse("alice:claude").unwrap(),
            session_id: Some(sid.clone()),
            bound_session_id: Some(sid),
            external_ref: None,
            entities: String::new(),
            title: title.to_owned(),
            body: body.to_owned(),
            raw: String::new(),
            kind: kind.to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap();
}

fn search(
    kernel: &TestKernel,
    scope: &ScopeId,
    query: &str,
    limit: usize,
) -> Vec<cz_core::SearchHit> {
    kernel
        .search(SearchRequest {
            ctx: ctx(scope.as_str()),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            query: query.to_owned(),
            kind: None,
            limit,
            include_events: true,
            include_items: true,
            verify_anchors: false,
            compact: true,
        })
        .unwrap()
        .hits
}

/// Seed one Item and one Event of each probed `kind`, all matching `kbonusprobe`, and return the
/// `kind_bonus` the scorer assigned to each `(source, kind)`.
fn kind_bonuses(kernel: &TestKernel) -> BTreeMap<String, f64> {
    let scope = ensure_scope(kernel, "repo:bonus");
    for (kind, tag) in [
        ("fact", "alpha"),
        ("anti_pattern", "beta"),
        ("rule", "gamma"),
    ] {
        save(
            kernel,
            &scope,
            kind,
            &format!("kbonusprobe item {tag}"),
            "probe body",
            "kbonusprobe",
        );
    }
    for kind in ["note", "file_change", "contract", "outcome"] {
        ingest(
            kernel,
            &scope,
            kind,
            &format!("kbonusprobe event {kind}"),
            "probe body",
        );
    }
    search(kernel, &scope, "kbonusprobe", 25)
        .into_iter()
        .map(|h| (format!("{:?}/{}", h.source, h.kind), h.kind_bonus))
        .collect()
}

fn bonus(map: &BTreeMap<String, f64>, source: HitSource, kind: &str) -> f64 {
    *map.get(&format!("{source:?}/{kind}"))
        .unwrap_or_else(|| panic!("missing {source:?} {kind} hit: {map:?}"))
}

#[test]
fn scoring_profile_default_is_neutral_and_for_db_keeps_current_coding_values() {
    let neutral = ScoringProfile::default();
    assert_eq!(neutral.item_base_bonus, 0.0);
    assert_eq!(neutral.event_base_bonus, 0.0);
    assert!(neutral.item_kind_bonuses.is_empty());
    assert!(neutral.event_kind_bonuses.is_empty());
    assert_eq!(neutral.mmr_lambda, 0.70);
    neutral.validate().unwrap();

    // During PV2-A Step 1 `for_db` keeps the behavior of the previously hard-coded constants.
    let config = KernelConfig::for_db("unused.db");
    let profile = &config.scoring_profile;
    assert_eq!(profile.item_base_bonus, 0.10);
    assert_eq!(profile.event_base_bonus, 0.0);
    assert_eq!(profile.mmr_lambda, config.gate_policy.mmr_lambda);
    assert_eq!(
        profile.item_kind_bonuses,
        BTreeMap::from([
            ("anti_pattern".to_owned(), 0.08),
            ("rule".to_owned(), 0.08),
            ("warning".to_owned(), 0.08),
        ])
    );
    assert_eq!(
        profile.event_kind_bonuses,
        BTreeMap::from([
            ("contract".to_owned(), 0.04),
            ("file_change".to_owned(), 0.04),
            ("outcome".to_owned(), 0.04),
        ])
    );
    profile.validate().unwrap();
    assert_eq!(config.echo_markers.len(), 6);
}

#[test]
fn scoring_profile_validation_rejects_non_finite_negative_and_out_of_range_values() {
    let invalid = |mutate: fn(&mut ScoringProfile)| {
        let mut profile = ScoringProfile::default();
        mutate(&mut profile);
        let err = profile.validate().unwrap_err();
        assert!(matches!(err, KernelError::InvalidInput(_)), "{err:?}");
    };

    invalid(|p| p.item_base_bonus = f64::NAN);
    invalid(|p| p.item_base_bonus = f64::INFINITY);
    invalid(|p| p.item_base_bonus = -0.01);
    invalid(|p| p.event_base_bonus = f64::NEG_INFINITY);
    invalid(|p| p.event_base_bonus = -1.0);
    invalid(|p| {
        p.item_kind_bonuses.insert("rule".to_owned(), f64::NAN);
    });
    invalid(|p| {
        p.item_kind_bonuses.insert("rule".to_owned(), -0.5);
    });
    invalid(|p| {
        p.event_kind_bonuses
            .insert("outcome".to_owned(), f64::INFINITY);
    });
    invalid(|p| {
        p.event_kind_bonuses.insert("outcome".to_owned(), -0.04);
    });
    invalid(|p| {
        p.item_kind_bonuses.insert(String::new(), 0.1);
    });
    invalid(|p| {
        p.event_kind_bonuses.insert("bad\nkind".to_owned(), 0.1);
    });
    // Individually finite bonuses must not sum to infinity: each bonus is capped at 10.0.
    invalid(|p| {
        p.item_base_bonus = f64::MAX;
        p.item_kind_bonuses.insert("rule".to_owned(), f64::MAX);
    });
    invalid(|p| p.event_base_bonus = f64::MAX);
    invalid(|p| p.item_base_bonus = 10.01);
    invalid(|p| {
        p.event_kind_bonuses.insert("outcome".to_owned(), 10.01);
    });
    invalid(|p| p.mmr_lambda = f64::NAN);
    invalid(|p| p.mmr_lambda = -0.01);
    invalid(|p| p.mmr_lambda = 1.01);

    let mut at_cap = ScoringProfile {
        item_base_bonus: 10.0,
        event_base_bonus: 10.0,
        ..ScoringProfile::default()
    };
    at_cap.item_kind_bonuses.insert("rule".to_owned(), 10.0);
    at_cap.validate().unwrap();
    assert!((at_cap.item_base_bonus + at_cap.item_kind_bonuses["rule"]).is_finite());

    for lambda in [0.0, 1.0] {
        ScoringProfile {
            mmr_lambda: lambda,
            ..ScoringProfile::default()
        }
        .validate()
        .unwrap();
    }
}

#[test]
fn kernel_open_rejects_invalid_scoring_profile_and_echo_markers() {
    fn assert_invalid(result: Result<(TempDir, TestKernel), KernelError>) {
        match result {
            Err(KernelError::InvalidInput(_)) => {}
            Err(other) => panic!("expected InvalidInput, got {other:?}"),
            Ok(_) => panic!("expected Kernel::open to fail"),
        }
    }

    assert_invalid(open_with(|c| c.scoring_profile.item_base_bonus = f64::NAN));
    assert_invalid(open_with(|c| c.scoring_profile.event_base_bonus = -0.1));
    assert_invalid(open_with(|c| {
        c.scoring_profile
            .item_kind_bonuses
            .insert("fact".to_owned(), f64::INFINITY);
    }));
    assert_invalid(open_with(|c| c.scoring_profile.mmr_lambda = 1.5));

    assert_invalid(open_with(|c| {
        c.echo_markers = vec![
            EchoMarker::XmlTag {
                tag: "scratch-pad".to_owned()
            };
            33
        ];
    }));
    assert_invalid(open_with(|c| {
        c.echo_markers = vec![EchoMarker::XmlTag {
            tag: "bad tag".to_owned(),
        }];
    }));
    assert_invalid(open_with(|c| {
        c.echo_markers = vec![EchoMarker::HtmlCommentBlock {
            label: "   ".to_owned(),
        }];
    }));
    assert_invalid(open_with(|c| {
        c.echo_markers = vec![EchoMarker::HtmlCommentSingle {
            label: "a.*b".to_owned(),
        }];
    }));

    // Exactly 32 valid markers and a boundary profile are accepted.
    open_ok(|c| {
        c.echo_markers = vec![EchoMarker::xml_tag("scratch-pad").unwrap(); 32];
        c.scoring_profile.mmr_lambda = 0.0;
    });
}

#[test]
fn search_kind_bonus_follows_the_configured_scoring_profile() {
    // Current coding defaults keep the historical constants bit-for-bit.
    let (_dir, kernel) = open_ok(|_| {});
    let coding = kind_bonuses(&kernel);
    assert_eq!(bonus(&coding, HitSource::Item, "fact"), 0.10 + 0.0);
    assert_eq!(bonus(&coding, HitSource::Item, "anti_pattern"), 0.10 + 0.08);
    assert_eq!(bonus(&coding, HitSource::Item, "rule"), 0.10 + 0.08);
    assert_eq!(bonus(&coding, HitSource::Event, "note"), 0.0);
    assert_eq!(bonus(&coding, HitSource::Event, "file_change"), 0.0 + 0.04);
    assert_eq!(bonus(&coding, HitSource::Event, "contract"), 0.04);
    assert_eq!(bonus(&coding, HitSource::Event, "outcome"), 0.04);

    // The neutral default scores every kind identically.
    let (_dir, kernel) = open_ok(|c| c.scoring_profile = ScoringProfile::default());
    let neutral = kind_bonuses(&kernel);
    assert!(neutral.values().all(|b| *b == 0.0), "{neutral:?}");
    assert_eq!(neutral.len(), 7);

    // Custom bonuses are `base + per-kind` for the matching source only.
    let (_dir, kernel) = open_ok(|c| {
        c.scoring_profile = ScoringProfile {
            item_base_bonus: 0.05,
            item_kind_bonuses: BTreeMap::from([
                ("fact".to_owned(), 0.20),
                // Event-only kind listed under Items must not leak into Events.
                ("note".to_owned(), 0.90),
            ]),
            event_base_bonus: 0.01,
            event_kind_bonuses: BTreeMap::from([
                ("note".to_owned(), 0.30),
                // Item-only kind listed under Events must not leak into Items.
                ("anti_pattern".to_owned(), 0.90),
            ]),
            mmr_lambda: 0.70,
        };
    });
    let custom = kind_bonuses(&kernel);
    assert_eq!(bonus(&custom, HitSource::Item, "fact"), 0.05 + 0.20);
    assert_eq!(bonus(&custom, HitSource::Item, "anti_pattern"), 0.05 + 0.0);
    assert_eq!(bonus(&custom, HitSource::Item, "rule"), 0.05 + 0.0);
    assert_eq!(bonus(&custom, HitSource::Event, "note"), 0.01 + 0.30);
    assert_eq!(bonus(&custom, HitSource::Event, "file_change"), 0.01 + 0.0);
    assert_eq!(bonus(&custom, HitSource::Event, "outcome"), 0.01 + 0.0);
}

/// Item `A` is the best hit, `B` a near-duplicate of `A`, and `C` a lower-scoring but unrelated item.
fn seed_mmr_fixture(kernel: &TestKernel) -> ScopeId {
    let scope = ensure_scope(kernel, "repo:mmr");
    save(
        kernel,
        &scope,
        "fact",
        "cache layer invalidation strategy",
        "cache layer invalidation strategy details",
        "mmrpivot",
    );
    save(
        kernel,
        &scope,
        "fact",
        "mmrpivot cache layer invalidation strategy",
        "cache layer invalidation strategy details",
        "",
    );
    save(
        kernel,
        &scope,
        "fact",
        "gardening schedule",
        "tomato fertilizer schedule mmrpivot",
        "",
    );
    scope
}

#[test]
fn search_mmr_lambda_comes_from_the_scoring_profile_not_the_gate_policy() {
    let order = |scoring_lambda: f64, gate_lambda: f64| -> Vec<String> {
        let (_dir, kernel) = open_ok(|c| {
            c.scoring_profile.mmr_lambda = scoring_lambda;
            c.gate_policy = GatePolicy {
                mmr_lambda: gate_lambda,
                ..GatePolicy::default()
            };
        });
        let scope = seed_mmr_fixture(&kernel);
        search(&kernel, &scope, "mmrpivot", 3)
            .into_iter()
            .map(|h| h.title)
            .collect()
    };

    let relevance_only = order(1.0, 0.0);
    let diversity_only = order(0.0, 1.0);
    assert_eq!(relevance_only.len(), 3);
    assert_eq!(diversity_only.len(), 3);
    assert_eq!(
        relevance_only[0], diversity_only[0],
        "first pick is the top hit either way"
    );
    assert_ne!(
        relevance_only[1], diversity_only[1],
        "pure relevance picks the near-duplicate second, pure diversity picks the unrelated item"
    );
    assert_eq!(diversity_only[1], "gardening schedule");
}

#[test]
fn custom_echo_markers_strip_ingest_and_save_item_text_and_default_markers_are_replaceable() {
    let custom_body = "keep <scratch-pad x>drop1</SCRATCH-PAD> mid <mem-recall>legacy</mem-recall> \
         <!-- NOTES BLOCK a --> drop2 <!-- /NOTES BLOCK --> tail <!-- NOTE x --> end echoprobe";

    // Replace the default markers with a custom set covering all three variants.
    let (_dir, kernel) = open_ok(|c| {
        c.echo_markers = vec![
            EchoMarker::xml_tag("scratch-pad").unwrap(),
            EchoMarker::html_comment_block("NOTES BLOCK").unwrap(),
            EchoMarker::html_comment_single("NOTE").unwrap(),
        ];
    });
    let scope = ensure_scope(&kernel, "repo:echo");
    ingest(&kernel, &scope, "note", "event title", custom_body);
    save(
        &kernel,
        &scope,
        "fact",
        "item title",
        custom_body,
        "echoprobe",
    );
    let hits = search(&kernel, &scope, "echoprobe", 5);
    assert_eq!(hits.len(), 2, "{hits:?}");
    for hit in &hits {
        // Only the configured markers are stripped; the formerly hard-coded `<mem-recall>` stays.
        assert_eq!(
            hit.body, "keep mid <mem-recall>legacy</mem-recall> tail end echoprobe",
            "{hit:?}"
        );
    }

    // The default (current coding) markers strip `<mem-recall>` but leave the custom wrapper alone.
    let (_dir, kernel) = open_ok(|_| {});
    let scope = ensure_scope(&kernel, "repo:echo");
    ingest(&kernel, &scope, "note", "event title", custom_body);
    save(
        &kernel,
        &scope,
        "fact",
        "item title",
        custom_body,
        "echoprobe",
    );
    for hit in search(&kernel, &scope, "echoprobe", 5) {
        assert!(!hit.body.contains("legacy"), "{hit:?}");
        assert!(
            hit.body.contains("<scratch-pad x>drop1</SCRATCH-PAD>"),
            "{hit:?}"
        );
    }

    // An empty marker list strips nothing at all.
    let (_dir, kernel) = open_ok(|c| c.echo_markers = Vec::new());
    let scope = ensure_scope(&kernel, "repo:echo");
    ingest(&kernel, &scope, "note", "event title", custom_body);
    save(
        &kernel,
        &scope,
        "fact",
        "item title",
        custom_body,
        "echoprobe",
    );
    for hit in search(&kernel, &scope, "echoprobe", 5) {
        assert!(
            hit.body.contains("<mem-recall>legacy</mem-recall>"),
            "{hit:?}"
        );
        assert!(
            hit.body.contains("<scratch-pad x>drop1</SCRATCH-PAD>"),
            "{hit:?}"
        );
    }

    // Echo-only events are still skipped entirely when their only content is a configured block.
    let (_dir, kernel) = open_ok(|c| {
        c.echo_markers = vec![EchoMarker::xml_tag("scratch-pad").unwrap()];
    });
    let scope = ensure_scope(&kernel, "repo:echo");
    let receipt = kernel
        .ingest(vec![IngestRequest {
            scope,
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("claude-code").unwrap(),
            event_time: EpochMs(1_765_000_000_000),
            author: AuthorId::parse("alice:claude").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: String::new(),
            title: "<scratch-pad>only echo</scratch-pad>".to_owned(),
            body: String::new(),
            raw: String::new(),
            kind: "note".to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap()
        .pop()
        .unwrap();
    assert!(receipt.skipped_echo_only);
    assert!(receipt.event_id.is_none());
}

/// A marker whose last character is not alphanumeric would never match its own closing `\b` and
/// silently leave the echoed block in place, so it is rejected at construction.
#[test]
fn echo_markers_reject_trailing_non_alphanumeric_tags_and_labels() {
    for bad in ["tag-", "tag_", "a-b-", "scratch_"] {
        assert!(EchoMarker::xml_tag(bad).is_err(), "{bad}");
        assert!(
            EchoMarker::XmlTag {
                tag: bad.to_owned()
            }
            .validate()
            .is_err(),
            "{bad}"
        );
    }
    for bad in ["note-", "note ", "note_", "A B-"] {
        assert!(EchoMarker::html_comment_block(bad).is_err(), "{bad:?}");
        assert!(EchoMarker::html_comment_single(bad).is_err(), "{bad:?}");
    }
    for good in ["t", "tag-1", "scratch-pad", "a_b"] {
        EchoMarker::xml_tag(good).unwrap();
    }
    for good in ["note", "MEM L0 TOC", "a-b c"] {
        EchoMarker::html_comment_block(good).unwrap();
        EchoMarker::html_comment_single(good).unwrap();
    }
}
