#![allow(clippy::unwrap_used, clippy::disallowed_methods, clippy::panic)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use cz_core::{
    AuthorId, ChannelName, EpochMs, ForgetMode, IngestRequest, KernelConfig, SaveItemRequest,
    ScopeId, SessionId, TombstoneTarget,
};
use cz_embed::{
    DEFAULT_QUERY_BUDGET, DegradeReason, EmbedError, Embedder, HASH_MODEL_ID, HashEmbedder,
    QueryOutcome, VectorIndex,
};
use cz_testkit::kernel_fixtures::{
    approval, chain, ctx, ensure_scope, item_request, temp_sim_kernel,
};

fn event(scope: &ScopeId, external_ref: &str) -> IngestRequest {
    IngestRequest {
        scope: scope.clone(),
        parent_scope: None,
        auto_create_scope: false,
        channel: ChannelName::parse("cli").unwrap(),
        event_time: EpochMs(1234),
        author: AuthorId::parse("alice:human").unwrap(),
        session_id: None,
        bound_session_id: None,
        external_ref: Some(external_ref.to_owned()),
        entities: "ledger".to_owned(),
        title: "Retry policy".to_owned(),
        body: "Pool exhaustion under retries".to_owned(),
        raw: "Raw sentinel must stay in the Kernel".to_owned(),
        kind: "turn".to_owned(),
        root_id: None,
        meta: serde_json::json!({}),
    }
}

#[test]
fn synced_events_and_items_are_retrievable() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    let event = kernel
        .ingest(vec![event(&scope, "test:retry")])
        .unwrap()
        .remove(0);
    let context = ctx(Some("session:ledger"), chain(scope.as_str(), &[]));
    let item = kernel
        .save_item(item_request(&context, scope.as_str(), "Retry cap"))
        .unwrap()
        .item;
    let mut index = VectorIndex::open(dir.path().join("vectors.db")).unwrap();
    let embedder = HashEmbedder::default();

    let report = index.sync(&kernel, &embedder, 500).unwrap();
    assert_eq!(report.last_seq, 2);
    assert_eq!(index.status().vector_count, 2);
    let result = index.query(
        &kernel,
        Arc::new(HashEmbedder::default()),
        "Retry cap",
        &[scope],
        2,
        Duration::from_millis(12),
    );
    let QueryOutcome::Candidates(neighbors) = result else {
        panic!("expected neighbors, got {result:?}");
    };
    assert_eq!(neighbors[0].id, item.id.as_str());
    assert_eq!(neighbors[1].id, event.event_id.unwrap().as_str());
}

struct RecordingEmbedder {
    hash: HashEmbedder,
    texts: std::sync::Mutex<Vec<String>>,
}

impl RecordingEmbedder {
    fn new() -> Self {
        Self {
            hash: HashEmbedder::default(),
            texts: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl Embedder for RecordingEmbedder {
    fn model_id(&self) -> &str {
        self.hash.model_id()
    }

    fn dims(&self) -> usize {
        self.hash.dims()
    }

    fn embed(
        &self,
        texts: &[&str],
        deadline: Option<Instant>,
    ) -> Result<Vec<Vec<f32>>, EmbedError> {
        self.texts
            .lock()
            .unwrap()
            .extend(texts.iter().map(|text| (*text).to_owned()));
        self.hash.embed(texts, deadline)
    }
}

#[test]
fn indexes_only_eligible_whole_records_and_resumes_after_reopen() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    let clean = event(&scope, "test:clean");
    let session = SessionId::parse("session:tainted").unwrap();
    kernel
        .mark_session_tainted(&session, &scope, &clean.author, "test")
        .unwrap();
    let tainted = IngestRequest {
        session_id: Some(session.clone()),
        bound_session_id: Some(session),
        ..event(&scope, "test:tainted")
    };
    kernel.ingest(vec![clean, tainted]).unwrap();

    let context = ctx(Some("session:ledger"), chain(scope.as_str(), &[]));
    let item = item_request(&context, scope.as_str(), "Retry cap");
    kernel.save_item(item.clone()).unwrap();
    kernel
        .save_item(SaveItemRequest {
            title: "Quarantined sentinel".to_owned(),
            pinned: true,
            approval: None,
            ..item
        })
        .unwrap();
    let path = dir.path().join("vectors.db");
    let embedder = RecordingEmbedder::new();

    let mut index = VectorIndex::open(&path).unwrap();
    assert_eq!(index.sync(&kernel, &embedder, 2).unwrap().last_seq, 2);
    assert_eq!(index.status_with_kernel(&kernel).unwrap().pending, Some(2));
    drop(index);

    let mut index = VectorIndex::open(&path).unwrap();
    let report = index.sync(&kernel, &embedder, 500).unwrap();
    assert_eq!((report.entries, report.last_seq), (2, 4));
    assert_eq!(index.status().vector_count, 2);
    assert_eq!(index.status_with_kernel(&kernel).unwrap().pending, Some(0));
    assert_eq!(
        *embedder.texts.lock().unwrap(),
        [
            "Retry policy\nPool exhaustion under retries\nledger Retry policy Pool exhaustion under retries",
            "Retry cap\nBody for Retry cap\nauth"
        ]
    );
}

#[test]
fn evicts_hidden_purged_quarantined_and_retired_vectors() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    let other = ensure_scope(&kernel, "repo:other", None);
    let mut events = kernel
        .ingest(vec![
            event(&scope, "test:hide"),
            event(&scope, "test:purge"),
        ])
        .unwrap()
        .into_iter();
    let hidden = events.next().unwrap().event_id.unwrap();
    let purged = events.next().unwrap().event_id.unwrap();
    let context = ctx(
        Some("session:ledger"),
        chain(scope.as_str(), &[other.as_str()]),
    );
    let assertions = Some("test:wrong-assertion".to_owned());
    let target = kernel
        .save_item(SaveItemRequest {
            root_id: assertions.clone(),
            ..item_request(&context, scope.as_str(), "Wrong assertion")
        })
        .unwrap()
        .item
        .id;
    let echo = kernel
        .save_item(SaveItemRequest {
            root_id: assertions,
            ..item_request(&context, other.as_str(), "Echo of wrong assertion")
        })
        .unwrap()
        .item
        .id;
    let embedder = RecordingEmbedder::new();
    let mut index = VectorIndex::open(dir.path().join("vectors.db")).unwrap();
    index.sync(&kernel, &embedder, 500).unwrap();
    assert_eq!(index.status().vector_count, 4);

    kernel
        .forget(
            TombstoneTarget::Event(hidden),
            ForgetMode::Hide,
            "hide",
            approval(),
        )
        .unwrap();
    kernel
        .forget(
            TombstoneTarget::Event(purged.clone()),
            ForgetMode::Purge,
            "purge",
            approval(),
        )
        .unwrap();
    kernel.quarantine_item(&target, "wrong assertion").unwrap();
    let report = index.sync(&kernel, &embedder, 500).unwrap();
    assert_eq!(report.deleted, 4);
    // The only remaining vector is the Kernel's payload-free Purge audit Event.
    assert_eq!(report.upserted, 1);
    assert_eq!(embedder.texts.lock().unwrap().len(), 5);
    assert_eq!(index.status().vector_count, 1);
    assert_eq!(
        index.query(
            &kernel,
            Arc::new(HashEmbedder::default()),
            "Wrong assertion",
            &[other],
            32,
            DEFAULT_QUERY_BUDGET
        ),
        QueryOutcome::Degraded(DegradeReason::Empty)
    );
    let result = index.query(
        &kernel,
        Arc::new(HashEmbedder::default()),
        "Retry policy",
        &[scope],
        32,
        DEFAULT_QUERY_BUDGET,
    );
    let QueryOutcome::Candidates(neighbors) = result else {
        panic!("expected the Purge audit Event, got {result:?}");
    };
    assert_eq!(neighbors.len(), 1);
    for id in [purged.as_str(), target.as_str(), echo.as_str()] {
        assert_ne!(neighbors[0].id, id);
    }
}

#[test]
fn refuses_a_new_model_until_rebuild() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    kernel.ingest(vec![event(&scope, "test:rebuild")]).unwrap();
    let mut index = VectorIndex::open(dir.path().join("vectors.db")).unwrap();
    index.sync(&kernel, &HashEmbedder::default(), 500).unwrap();

    let replacement = HashEmbedder::with_model_id(HASH_MODEL_ID.to_owned(), 64).unwrap();
    assert!(matches!(
        index.sync(&kernel, &replacement, 500),
        Err(EmbedError::ModelMismatch)
    ));
    assert_eq!(index.status().dims, Some(256));
    assert_eq!(
        index.query(
            &kernel,
            Arc::new(HashEmbedder::with_model_id(HASH_MODEL_ID.to_owned(), 64).unwrap()),
            "Retry",
            std::slice::from_ref(&scope),
            32,
            DEFAULT_QUERY_BUDGET
        ),
        QueryOutcome::Degraded(DegradeReason::Empty)
    );
    assert_eq!(index.rebuild(&kernel, &replacement).unwrap().upserted, 1);
    assert_eq!(index.status().dims, Some(64));
    assert_eq!(index.status().vector_count, 1);
}

enum TestEmbedder {
    Slow,
    Error,
    InvalidSecond,
}

impl Embedder for TestEmbedder {
    fn model_id(&self) -> &str {
        "test-model"
    }

    fn dims(&self) -> usize {
        2
    }

    fn embed(&self, texts: &[&str], _: Option<Instant>) -> Result<Vec<Vec<f32>>, EmbedError> {
        match self {
            Self::Slow => {
                std::thread::sleep(Duration::from_millis(80));
                Ok(vec![vec![1.0, 0.0]; texts.len()])
            }
            Self::Error => Err(EmbedError::Http("backend unavailable".to_owned())),
            Self::InvalidSecond => Ok(vec![vec![1.0, 0.0], vec![f32::NAN, 0.0]]),
        }
    }
}

#[test]
fn invalid_embedding_rolls_back_the_page_and_watermark() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    kernel
        .ingest(vec![event(&scope, "test:one"), event(&scope, "test:two")])
        .unwrap();
    let path = dir.path().join("vectors.db");
    let mut index = VectorIndex::open(&path).unwrap();

    assert!(matches!(
        index.sync(&kernel, &TestEmbedder::InvalidSecond, 500),
        Err(EmbedError::InvalidVector(_))
    ));
    drop(index);
    let mut index = VectorIndex::open(&path).unwrap();
    assert_eq!(index.status().last_seq, 0);
    assert_eq!(index.status().vector_count, 0);
    assert_eq!(
        index
            .sync(&kernel, &HashEmbedder::default(), 500)
            .unwrap()
            .upserted,
        2
    );
}

#[test]
fn query_degrades_on_expired_budget_backend_failure_or_empty_scope() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    let other = ensure_scope(&kernel, "repo:other", None);
    let mut index = VectorIndex::open(dir.path().join("vectors.db")).unwrap();

    assert_eq!(
        index.query(
            &kernel,
            Arc::new(TestEmbedder::Error),
            "Retry",
            std::slice::from_ref(&scope),
            32,
            DEFAULT_QUERY_BUDGET
        ),
        QueryOutcome::Degraded(DegradeReason::Empty)
    );
    kernel.ingest(vec![event(&scope, "test:one")]).unwrap();
    index.sync(&kernel, &TestEmbedder::Slow, 500).unwrap();
    let scopes = std::slice::from_ref(&scope);
    assert_eq!(
        index.query(
            &kernel,
            Arc::new(TestEmbedder::Error),
            "Retry",
            scopes,
            32,
            Duration::ZERO
        ),
        QueryOutcome::Degraded(DegradeReason::Timeout)
    );
    assert_eq!(
        index.query(
            &kernel,
            Arc::new(TestEmbedder::Slow),
            "Retry",
            scopes,
            32,
            DEFAULT_QUERY_BUDGET
        ),
        QueryOutcome::Degraded(DegradeReason::Timeout)
    );
    assert!(
        matches!(index.query(&kernel, Arc::new(TestEmbedder::Error), "Retry", scopes, 32, DEFAULT_QUERY_BUDGET),
        QueryOutcome::Degraded(DegradeReason::Error(message)) if message.contains("backend unavailable"))
    );
    assert_eq!(
        index.query(
            &kernel,
            Arc::new(TestEmbedder::Error),
            "Retry",
            &[other],
            32,
            DEFAULT_QUERY_BUDGET
        ),
        QueryOutcome::Degraded(DegradeReason::Empty)
    );
}

#[cfg(unix)]
#[test]
fn vector_file_is_private_on_create_and_reopen() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let (dir, _kernel) = temp_sim_kernel(KernelConfig::for_db);
    let path = dir.path().join("vectors.db");
    drop(VectorIndex::open(&path).unwrap());
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    drop(VectorIndex::open(&path).unwrap());
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn sync_pages_and_keeps_only_the_last_change_per_id_in_a_page() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    let context = ctx(Some("session:ledger"), chain(scope.as_str(), &[]));
    kernel
        .ingest(
            (0..500)
                .map(|i| event(&scope, &format!("test:bulk:{i}")))
                .collect(),
        )
        .unwrap();
    let item = kernel
        .save_item(item_request(&context, scope.as_str(), "Retry cap"))
        .unwrap()
        .item;
    kernel.quarantine_item(&item.id, "review").unwrap();
    kernel.approve_item(&item.id, false, approval()).unwrap();

    let mut index = VectorIndex::open(dir.path().join("vectors.db")).unwrap();
    let embedder = RecordingEmbedder::new();
    let report = index.sync(&kernel, &embedder, 1_000).unwrap();
    assert_eq!(
        (
            report.entries,
            report.last_seq,
            report.upserted,
            report.deleted
        ),
        (504, 504, 502, 0)
    );
    assert_eq!(index.status().vector_count, 502);
    assert_eq!(
        embedder
            .texts
            .lock()
            .unwrap()
            .iter()
            .filter(|text| text.starts_with("Retry cap\n"))
            .count(),
        1
    );
}

#[test]
fn raw_only_event_does_not_wedge_the_watermark_or_later_deletions() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    let context = ctx(Some("session:ledger"), chain(scope.as_str(), &[]));
    let purged = kernel
        .save_item(item_request(&context, scope.as_str(), "Doomed ledger note"))
        .unwrap()
        .item
        .id;
    let mut index = VectorIndex::open(dir.path().join("vectors.db")).unwrap();
    let embedder = HashEmbedder::default();
    index.sync(&kernel, &embedder, 500).unwrap();
    assert_eq!(index.status().vector_count, 1);

    // CON-07 accepts an Event carrying only `raw`; its whole-record text is blank.
    let blank = kernel
        .ingest(vec![IngestRequest {
            entities: String::new(),
            title: String::new(),
            body: String::new(),
            ..event(&scope, "test:raw-only")
        }])
        .unwrap()
        .remove(0)
        .event_id
        .unwrap();
    let kept = kernel
        .save_item(item_request(&context, scope.as_str(), "Retry cap"))
        .unwrap()
        .item
        .id;
    kernel
        .forget(
            TombstoneTarget::Item(purged.clone()),
            ForgetMode::Purge,
            "purge",
            approval(),
        )
        .unwrap();
    let latest = kernel.read_change_log(0, 500).unwrap().last().unwrap().seq;

    let report = index.sync(&kernel, &embedder, 500).unwrap();
    assert_eq!(report.last_seq, latest);
    assert_eq!(index.status_with_kernel(&kernel).unwrap().pending, Some(0));
    let result = index.query(
        &kernel,
        Arc::new(HashEmbedder::default()),
        "Doomed ledger note Retry cap",
        &[scope],
        32,
        DEFAULT_QUERY_BUDGET,
    );
    let QueryOutcome::Candidates(neighbors) = result else {
        panic!("expected the kept Item, got {result:?}");
    };
    let ids: Vec<_> = neighbors
        .iter()
        .map(|neighbor| neighbor.id.as_str())
        .collect();
    assert!(ids.contains(&kept.as_str()), "{ids:?}");
    assert!(!ids.contains(&purged.as_str()), "{ids:?}");
    assert!(
        !ids.contains(&blank.as_str()),
        "blank text must not be embedded: {ids:?}"
    );
}

/// Returns an all-zero vector for texts containing "zero", fails on blank text, and returns a
/// fixed direction otherwise.
struct ZeroForSomeEmbedder;

impl Embedder for ZeroForSomeEmbedder {
    fn model_id(&self) -> &str {
        "zero-model"
    }

    fn dims(&self) -> usize {
        2
    }

    fn embed(&self, texts: &[&str], _: Option<Instant>) -> Result<Vec<Vec<f32>>, EmbedError> {
        if texts.iter().any(|text| text.trim().is_empty()) {
            return Err(EmbedError::Http(
                "blank text reached the backend".to_owned(),
            ));
        }
        Ok(texts
            .iter()
            .map(|text| {
                if text.contains("zero") {
                    vec![0.0, 0.0]
                } else {
                    vec![1.0, 0.0]
                }
            })
            .collect())
    }
}

#[test]
fn zero_vector_from_a_backend_is_not_embeddable_and_advances() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    let mut events = kernel
        .ingest(vec![
            IngestRequest {
                title: "zero".to_owned(),
                ..event(&scope, "test:zero")
            },
            event(&scope, "test:kept"),
        ])
        .unwrap()
        .into_iter();
    let zero = events.next().unwrap().event_id.unwrap();
    let kept = events.next().unwrap().event_id.unwrap();
    let mut index = VectorIndex::open(dir.path().join("vectors.db")).unwrap();

    let report = index.sync(&kernel, &ZeroForSomeEmbedder, 500).unwrap();
    assert_eq!((report.last_seq, report.upserted), (2, 1));
    let result = index.query(
        &kernel,
        Arc::new(ZeroForSomeEmbedder),
        "Retry",
        std::slice::from_ref(&scope),
        32,
        DEFAULT_QUERY_BUDGET,
    );
    let QueryOutcome::Candidates(neighbors) = result else {
        panic!("expected the kept Event, got {result:?}");
    };
    let ids: Vec<_> = neighbors
        .iter()
        .map(|neighbor| neighbor.id.as_str())
        .collect();
    assert_eq!(ids, [kept.as_str()]);
    assert_ne!(ids[0], zero.as_str());
    // A blank query is not embeddable either, so the backend is never asked.
    assert_eq!(
        index.query(
            &kernel,
            Arc::new(ZeroForSomeEmbedder),
            " \n ",
            std::slice::from_ref(&scope),
            32,
            DEFAULT_QUERY_BUDGET
        ),
        QueryOutcome::Degraded(DegradeReason::Empty)
    );
}

/// Ignores the deadline and sleeps far past any query budget.
struct SleepyEmbedder;

impl Embedder for SleepyEmbedder {
    fn model_id(&self) -> &str {
        HASH_MODEL_ID
    }

    fn dims(&self) -> usize {
        HashEmbedder::default().dims()
    }

    fn embed(
        &self,
        texts: &[&str],
        deadline: Option<Instant>,
    ) -> Result<Vec<Vec<f32>>, EmbedError> {
        if deadline.is_some() {
            std::thread::sleep(Duration::from_millis(200));
        }
        HashEmbedder::default().embed(texts, None)
    }
}

#[test]
fn sleeping_embedder_cannot_stretch_query_latency_past_the_budget() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    kernel.ingest(vec![event(&scope, "test:slow")]).unwrap();
    let path = dir.path().join("vectors.db");
    let mut index = VectorIndex::open(&path).unwrap();
    index.sync(&kernel, &SleepyEmbedder, 500).unwrap();
    let scopes = std::slice::from_ref(&scope);
    let slack = Duration::from_millis(15);

    let started = Instant::now();
    let outcome = index.query(
        &kernel,
        Arc::new(SleepyEmbedder),
        "Retry",
        scopes,
        32,
        DEFAULT_QUERY_BUDGET,
    );
    let elapsed = started.elapsed();
    assert_eq!(outcome, QueryOutcome::Degraded(DegradeReason::Timeout));
    assert!(elapsed < DEFAULT_QUERY_BUDGET + slack, "took {elapsed:?}");

    let mut reader = cz_embed::VectorReader::open_existing(&path)
        .unwrap()
        .unwrap();
    let started = Instant::now();
    let outcome = reader.query(
        &kernel,
        Arc::new(SleepyEmbedder),
        "Retry",
        scopes,
        32,
        started + DEFAULT_QUERY_BUDGET,
    );
    let elapsed = started.elapsed();
    assert_eq!(outcome, QueryOutcome::Degraded(DegradeReason::Timeout));
    assert!(elapsed < DEFAULT_QUERY_BUDGET + slack, "took {elapsed:?}");

    // The fast path over the same vectors still returns candidates.
    assert!(matches!(
        index.query(
            &kernel,
            Arc::new(HashEmbedder::default()),
            "Retry",
            scopes,
            32,
            DEFAULT_QUERY_BUDGET
        ),
        QueryOutcome::Candidates(_)
    ));
}

/// Honors its deadline and needs 40 ms — succeeds under the lifted M4b budget.
struct DeliberateEmbedder;

impl Embedder for DeliberateEmbedder {
    fn model_id(&self) -> &str {
        HASH_MODEL_ID
    }

    fn dims(&self) -> usize {
        HashEmbedder::default().dims()
    }

    fn embed(
        &self,
        texts: &[&str],
        deadline: Option<Instant>,
    ) -> Result<Vec<Vec<f32>>, EmbedError> {
        if deadline.is_some() {
            std::thread::sleep(Duration::from_millis(40));
        }
        HashEmbedder::default().embed(texts, None)
    }
}

/// Exceeds the M4b 500 ms `MAX_QUERY_BUDGET` cap.
struct OverBudgetEmbedder;

impl Embedder for OverBudgetEmbedder {
    fn model_id(&self) -> &str {
        HASH_MODEL_ID
    }

    fn dims(&self) -> usize {
        HashEmbedder::default().dims()
    }

    fn embed(
        &self,
        texts: &[&str],
        deadline: Option<Instant>,
    ) -> Result<Vec<Vec<f32>>, EmbedError> {
        if deadline.is_some() {
            std::thread::sleep(Duration::from_millis(600));
        }
        HashEmbedder::default().embed(texts, None)
    }
}

#[test]
fn query_honors_the_caller_budget_and_semantic_query_caps_it() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    kernel.ingest(vec![event(&scope, "test:budget")]).unwrap();
    let path = dir.path().join("vectors.db");
    let mut index = VectorIndex::open(&path).unwrap();
    index.sync(&kernel, &DeliberateEmbedder, 500).unwrap();
    let scopes = std::slice::from_ref(&scope);
    let generous = Duration::from_secs(10);

    assert_eq!(DEFAULT_QUERY_BUDGET, Duration::from_millis(50));
    assert_eq!(cz_embed::MAX_QUERY_BUDGET, Duration::from_millis(500));

    assert!(matches!(
        index.query(
            &kernel,
            Arc::new(DeliberateEmbedder),
            "Retry",
            scopes,
            32,
            generous
        ),
        QueryOutcome::Candidates(_)
    ));
    let mut reader = cz_embed::VectorReader::open_existing(&path)
        .unwrap()
        .unwrap();
    assert!(matches!(
        reader.query(
            &kernel,
            Arc::new(DeliberateEmbedder),
            "Retry",
            scopes,
            32,
            Instant::now() + generous
        ),
        QueryOutcome::Candidates(_)
    ));

    // Under M4b (CON-13 / SRC-05b), 40 ms succeeds when SemanticQuery is given a 150 ms budget.
    let context = ctx(None, chain(scope.as_str(), &[]));
    let allowed = cz_embed::SemanticQuery::new(
        path.clone(),
        Box::new(DeliberateEmbedder),
        Duration::from_millis(150),
    );
    let ok_hints = allowed.candidates(&kernel, &context, &chain(scope.as_str(), &[]), "Retry");
    assert_eq!(ok_hints.degraded, None);
    assert!(!ok_hints.candidates.is_empty());

    // The launch-bound production adapter clamps any configured timeout to MAX_QUERY_BUDGET (500 ms).
    let semantic = cz_embed::SemanticQuery::new(path, Box::new(OverBudgetEmbedder), generous);
    let started = Instant::now();
    let hints = semantic.candidates(&kernel, &context, &chain(scope.as_str(), &[]), "Retry");
    assert!(hints.candidates.is_empty());
    assert_eq!(hints.degraded, Some(DegradeReason::Timeout));
    assert!(started.elapsed() < cz_embed::MAX_QUERY_BUDGET + Duration::from_millis(100));
}

#[test]
fn emoji_only_event_and_a_later_purge_are_processed_in_one_sync() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    let context = ctx(Some("session:ledger"), chain(scope.as_str(), &[]));
    let purged = kernel
        .save_item(item_request(&context, scope.as_str(), "Doomed ledger note"))
        .unwrap()
        .item
        .id;
    let mut index = VectorIndex::open(dir.path().join("vectors.db")).unwrap();
    let embedder = HashEmbedder::default();
    index.sync(&kernel, &embedder, 500).unwrap();
    let emoji = kernel
        .ingest(vec![IngestRequest {
            entities: String::new(),
            title: "\u{1F44D}".to_owned(),
            body: "???".to_owned(),
            ..event(&scope, "test:emoji")
        }])
        .unwrap()
        .remove(0)
        .event_id
        .unwrap();
    kernel
        .forget(
            TombstoneTarget::Item(purged.clone()),
            ForgetMode::Purge,
            "purge",
            approval(),
        )
        .unwrap();
    let latest = kernel.read_change_log(0, 500).unwrap().last().unwrap().seq;

    assert_eq!(
        index.sync(&kernel, &embedder, 500).unwrap().last_seq,
        latest
    );
    let result = index.query(
        &kernel,
        Arc::new(HashEmbedder::default()),
        "Doomed ledger note",
        &[scope],
        32,
        DEFAULT_QUERY_BUDGET,
    );
    let ids: Vec<_> = match &result {
        QueryOutcome::Candidates(neighbors) => neighbors.iter().map(|n| n.id.clone()).collect(),
        QueryOutcome::Degraded(_) => Vec::new(),
    };
    assert!(!ids.contains(&purged.to_string()), "{ids:?}");
    assert!(!ids.contains(&emoji.to_string()), "{ids:?}");
}

/// Rejects any batch holding text with "reject", or fails every call with a transient error.
enum PickyEmbedder {
    Rejects,
    Unavailable,
}

impl Embedder for PickyEmbedder {
    fn model_id(&self) -> &str {
        HASH_MODEL_ID
    }

    fn dims(&self) -> usize {
        HashEmbedder::default().dims()
    }

    fn embed(
        &self,
        texts: &[&str],
        deadline: Option<Instant>,
    ) -> Result<Vec<Vec<f32>>, EmbedError> {
        match self {
            Self::Unavailable => Err(EmbedError::Http("connection refused".to_owned())),
            Self::Rejects if texts.iter().any(|text| text.contains("reject")) => {
                Err(EmbedError::Unembeddable("input rejected".to_owned()))
            }
            Self::Rejects => HashEmbedder::default().embed(texts, deadline),
        }
    }
}

#[test]
fn rejected_record_gets_no_vector_but_transient_failures_keep_the_watermark() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    let mut events = kernel
        .ingest(vec![
            event(&scope, "test:kept-1"),
            IngestRequest {
                title: "Please reject me".to_owned(),
                ..event(&scope, "test:rejected")
            },
            event(&scope, "test:kept-2"),
        ])
        .unwrap()
        .into_iter();
    let first = events.next().unwrap().event_id.unwrap();
    let rejected = events.next().unwrap().event_id.unwrap();
    let last = events.next().unwrap().event_id.unwrap();
    let path = dir.path().join("vectors.db");
    let mut index = VectorIndex::open(&path).unwrap();

    assert!(matches!(
        index.sync(&kernel, &PickyEmbedder::Unavailable, 500),
        Err(EmbedError::Http(_))
    ));
    assert_eq!(index.status().last_seq, 0);

    let report = index.sync(&kernel, &PickyEmbedder::Rejects, 500).unwrap();
    assert_eq!((report.last_seq, report.upserted), (3, 2));
    let result = index.query(
        &kernel,
        Arc::new(HashEmbedder::default()),
        "Retry policy",
        &[scope],
        32,
        DEFAULT_QUERY_BUDGET,
    );
    let QueryOutcome::Candidates(neighbors) = result else {
        panic!("expected the kept Events, got {result:?}");
    };
    let mut ids: Vec<_> = neighbors.iter().map(|n| n.id.clone()).collect();
    ids.sort();
    let mut expected = vec![first.to_string(), last.to_string()];
    expected.sort();
    assert_eq!(ids, expected);
    assert!(!ids.contains(&rejected.to_string()));
}

/// Delegates to `HashEmbedder`, but the first call waits until the test releases it.
struct GatedEmbedder {
    entered: std::sync::mpsc::SyncSender<()>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    gated: std::sync::atomic::AtomicBool,
}

impl Embedder for GatedEmbedder {
    fn model_id(&self) -> &str {
        HASH_MODEL_ID
    }

    fn dims(&self) -> usize {
        HashEmbedder::default().dims()
    }

    fn embed(
        &self,
        texts: &[&str],
        deadline: Option<Instant>,
    ) -> Result<Vec<Vec<f32>>, EmbedError> {
        if self.gated.swap(false, std::sync::atomic::Ordering::SeqCst) {
            self.entered.send(()).unwrap();
            self.release.lock().unwrap().recv().unwrap();
        }
        HashEmbedder::default().embed(texts, deadline)
    }
}

#[test]
fn sync_embeds_outside_the_write_lock_and_rereads_a_moved_watermark() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    kernel
        .ingest(vec![event(&scope, "test:one"), event(&scope, "test:two")])
        .unwrap();
    let path = dir.path().join("vectors.db");
    let (entered_tx, entered) = std::sync::mpsc::sync_channel(1);
    let (release, release_rx) = std::sync::mpsc::sync_channel(1);
    let gated = GatedEmbedder {
        entered: entered_tx,
        release: std::sync::Mutex::new(release_rx),
        gated: std::sync::atomic::AtomicBool::new(true),
    };

    std::thread::scope(|threads| {
        let blocked = threads.spawn(|| {
            let mut index = VectorIndex::open(&path).unwrap();
            index.sync(&kernel, &gated, 500)
        });
        entered.recv().unwrap();
        // While the first sync embeds, another handle can open (which takes the write lock),
        // read status, and finish its own sync.
        let mut other = VectorIndex::open(&path).unwrap();
        let reader = cz_embed::VectorReader::open_existing(&path)
            .unwrap()
            .unwrap();
        assert_eq!(reader.status_with_kernel(&kernel).unwrap().pending, Some(2));
        assert_eq!(
            other
                .sync(&kernel, &HashEmbedder::default(), 500)
                .unwrap()
                .upserted,
            2
        );
        release.send(()).unwrap();
        let report = blocked.join().unwrap().unwrap();
        // The stale page was discarded and the moved watermark re-read.
        assert_eq!((report.last_seq, report.upserted), (2, 0));
    });
    let index = VectorIndex::open(&path).unwrap();
    assert_eq!(
        (index.status().last_seq, index.status().vector_count),
        (2, 2)
    );
}

/// Honors its deadline by waiting for it and then timing out, like a stalled HTTP backend.
struct StalledEmbedder;

impl Embedder for StalledEmbedder {
    fn model_id(&self) -> &str {
        HASH_MODEL_ID
    }

    fn dims(&self) -> usize {
        HashEmbedder::default().dims()
    }

    fn embed(&self, _: &[&str], deadline: Option<Instant>) -> Result<Vec<Vec<f32>>, EmbedError> {
        let Some(deadline) = deadline else {
            panic!("sync must pass a finite deadline");
        };
        std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
        Err(EmbedError::Timeout)
    }
}

#[test]
fn sync_gives_each_page_a_finite_deadline() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    kernel.ingest(vec![event(&scope, "test:stalled")]).unwrap();
    let mut index = VectorIndex::open(dir.path().join("vectors.db")).unwrap();
    assert_eq!(cz_embed::DEFAULT_SYNC_TIMEOUT, Duration::from_secs(30));
    index.set_sync_timeout(Duration::from_millis(50));

    let started = Instant::now();
    assert!(matches!(
        index.sync(&kernel, &StalledEmbedder, 500),
        Err(EmbedError::Timeout)
    ));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(index.status().last_seq, 0);
}
