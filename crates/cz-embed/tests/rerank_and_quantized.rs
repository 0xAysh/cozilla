#![allow(clippy::unwrap_used, clippy::disallowed_methods, clippy::panic)]
//! M4b `cz-embed` v2 integration tests (`SRC-05b`, `SRC-08b`, `CON-06a` §3.5, `CON-13`).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use cz_core::{
    AuthorId, ChannelName, EpochMs, ForgetMode, IngestRequest, KernelConfig, MmrMode, ScopeId,
    SearchRequest, SearchSortOrder, TombstoneTarget,
};
use cz_embed::{
    DEFAULT_8K_OLLAMA_DIMS, DEFAULT_8K_OLLAMA_MODEL, DEFAULT_QUERY_BUDGET, DEFAULT_RERANK_MODEL,
    DEFAULT_RERANK_TIMEOUT, DEFAULT_SIMILAR_ACTIVE_LIMIT, DEFAULT_SIMILAR_ACTIVE_THRESHOLD,
    DegradeReason, EmbedError, EmbedReranker, Embedder, HASH_MODEL_ID, HashEmbedder, HttpReranker,
    HttpRerankerConfig, LexicalReranker, MAX_ALLOWED_PASSAGES, MAX_QUERY_BUDGET,
    MAX_RERANK_CANDIDATES, MAX_RERANK_TIMEOUT, OllamaConfig, OllamaEmbedder, PassageConfig,
    QuantizationMode, QuantizedScanCache, QueryOutcome, RECOMMENDED_8K_PROFILES, Reranker,
    SemanticQuery, VectorIndex, VectorReader, f16_bits_to_f32, f32_to_f16_bits, split_passages,
};
use cz_testkit::kernel_fixtures::{
    approval, chain, ctx, ensure_scope, item_request, temp_sim_kernel,
};

fn long_event(scope: &ScopeId, external_ref: &str, title: &str, body: &str) -> IngestRequest {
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
        entities: "service".to_owned(),
        title: title.to_owned(),
        body: body.to_owned(),
        raw: String::new(),
        kind: "turn".to_owned(),
        root_id: None,
        meta: serde_json::json!({}),
    }
}

fn json_server(
    expected_path: &'static str,
    response: String,
    delay: Duration,
) -> (String, JoinHandle<serde_json::Value>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut reader = BufReader::new(&mut stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim_end(), format!("POST {expected_path} HTTP/1.1"));
        let mut len = 0usize;
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                len = value.trim().parse().unwrap();
            }
        }
        let mut body = vec![0u8; len];
        reader.read_exact(&mut body).unwrap();
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            response.len()
        )
        .unwrap();
        thread::sleep(delay);
        stream.write_all(response.as_bytes()).ok();
        serde_json::from_slice(&body).unwrap()
    });
    (url, handle)
}

#[test]
fn recommended_8k_profiles_and_full_context_ollama_request() {
    assert_eq!(DEFAULT_8K_OLLAMA_MODEL, "nomic-embed-text-v1.5");
    assert_eq!(DEFAULT_8K_OLLAMA_DIMS, 768);
    assert!(RECOMMENDED_8K_PROFILES.len() >= 3);
    assert!(
        RECOMMENDED_8K_PROFILES
            .iter()
            .all(|p| p.context_tokens >= 8192)
    );
    let ids: Vec<_> = RECOMMENDED_8K_PROFILES.iter().map(|p| p.model_id).collect();
    assert!(ids.contains(&"nomic-embed-text-v1.5"));
    assert!(ids.contains(&"Qwen3-Embedding-0.6B"));
    assert!(ids.contains(&"bge-m3"));

    // ~24 KB (~6K+ tokens) input must arrive verbatim without client-side truncation.
    let sentinel = "TAIL_SENTINEL_8K_CONTEXT_OK";
    let long_text = format!("{} {sentinel}", "alpha beta gamma delta ".repeat(1000));
    assert!(long_text.len() > 20_000);
    let dims = 4;
    let vec_json = "[0.5,0.5,0.5,0.5]";
    let (url, server) = json_server(
        "/api/embed",
        format!(r#"{{"embeddings":[{vec_json}]}}"#),
        Duration::ZERO,
    );
    let embedder = OllamaEmbedder::new(OllamaConfig {
        base_url: url,
        model_id: DEFAULT_8K_OLLAMA_MODEL.to_owned(),
        dims,
    })
    .unwrap();
    let vectors = embedder
        .embed(
            &[long_text.as_str()],
            Some(Instant::now() + Duration::from_secs(2)),
        )
        .unwrap();
    assert_eq!(vectors.len(), 1);
    let received = server.join().unwrap();
    let sent = received["input"][0].as_str().unwrap();
    assert_eq!(sent.len(), long_text.len());
    assert!(sent.ends_with(sentinel));
}

#[test]
fn passage_config_validation_and_utf8_splitting() {
    for invalid in [
        PassageConfig {
            enabled: true,
            chunk_bytes: 0,
            ..Default::default()
        },
        PassageConfig {
            enabled: true,
            chunk_bytes: 256,
            overlap_bytes: 256,
            ..Default::default()
        },
        PassageConfig {
            enabled: true,
            chunk_bytes: 256,
            overlap_bytes: 300,
            ..Default::default()
        },
        PassageConfig {
            enabled: true,
            max_passages: 0,
            ..Default::default()
        },
    ] {
        assert!(matches!(invalid.validate(), Err(EmbedError::Config(_))));
    }

    let cfg = PassageConfig {
        enabled: true,
        threshold_bytes: 20,
        chunk_bytes: 17,
        overlap_bytes: 5,
        max_passages: 6,
    };
    let text = "héllo 🌍 world café résumé naïve 🚀 done";
    assert!(text.len() > cfg.threshold_bytes);
    let passages = split_passages(text, &cfg);
    assert!(passages.len() >= 2 && passages.len() <= cfg.max_passages);
    assert!(
        passages
            .iter()
            .all(|p| !p.is_empty() && p.len() <= cfg.chunk_bytes)
    );
    assert_eq!(passages, split_passages(text, &cfg));
    assert!(passages[0].starts_with("héllo"));
}

/// Maps texts containing "needle" to `[1.0, 0.0, 0.0, 0.0]`, and everything else to `[0.0, 1.0, 0.0, 0.0]`.
struct NeedleEmbedder;

impl Embedder for NeedleEmbedder {
    fn model_id(&self) -> &str {
        "needle-4"
    }

    fn dims(&self) -> usize {
        4
    }

    fn embed(&self, texts: &[&str], _: Option<Instant>) -> Result<Vec<Vec<f32>>, EmbedError> {
        Ok(texts
            .iter()
            .map(|text| {
                if text.len() > 2048 && text.contains("needle") {
                    // Simulate an embedder that truncates long whole-record text (missing the tail).
                    vec![0.0, 1.0, 0.0, 0.0]
                } else if text.contains("needle") {
                    vec![1.0, 0.0, 0.0, 0.0]
                } else if text.contains("unembeddable") {
                    vec![0.0, 0.0, 0.0, 0.0]
                } else {
                    vec![0.0, 1.0, 0.0, 0.0]
                }
            })
            .collect())
    }
}

#[test]
fn long_event_passages_fold_to_parent_and_clean_up_on_forget_and_rebuild() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    let filler = "ordinary background chatter ".repeat(110); // ~3 KB
    let body = format!("{filler} needle in the far tail");
    assert!(body.len() > 2048);
    let long_id = kernel
        .ingest(vec![long_event(&scope, "ev:long", "Long meeting", &body)])
        .unwrap()
        .remove(0)
        .event_id
        .unwrap();
    let short_id = kernel
        .ingest(vec![long_event(
            &scope,
            "ev:short",
            "Short note",
            "just plain filler",
        )])
        .unwrap()
        .remove(0)
        .event_id
        .unwrap();

    let path = dir.path().join("vectors.db");
    let mut index = VectorIndex::open(&path).unwrap();
    index
        .set_passage_config(PassageConfig {
            enabled: true,
            threshold_bytes: 2048,
            chunk_bytes: 1024,
            overlap_bytes: 128,
            max_passages: 8,
        })
        .unwrap();
    assert_eq!(
        index.sync(&kernel, &NeedleEmbedder, 500).unwrap().upserted,
        2
    );

    // Whole-record vector alone could not find "needle" (truncated), but passage folding does!
    let outcome = index.query(
        &kernel,
        Arc::new(NeedleEmbedder),
        "needle",
        std::slice::from_ref(&scope),
        10,
        Duration::from_secs(2),
    );
    let QueryOutcome::Candidates(neighbors) = outcome else {
        panic!("expected candidates, got {outcome:?}");
    };
    assert_eq!(neighbors[0].id, long_id.as_str());
    assert!((neighbors[0].similarity - 1.0).abs() < 1e-6);
    // Parent EventId appears at most once (folded across passages).
    assert_eq!(
        neighbors
            .iter()
            .filter(|n| n.id == long_id.as_str())
            .count(),
        1
    );
    assert!(neighbors.iter().any(|n| n.id == short_id.as_str()));

    // QuantizedScanCache (Int8 & F16) also folds passage hits back to the parent EventId.
    let needle_vec = NeedleEmbedder.embed(&["needle"], None).unwrap().remove(0);
    for mode in [QuantizationMode::Int8, QuantizationMode::F16] {
        let cache = QuantizedScanCache::build_from_index(&index, mode).unwrap();
        let hits = cache
            .query(&needle_vec, std::slice::from_ref(&scope), 10, None)
            .unwrap();
        assert_eq!(hits[0].id, long_id.as_str(), "{mode:?}");
        assert_eq!(
            hits.iter().filter(|n| n.id == long_id.as_str()).count(),
            1,
            "{mode:?}"
        );
    }

    // Verify forget deletes passage rows as well.
    let conn = rusqlite::Connection::open(&path).unwrap();
    let passage_count: i64 = conn
        .query_row(
            "SELECT count(*) FROM event_passages WHERE parent_id = ?1",
            [long_id.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert!(passage_count >= 2);
    drop(conn);

    kernel
        .forget(
            TombstoneTarget::Event(long_id.clone()),
            ForgetMode::Purge,
            "cleanup",
            approval(),
        )
        .unwrap();
    assert!(
        index
            .forget(&kernel, long_id.as_str(), ForgetMode::Purge)
            .unwrap()
    );
    let conn = rusqlite::Connection::open(&path).unwrap();
    let remaining_passages: i64 = conn
        .query_row(
            "SELECT count(*) FROM event_passages WHERE parent_id = ?1",
            [long_id.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(remaining_passages, 0);
    drop(conn);

    // Rebuild with passages disabled clears all passage rows cleanly.
    index.set_passage_config(PassageConfig::default()).unwrap();
    index.rebuild(&kernel, &NeedleEmbedder).unwrap();
    let conn = rusqlite::Connection::open(&path).unwrap();
    let total_passages: i64 = conn
        .query_row("SELECT count(*) FROM event_passages", [], |r| r.get(0))
        .unwrap();
    assert_eq!(total_passages, 0);
}

#[test]
fn vector_reader_stays_compatible_with_v3_files_without_event_passages() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    let context = ctx(None, chain(scope.as_str(), &[]));
    let item_id = kernel
        .save_item(item_request(&context, scope.as_str(), "Legacy vector"))
        .unwrap()
        .item
        .id;
    let path = dir.path().join("vectors.db");
    let mut index = VectorIndex::open(&path).unwrap();
    index.sync(&kernel, &HashEmbedder::default(), 500).unwrap();
    drop(index);

    // Simulate an older v3 file by dropping event_passages.
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute("DROP TABLE event_passages", []).unwrap();
    drop(conn);

    let mut reader = VectorReader::open_existing(&path).unwrap().unwrap();
    let outcome = reader.query(
        &kernel,
        Arc::new(HashEmbedder::default()),
        "Legacy vector",
        std::slice::from_ref(&scope),
        10,
        Instant::now() + Duration::from_secs(2),
    );
    let QueryOutcome::Candidates(neighbors) = outcome else {
        panic!("expected candidates from legacy v3 file, got {outcome:?}");
    };
    assert_eq!(neighbors[0].id, item_id.as_str());
}

#[test]
fn f16_roundtrip_and_quantized_cache_accuracy_persistence_and_invalidation() {
    // IEEE-754 f16 edge cases and normal values.
    for value in [0.0_f32, -0.0, 1.0, -1.0, 0.5, 0.123_456, -0.987_654, 100.0] {
        let rt = f16_bits_to_f32(f32_to_f16_bits(value));
        let tol = (value.abs() * 1e-3).max(1e-4);
        assert!((rt - value).abs() <= tol, "{value} -> {rt}");
    }
    assert!(f16_bits_to_f32(f32_to_f16_bits(f32::INFINITY)).is_infinite());
    assert!(f16_bits_to_f32(f32_to_f16_bits(f32::NAN)).is_nan());

    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    let context = ctx(None, chain(scope.as_str(), &[]));
    for title in [
        "JWT refresh retry cap",
        "PgBouncer connection pool exhaustion",
        "SQLite WAL busy timeout",
        "Rust borrow checker lifetimes",
        "Cross-encoder reranker latency",
    ] {
        kernel
            .save_item(item_request(&context, scope.as_str(), title))
            .unwrap();
    }
    let path = dir.path().join("vectors.db");
    let mut index = VectorIndex::open(&path).unwrap();
    let embedder = HashEmbedder::default();
    index.sync(&kernel, &embedder, 500).unwrap();

    let query_vec = embedder
        .embed(&["PgBouncer connection pool"], None)
        .unwrap()
        .remove(0);
    let baseline = QuantizedScanCache::build_from_index(&index, QuantizationMode::None)
        .unwrap()
        .query(&query_vec, std::slice::from_ref(&scope), 5, None)
        .unwrap();

    for mode in [QuantizationMode::Int8, QuantizationMode::F16] {
        let qpath = index.write_quantized_cache(mode).unwrap();
        assert!(qpath.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perm = std::fs::metadata(&qpath).unwrap().permissions().mode() & 0o777;
            assert_eq!(perm, 0o600);
        }
        let loaded = QuantizedScanCache::load(&path).unwrap().unwrap();
        assert_eq!(loaded.mode(), mode);
        assert_eq!(loaded.len(), 5);
        let hits = loaded
            .query(&query_vec, std::slice::from_ref(&scope), 5, None)
            .unwrap();
        assert_eq!(hits[0].id, baseline[0].id);
        let max_err = if mode == QuantizationMode::Int8 {
            0.03
        } else {
            0.005
        };
        for (a, b) in baseline.iter().zip(hits.iter()) {
            if a.id == b.id {
                assert!(
                    (a.similarity - b.similarity).abs() <= max_err,
                    "{mode:?}: {} vs {}",
                    a.similarity,
                    b.similarity
                );
            }
        }
    }

    // Mutating the index invalidates (deletes) the stale `.qcache`.
    let qpath = QuantizedScanCache::cache_path(&path);
    assert!(qpath.exists());
    kernel
        .save_item(item_request(
            &context,
            scope.as_str(),
            "New cache invalidator",
        ))
        .unwrap();
    index.sync(&kernel, &embedder, 500).unwrap();
    assert!(!qpath.exists());

    // Store-binding mismatch rejects stale `.qcache` in `load_or_build`.
    index.write_quantized_cache(QuantizationMode::Int8).unwrap();
    let (_other_dir, other_kernel) = temp_sim_kernel(KernelConfig::for_db);
    let other_scope = ensure_scope(&other_kernel, "repo:other", None);
    let other_ctx = ctx(None, chain(other_scope.as_str(), &[]));
    let other_item = other_kernel
        .save_item(item_request(
            &other_ctx,
            other_scope.as_str(),
            "Other store item",
        ))
        .unwrap()
        .item
        .id;
    let other_vec_path = dir.path().join("vectors-0123456789ab.db");
    let mut other_index = VectorIndex::open(&other_vec_path).unwrap();
    other_index.sync(&other_kernel, &embedder, 500).unwrap();
    let reader = VectorReader::open_existing(&other_vec_path)
        .unwrap()
        .unwrap();
    // Overwrite other's .qcache with the first store's .qcache.
    std::fs::copy(
        QuantizedScanCache::cache_path(&path),
        QuantizedScanCache::cache_path(&other_vec_path),
    )
    .unwrap();
    let rebuilt =
        QuantizedScanCache::load_or_build(&other_vec_path, &reader, QuantizationMode::Int8)
            .unwrap();
    assert_eq!(rebuilt.len(), 1);
    let q_other = embedder
        .embed(&["Other store item"], None)
        .unwrap()
        .remove(0);
    let hits = rebuilt.query(&q_other, &[other_scope], 5, None).unwrap();
    assert_eq!(hits[0].id, other_item.as_str());
}

#[test]
fn quantized_scan_stays_fast_over_ten_thousand_vectors() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:bench", None);
    let path = dir.path().join("vectors.db");
    let dims = 64usize;
    let count = 10_000usize;
    let index = VectorIndex::open(&path).unwrap();
    drop(index);

    // Populate 10K normalized vectors directly in the sidecar test DB.
    let conn = rusqlite::Connection::open(&path).unwrap();
    let tx = conn.unchecked_transaction().unwrap();
    tx.execute(
        "INSERT OR REPLACE INTO sync_state (id, last_seq, model_id, dims) VALUES (1, 10000, 'bench-64', 64)",
        [],
    )
    .unwrap();
    {
        let mut stmt = tx
            .prepare("INSERT INTO vectors (id, scope_id, model_id, dims, vec) VALUES (?1, ?2, 'bench-64', 64, ?3)")
            .unwrap();
        let mut blob = vec![0u8; dims * 4];
        for i in 0..count {
            let mut norm_sq = 0.0_f64;
            let mut vals = vec![0.0_f32; dims];
            for (d, v) in vals.iter_mut().enumerate() {
                let raw = (((i * 31 + d * 17) % 1000) as f32 - 500.0) / 500.0;
                *v = raw;
                norm_sq += f64::from(raw) * f64::from(raw);
            }
            let norm = norm_sq.sqrt() as f32;
            for (d, v) in vals.iter().enumerate() {
                blob[d * 4..(d + 1) * 4].copy_from_slice(&(v / norm).to_le_bytes());
            }
            stmt.execute(rusqlite::params![
                format!("ev_{i:06}"),
                scope.as_str(),
                blob
            ])
            .unwrap();
        }
    }
    tx.commit().unwrap();
    drop(conn);

    let reader = VectorReader::open_existing(&path).unwrap().unwrap();
    let cache_i8 = QuantizedScanCache::build_from_reader(&reader, QuantizationMode::Int8).unwrap();
    let mut query = vec![0.1_f32; dims];
    let qnorm = (query.iter().map(|v| v * v).sum::<f32>()).sqrt();
    for v in &mut query {
        *v /= qnorm;
    }

    let started = Instant::now();
    let hits = cache_i8
        .query(&query, &[scope], 32, Some(started + Duration::from_secs(2)))
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(hits.len(), 32);
    assert!(
        elapsed < Duration::from_millis(250),
        "10K int8 scan took {elapsed:?}"
    );
}

#[test]
fn http_reranker_supports_both_shapes_enforces_security_and_validates_scores() {
    assert_eq!(MAX_RERANK_CANDIDATES, 80);
    assert_eq!(DEFAULT_RERANK_TIMEOUT, Duration::from_millis(250));
    assert_eq!(DEFAULT_RERANK_MODEL, "bge-reranker-v2-m3");

    // 1. Both response shapes: `results` (out of order) and `scores`.
    let (url, server) = json_server(
        "/v1/rerank",
        r#"{"results":[{"index":1,"relevance_score":0.9},{"index":0,"relevance_score":0.2}]}"#
            .to_owned(),
        Duration::ZERO,
    );
    let reranker = HttpReranker::new(HttpRerankerConfig::new(&url, DEFAULT_RERANK_MODEL)).unwrap();
    let scores = reranker
        .rerank_documents(
            "q",
            &["doc0", "doc1"],
            Some(Instant::now() + Duration::from_secs(2)),
        )
        .unwrap();
    assert_eq!(scores, vec![0.2, 0.9]);
    let sent = server.join().unwrap();
    assert_eq!(sent["model"], DEFAULT_RERANK_MODEL);
    assert_eq!(sent["documents"], serde_json::json!(["doc0", "doc1"]));

    let (url, server) = json_server(
        "/v1/rerank",
        r#"{"scores":[0.3,0.8]}"#.to_owned(),
        Duration::ZERO,
    );
    let reranker = HttpReranker::new(HttpRerankerConfig::new(&url, DEFAULT_RERANK_MODEL)).unwrap();
    let scores = reranker
        .rerank_documents(
            "q",
            &["a", "b"],
            Some(Instant::now() + Duration::from_secs(2)),
        )
        .unwrap();
    assert_eq!(scores, vec![0.3, 0.8]);
    server.join().unwrap();

    // 2. Logit sigmoid normalization when enabled.
    let (url, server) = json_server(
        "/v1/rerank",
        r#"{"scores":[0.0,4.0]}"#.to_owned(),
        Duration::ZERO,
    );
    let mut cfg = HttpRerankerConfig::new(&url, DEFAULT_RERANK_MODEL);
    cfg.normalize_logits = true;
    let reranker = HttpReranker::new(cfg).unwrap();
    let scores = reranker
        .rerank_documents(
            "q",
            &["a", "b"],
            Some(Instant::now() + Duration::from_secs(2)),
        )
        .unwrap();
    assert!((scores[0] - 0.5).abs() < 1e-6);
    assert!(scores[1] > 0.98 && scores[1] <= 1.0);
    server.join().unwrap();

    // 3. Reject non-loopback / HTTPS / userinfo / query URLs.
    for bad in [
        "https://127.0.0.1:8080",
        "http://10.0.0.1:8080",
        "http://example.com:8080",
        "http://user@127.0.0.1:8080",
        "http://127.0.0.1:8080?x=1",
    ] {
        assert!(
            matches!(
                HttpReranker::new(HttpRerankerConfig::new(bad, "m")),
                Err(EmbedError::Config(_))
            ),
            "{bad}"
        );
    }

    // 4. Malformed / count-mismatch / duplicate index / out-of-range score rejected.
    for bad_body in [
        r#"{"scores":[0.5]}"#,
        r#"{"scores":[1.5,0.2]}"#,
        r#"{"scores":[null,0.2]}"#,
        r#"{"results":[{"index":0,"relevance_score":0.5},{"index":0,"relevance_score":0.6}]}"#,
        r#"{"results":[{"index":2,"relevance_score":0.5},{"index":0,"relevance_score":0.6}]}"#,
        r#"not json"#,
    ] {
        let (url, server) = json_server("/v1/rerank", bad_body.to_owned(), Duration::ZERO);
        let reranker = HttpReranker::new(HttpRerankerConfig::new(&url, "m")).unwrap();
        assert!(
            matches!(
                reranker.rerank_documents(
                    "q",
                    &["a", "b"],
                    Some(Instant::now() + Duration::from_secs(2))
                ),
                Err(EmbedError::InvalidVector(_))
            ),
            "{bad_body}"
        );
        server.join().unwrap();
    }

    // 5. Timeout enforced.
    let (url, server) = json_server(
        "/v1/rerank",
        r#"{"scores":[0.5,0.5]}"#.to_owned(),
        Duration::from_millis(400),
    );
    let reranker = HttpReranker::new(HttpRerankerConfig::new(&url, "m")).unwrap();
    let start = Instant::now();
    assert!(matches!(
        reranker.rerank_documents("q", &["a", "b"], Some(start + Duration::from_millis(80))),
        Err(EmbedError::Timeout)
    ));
    server.join().unwrap();

    // 6. Enforce candidate bounds (0 returns empty; > 80 returns Config error).
    let reranker = HttpReranker::new(HttpRerankerConfig::new("http://127.0.0.1:9", "m")).unwrap();
    assert!(
        reranker
            .rerank_documents("q", &[], None)
            .unwrap()
            .is_empty()
    );
    let too_many = vec!["doc"; MAX_RERANK_CANDIDATES + 1];
    assert!(matches!(
        reranker.rerank_documents("q", &too_many, None),
        Err(EmbedError::Config(_))
    ));

    // 7. LexicalReranker deterministic offline scoring.
    let lexical = LexicalReranker;
    let scores = lexical
        .rerank_documents(
            "jwt retry cap",
            &["unrelated note", "jwt retry cap", "jwt"],
            None,
        )
        .unwrap();
    assert_eq!(scores[0], 0.0);
    assert!((scores[1] - 1.0).abs() < 1e-6);
    assert!(scores[2] > scores[0] && scores[2] < scores[1]);
}

#[test]
fn semantic_query_budget_and_similar_active_candidates() {
    assert_eq!(DEFAULT_QUERY_BUDGET, Duration::from_millis(50));
    assert_eq!(MAX_QUERY_BUDGET, Duration::from_millis(500));
    assert!((DEFAULT_SIMILAR_ACTIVE_THRESHOLD - 0.78).abs() < 1e-9);
    assert_eq!(DEFAULT_SIMILAR_ACTIVE_LIMIT, 3);

    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    let context = ctx(None, chain(scope.as_str(), &[]));
    let ev_id = kernel
        .ingest(vec![long_event(
            &scope,
            "ev:dup",
            "Retry cap",
            "Body for Retry cap auth",
        )])
        .unwrap()
        .remove(0)
        .event_id
        .unwrap();
    let it_id = kernel
        .save_item(item_request(&context, scope.as_str(), "Retry cap"))
        .unwrap()
        .item
        .id;
    let _other_it = kernel
        .save_item(item_request(
            &context,
            scope.as_str(),
            "Completely unrelated topic",
        ))
        .unwrap()
        .item
        .id;

    let path = dir.path().join("vectors.db");
    let mut index = VectorIndex::open(&path).unwrap();
    index.sync(&kernel, &HashEmbedder::default(), 500).unwrap();
    index.write_quantized_cache(QuantizationMode::Int8).unwrap();

    let sq = SemanticQuery::new(
        path,
        Box::new(HashEmbedder::with_model_id(HASH_MODEL_ID.to_owned(), 256).unwrap()),
        DEFAULT_QUERY_BUDGET,
    )
    .with_quantization(QuantizationMode::Int8);
    let out = sq.similar_active_candidates(
        &kernel,
        &context,
        &chain(scope.as_str(), &[]),
        "Retry cap\nBody for Retry cap\nauth",
        DEFAULT_SIMILAR_ACTIVE_THRESHOLD,
        DEFAULT_SIMILAR_ACTIVE_LIMIT,
    );
    assert_eq!(out.degraded, None);
    assert_eq!(out.candidates.len(), 1);
    assert_eq!(out.candidates[0].id, it_id.as_str());
    assert_eq!(out.candidates[0].rank, 1);
    assert!(out.candidates[0].similarity >= DEFAULT_SIMILAR_ACTIVE_THRESHOLD);
    assert!(!out.candidates.iter().any(|c| c.id == ev_id.as_str()));

    let too_strict = sq.similar_active_candidates(
        &kernel,
        &context,
        &chain(scope.as_str(), &[]),
        "Totally different words",
        0.99,
        DEFAULT_SIMILAR_ACTIVE_LIMIT,
    );
    assert_eq!(too_strict.degraded, Some(DegradeReason::Empty));
    assert!(too_strict.candidates.is_empty());

    // Kernel-revalidated `similar_active_items` returns full SimilarItemHit metadata, respects
    // `exclude_ids`, and drops forgotten items without leaking them.
    let hits = sq.similar_active_items(
        &kernel,
        &context,
        &chain(scope.as_str(), &[]),
        "Retry cap\nBody for Retry cap\nauth",
        DEFAULT_SIMILAR_ACTIVE_THRESHOLD,
        DEFAULT_SIMILAR_ACTIVE_LIMIT,
        &[],
    );
    assert_eq!(hits.degraded, None);
    assert_eq!(hits.items.len(), 1);
    assert_eq!(hits.items[0].item_id, it_id);
    assert_eq!(hits.items[0].title, "Retry cap");

    let excluded = sq.similar_active_items(
        &kernel,
        &context,
        &chain(scope.as_str(), &[]),
        "Retry cap\nBody for Retry cap\nauth",
        DEFAULT_SIMILAR_ACTIVE_THRESHOLD,
        DEFAULT_SIMILAR_ACTIVE_LIMIT,
        &[&it_id],
    );
    assert_eq!(excluded.degraded, Some(DegradeReason::Empty));
    assert!(excluded.items.is_empty());

    // Hide the item in the Kernel WITHOUT removing its vector yet: revalidation must still drop it.
    kernel
        .forget(
            TombstoneTarget::Item(it_id.clone()),
            ForgetMode::Hide,
            "gone",
            approval(),
        )
        .unwrap();
    let hidden = sq.similar_active_items(
        &kernel,
        &context,
        &chain(scope.as_str(), &[]),
        "Retry cap\nBody for Retry cap\nauth",
        DEFAULT_SIMILAR_ACTIVE_THRESHOLD,
        DEFAULT_SIMILAR_ACTIVE_LIMIT,
        &[],
    );
    assert_eq!(hidden.degraded, Some(DegradeReason::Empty));
    assert!(hidden.items.is_empty());
}

#[test]
fn embed_reranker_bridges_kernel_search_and_fails_open_on_timeout() {
    assert_eq!(MAX_RERANK_TIMEOUT, Duration::from_millis(500));
    let (_dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:rerank", None);
    let context = ctx(None, chain(scope.as_str(), &[]));

    let first = kernel
        .save_item(item_request(
            &context,
            scope.as_str(),
            "Database pool limit",
        ))
        .unwrap()
        .item
        .id;
    let second = kernel
        .save_item(item_request(
            &context,
            scope.as_str(),
            "Database pool limit checklist for PgBouncer retry exhaustion",
        ))
        .unwrap()
        .item
        .id;

    let adapter = EmbedReranker::new(Arc::new(LexicalReranker), DEFAULT_RERANK_TIMEOUT);
    assert_eq!(adapter.model_id(), "lexical-overlap-v1");

    let resp = kernel
        .search_with_reranker(
            SearchRequest {
                ctx: context.clone(),
                scope_chain: chain(scope.as_str(), &[]),
                query: "Database pool limit checklist PgBouncer retry exhaustion".to_owned(),
                kind: None,
                limit: 8,
                include_events: false,
                include_items: true,
                verify_anchors: false,
                compact: false,
                external_candidates: Vec::new(),
                since: None,
                until: None,
                sort_by: SearchSortOrder::Relevance,
                mmr_mode: MmrMode::Off,
                as_of: None,
                include_historical: false,
                expand_links: true,
            },
            Some(&adapter),
        )
        .unwrap();
    assert!(resp.reranked);
    assert_eq!(adapter.take_last_degraded(), None);
    assert_eq!(resp.hits[0].id, second.as_str());
    assert!(resp.hits.iter().any(|h| h.id == first.as_str()));

    // Fail-open: a slow HTTP reranker times out, records a warning, and lets search succeed with reranked=false.
    let (url, server) = json_server(
        "/v1/rerank",
        r#"{"scores":[0.9,0.1]}"#.to_owned(),
        Duration::from_millis(250),
    );
    let http = HttpReranker::new(HttpRerankerConfig::new(&url, DEFAULT_RERANK_MODEL)).unwrap();
    let slow_adapter = EmbedReranker::new(Arc::new(http), Duration::from_millis(40));
    let degraded = kernel
        .search_with_reranker(
            SearchRequest {
                ctx: context,
                scope_chain: chain(scope.as_str(), &[]),
                query: "Database pool limit".to_owned(),
                kind: None,
                limit: 8,
                include_events: false,
                include_items: true,
                verify_anchors: false,
                compact: false,
                external_candidates: Vec::new(),
                since: None,
                until: None,
                sort_by: SearchSortOrder::Relevance,
                mmr_mode: MmrMode::Off,
                as_of: None,
                include_historical: false,
                expand_links: true,
            },
            Some(&slow_adapter),
        )
        .unwrap();
    assert!(!degraded.reranked);
    assert!(!degraded.hits.is_empty());
    assert!(slow_adapter.take_last_degraded().is_some());
    server.join().unwrap();
}

#[test]
fn f16_exhaustive_roundtrip_and_subnormal_values() {
    // Exact IEEE-754 binary16 special/subnormal/boundary values (regression for 0x0001 -> 2^-24).
    assert_eq!(f16_bits_to_f32(0x0000).to_bits(), 0.0_f32.to_bits());
    assert_eq!(f16_bits_to_f32(0x8000).to_bits(), (-0.0_f32).to_bits());
    assert_eq!(f16_bits_to_f32(0x0001), 2.0_f32.powi(-24));
    assert_eq!(f16_bits_to_f32(0x8001), -2.0_f32.powi(-24));
    assert_eq!(f16_bits_to_f32(0x03ff), 1023.0 * 2.0_f32.powi(-24));
    assert_eq!(f16_bits_to_f32(0x0400), 2.0_f32.powi(-14));
    assert_eq!(f16_bits_to_f32(0x3c00), 1.0_f32);
    assert_eq!(f16_bits_to_f32(0x7bff), 65_504.0_f32);
    assert!(f16_bits_to_f32(0x7c00).is_infinite() && f16_bits_to_f32(0x7c00).is_sign_positive());
    assert!(f16_bits_to_f32(0xfc00).is_infinite() && f16_bits_to_f32(0xfc00).is_sign_negative());

    // IEEE-754 binary16 subnormal underflow rounding (round-to-nearest-even around 2^-25).
    assert_eq!(f32_to_f16_bits(2.0_f32.powi(-25)), 0x0000);
    assert_eq!(f32_to_f16_bits(-2.0_f32.powi(-25)), 0x8000);
    assert_eq!(f32_to_f16_bits(2.0_f32.powi(-25).next_up()), 0x0001);
    assert_eq!(f32_to_f16_bits(3.0 * 2.0_f32.powi(-26)), 0x0001);
    assert_eq!(f32_to_f16_bits(-3.0 * 2.0_f32.powi(-26)), 0x8001);
    assert_eq!(f32_to_f16_bits(1023.25 * 2.0_f32.powi(-24)), 0x03ff);
    assert_eq!(f32_to_f16_bits(1023.5 * 2.0_f32.powi(-24)), 0x0400);

    // Exhaustive roundtrip over all 65,536 IEEE-754 binary16 bit patterns.
    for bits in 0u16..=u16::MAX {
        let f = f16_bits_to_f32(bits);
        let exp = (bits >> 10) & 0x1f;
        let mant = bits & 0x03ff;
        if exp == 0x1f && mant != 0 {
            assert!(f.is_nan(), "bits={bits:#06x} must decode to NaN");
            let re = f32_to_f16_bits(f);
            assert!(
                f16_bits_to_f32(re).is_nan(),
                "bits={bits:#06x} NaN re-encode"
            );
        } else {
            let re = f32_to_f16_bits(f);
            assert_eq!(re, bits, "bits={bits:#06x} -> {f} -> {re:#06x}");
        }
    }
}

#[test]
fn panic_free_public_bounds_for_passages_and_quantized_k() {
    let huge = PassageConfig {
        enabled: true,
        max_passages: usize::MAX,
        ..Default::default()
    };
    assert!(matches!(huge.validate(), Err(EmbedError::Config(_))));
    assert!(split_passages(&"x".repeat(4096), &huge).is_empty());

    let just_over = PassageConfig {
        enabled: true,
        max_passages: MAX_ALLOWED_PASSAGES + 1,
        ..Default::default()
    };
    assert!(matches!(just_over.validate(), Err(EmbedError::Config(_))));

    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:bounds", None);
    let context = ctx(None, chain(scope.as_str(), &[]));
    let item_id = kernel
        .save_item(item_request(&context, scope.as_str(), "Bounds check item"))
        .unwrap()
        .item
        .id;
    let path = dir.path().join("vectors.db");
    let mut index = VectorIndex::open(&path).unwrap();
    let embedder = HashEmbedder::default();
    index.sync(&kernel, &embedder, 500).unwrap();
    let cache = QuantizedScanCache::build_from_index(&index, QuantizationMode::Int8).unwrap();
    let q = embedder
        .embed(&["Bounds check item"], None)
        .unwrap()
        .remove(0);
    let hits = cache
        .query(&q, std::slice::from_ref(&scope), usize::MAX, None)
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, item_id.as_str());
}

#[test]
fn similar_active_is_never_crowded_out_by_matching_events() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:crowd", None);
    let context = ctx(None, chain(scope.as_str(), &[]));

    // Ingest 70 identical-text Events (exceeding the 64-candidate RRF pool cap) plus 1 Item.
    for i in 0..70usize {
        kernel
            .ingest(vec![long_event(
                &scope,
                &format!("ev:crowd:{i}"),
                "PgBouncer retry cap",
                "Body for PgBouncer retry cap auth",
            )])
            .unwrap();
    }
    let item_id = kernel
        .save_item(item_request(
            &context,
            scope.as_str(),
            "PgBouncer retry cap",
        ))
        .unwrap()
        .item
        .id;

    let path = dir.path().join("vectors.db");
    let mut index = VectorIndex::open(&path).unwrap();
    index.sync(&kernel, &HashEmbedder::default(), 500).unwrap();
    index.write_quantized_cache(QuantizationMode::Int8).unwrap();

    for mode in [QuantizationMode::None, QuantizationMode::Int8] {
        let sq = SemanticQuery::new(
            path.clone(),
            Box::new(HashEmbedder::with_model_id(HASH_MODEL_ID.to_owned(), 256).unwrap()),
            DEFAULT_QUERY_BUDGET,
        )
        .with_quantization(mode);
        let cands = sq.similar_active_candidates(
            &kernel,
            &context,
            &chain(scope.as_str(), &[]),
            "PgBouncer retry cap\nBody for PgBouncer retry cap\nauth",
            DEFAULT_SIMILAR_ACTIVE_THRESHOLD,
            DEFAULT_SIMILAR_ACTIVE_LIMIT,
        );
        assert_eq!(cands.degraded, None, "{mode:?}");
        assert_eq!(cands.candidates.len(), 1, "{mode:?}");
        assert_eq!(cands.candidates[0].id, item_id.as_str(), "{mode:?}");

        let items = sq.similar_active_items(
            &kernel,
            &context,
            &chain(scope.as_str(), &[]),
            "PgBouncer retry cap\nBody for PgBouncer retry cap\nauth",
            DEFAULT_SIMILAR_ACTIVE_THRESHOLD,
            DEFAULT_SIMILAR_ACTIVE_LIMIT,
            &[],
        );
        assert_eq!(items.degraded, None, "{mode:?}");
        assert_eq!(items.items.len(), 1, "{mode:?}");
        assert_eq!(items.items[0].item_id, item_id, "{mode:?}");
    }
}

#[test]
fn quantized_cache_enforces_deadline_and_propagates_delete_errors() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:deadline", None);
    let context = ctx(None, chain(scope.as_str(), &[]));
    let item_id = kernel
        .save_item(item_request(&context, scope.as_str(), "Deadline vector"))
        .unwrap()
        .item
        .id;
    let path = dir.path().join("vectors.db");
    let mut index = VectorIndex::open(&path).unwrap();
    let embedder = HashEmbedder::default();
    index.sync(&kernel, &embedder, 500).unwrap();
    let qpath = index.write_quantized_cache(QuantizationMode::Int8).unwrap();
    assert!(qpath.exists());

    // 1. An already-expired deadline must abort cache load, load_or_build, and reader query.
    let expired = Instant::now()
        .checked_sub(Duration::from_millis(5))
        .unwrap_or_else(Instant::now);
    assert!(matches!(
        QuantizedScanCache::load_with_deadline(&path, Some(expired)),
        Err(EmbedError::Timeout)
    ));
    let mut reader = VectorReader::open_existing(&path).unwrap().unwrap();
    assert!(matches!(
        QuantizedScanCache::load_or_build_with_deadline(
            &path,
            &reader,
            QuantizationMode::Int8,
            Some(expired),
        ),
        Err(EmbedError::Timeout)
    ));
    let degraded = reader.query_quantized(
        &kernel,
        Arc::new(HashEmbedder::default()),
        "Deadline vector",
        std::slice::from_ref(&scope),
        5,
        expired,
        QuantizationMode::Int8,
    );
    assert_eq!(degraded, QueryOutcome::Degraded(DegradeReason::Timeout));
    drop(reader);

    // 2. Non-NotFound errors deleting `.qcache` during `forget` must propagate (never swallow).
    QuantizedScanCache::remove_cache_file(&path).unwrap();
    std::fs::create_dir(&qpath).unwrap();
    std::fs::write(qpath.join("blocker"), b"keep").unwrap();
    kernel
        .forget(
            TombstoneTarget::Item(item_id.clone()),
            ForgetMode::Purge,
            "purge should fail when .qcache cannot be unlinked",
            approval(),
        )
        .unwrap();
    let err = index
        .forget(&kernel, item_id.as_str(), ForgetMode::Purge)
        .unwrap_err();
    assert!(matches!(err, EmbedError::Storage(_)), "got {err:?}");

    // Clean up blocker directory and verify a no-op `sync` retry removes a stale `.qcache` even
    // when the cursor has no pending `change_log` entries.
    std::fs::remove_dir_all(&qpath).unwrap();
    std::fs::write(&qpath, b"stale-or-corrupt-qcache").unwrap();
    let _ = index.sync(&kernel, &embedder, 500).unwrap();
    assert!(!qpath.exists(), "sync retry must remove stale .qcache");
    QuantizedScanCache::remove_cache_file(&path).unwrap();
}
