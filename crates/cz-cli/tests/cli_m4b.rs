#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use cz_coding::coding_kernel_config;
use cz_core::{
    AuthorId, ChannelName, EnsureScopeRequest, Kernel, LinkInput, RequestContext,
    ScopeChainRequest, ScopeId, SessionId, UpsertLinksRequest,
};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::{Value, json};
use tempfile::TempDir;

struct Mem {
    home: TempDir,
}

impl Mem {
    fn new() -> Self {
        Self {
            home: TempDir::new().unwrap(),
        }
    }

    fn run(&self, settings: &[(&str, &str)], args: &[&str], stdin: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_mem"))
            .env_clear()
            .env("MEM_HOME", self.home.path())
            .env("MEM_SCOPE", "repo:m4b")
            .env("MEM_AUTHOR", "alice:human")
            .env("MEM_SESSION_ID", "session:m4b")
            .current_dir(self.home.path())
            .envs(settings.iter().copied())
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn json(&self, settings: &[(&str, &str)], args: &[&str], stdin: &str) -> Value {
        let output = self.run(settings, args, stdin);
        assert!(
            output.status.success(),
            "{args:?}: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }
}

fn error_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap()
}

fn fake_rerank_server(
    expected_path: &'static str,
    delay: Duration,
    boost_needle: &'static str,
    as_logits: bool,
) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let mut reader = BufReader::new(&mut stream);
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
                continue;
            }
            let path = request_line.split_whitespace().nth(1).unwrap_or("");
            let mut len = 0usize;
            let mut line = String::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    len = value.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0; len];
            if reader.read_exact(&mut body).is_err() {
                continue;
            }
            if !delay.is_zero() {
                std::thread::sleep(delay);
            }
            if path != expected_path {
                let msg = format!("unexpected path {path}");
                let _ = write!(
                    stream,
                    "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                    msg.len()
                );
                continue;
            }
            let req: Value = serde_json::from_slice(&body).unwrap();
            let docs = req["documents"].as_array().unwrap();
            let scores: Vec<f64> = docs
                .iter()
                .map(|d| {
                    let hit = d.as_str().unwrap_or("").contains(boost_needle);
                    if as_logits {
                        if hit { 6.0 } else { -4.0 }
                    } else if hit {
                        0.99
                    } else {
                        0.05
                    }
                })
                .collect();
            let response = json!({
                "results": scores.into_iter().enumerate().map(|(index, relevance_score)| {
                    json!({"index": index, "relevance_score": relevance_score})
                }).collect::<Vec<_>>()
            })
            .to_string();
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                response.len()
            );
        }
    });
    url
}

fn fake_delayed_ollama(dims: usize, delay: Duration) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let mut reader = BufReader::new(&mut stream);
            let mut len = 0usize;
            let mut line = String::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    len = value.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0; len];
            if reader.read_exact(&mut body).is_err() {
                continue;
            }
            if !delay.is_zero() {
                std::thread::sleep(delay);
            }
            let req: Value = serde_json::from_slice(&body).unwrap();
            let count = req["input"].as_array().unwrap().len();
            let mut vector = vec![0.0_f32; dims];
            vector[0] = 1.0;
            let response = json!({ "embeddings": vec![vector; count] }).to_string();
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                response.len()
            );
        }
    });
    url
}

#[test]
fn embed_timeout_lift_quantize_and_passages_work_and_validate() {
    let mem = Mem::new();

    // Invalid quantize / passages rejected when embeddings enabled.
    for (k, v) in [
        ("MEM_EMBED_QUANTIZE", "bf16"),
        ("MEM_EMBED_PASSAGES", "maybe"),
    ] {
        let out = mem.run(
            &[("MEM_EMBED_BACKEND", "hash"), (k, v)],
            &["embed", "status", "--json"],
            "",
        );
        assert_eq!(out.status.code(), Some(2), "{k}={v}");
        assert_eq!(error_json(&out)["code"], "ERR_INVALID_INPUT");
    }

    // Empty store sync with MEM_EMBED_QUANTIZE=int8 succeeds without crashing.
    let empty_sync = mem.json(
        &[
            ("MEM_EMBED_BACKEND", "hash"),
            ("MEM_EMBED_QUANTIZE", "int8"),
        ],
        &["embed", "sync", "--json"],
        "",
    );
    assert_eq!(empty_sync["processed"], 0);
    assert!(!mem.home.path().join("vectors.db.qcache").exists());

    // Save an item and ingest a long > 2 KiB event, then sync with passages + int8 quantization.
    mem.json(
        &[],
        &[
            "save",
            "--kind",
            "fact",
            "--title",
            "pgbouncer pool budget",
            "--body",
            "keep max 2 jwt refresh retries to avoid pool exhaustion",
            "--json",
        ],
        "",
    );
    let long_body = format!(
        "{} TAIL_PASSAGE_MARKER",
        "alpha beta gamma delta epsilon zeta ".repeat(100)
    );
    assert!(long_body.len() > 2048);
    let event = json!({
        "title": "long diagnostic log",
        "body": long_body,
        "entities": "diag_tool"
    });
    mem.json(
        &[],
        &["ingest", "--channel", "jsonl", "--json"],
        &format!("{event}\n"),
    );

    let int8_sync = mem.json(
        &[
            ("MEM_EMBED_BACKEND", "hash"),
            ("MEM_EMBED_PASSAGES", "1"),
            ("MEM_EMBED_QUANTIZE", "int8"),
        ],
        &["embed", "rebuild", "--json"],
        "",
    );
    assert_eq!(int8_sync["upserted"], 2);
    assert!(mem.home.path().join("vectors.db.qcache").exists());

    let f16_search = mem.json(
        &[
            ("MEM_EMBED_BACKEND", "hash"),
            ("MEM_EMBED_QUANTIZE", "f16"),
            ("MEM_EMBED_TIMEOUT_MS", "250"),
        ],
        &["search", "pgbouncer pool budget", "--json"],
        "",
    );
    assert!(!f16_search["hits"].as_array().unwrap().is_empty());

    // Lifted MEM_EMBED_TIMEOUT_MS: 20 ms times out on a 120 ms server (stderr warning),
    // while 450 ms succeeds cleanly with no warning.
    let slow_url = fake_delayed_ollama(3, Duration::from_millis(120));
    let sync_ollama = mem.json(
        &[
            ("MEM_EMBED_BACKEND", "ollama"),
            ("MEM_EMBED_URL", slow_url.as_str()),
            ("MEM_EMBED_DIMS", "3"),
        ],
        &["embed", "rebuild", "--json"],
        "",
    );
    assert_eq!(sync_ollama["upserted"], 2);

    let timed_out = mem.run(
        &[
            ("MEM_EMBED_BACKEND", "ollama"),
            ("MEM_EMBED_URL", slow_url.as_str()),
            ("MEM_EMBED_DIMS", "3"),
            ("MEM_EMBED_TIMEOUT_MS", "20"),
        ],
        &["search", "pgbouncer", "--json"],
        "",
    );
    assert!(timed_out.status.success());
    let stderr = String::from_utf8_lossy(&timed_out.stderr);
    assert!(
        stderr.contains("warning: semantic recall degraded:"),
        "{stderr}"
    );

    let relaxed = mem.run(
        &[
            ("MEM_EMBED_BACKEND", "ollama"),
            ("MEM_EMBED_URL", slow_url.as_str()),
            ("MEM_EMBED_DIMS", "3"),
            ("MEM_EMBED_TIMEOUT_MS", "450"),
        ],
        &["search", "pgbouncer", "--json"],
        "",
    );
    assert!(relaxed.status.success());
    assert!(
        relaxed.stderr.is_empty(),
        "450 ms budget should absorb 120 ms server: {}",
        String::from_utf8_lossy(&relaxed.stderr)
    );
}

#[test]
fn rerank_config_validation_ssrf_block_lexical_http_and_timeout_fallback() {
    let mem = Mem::new();

    // Validation errors.
    for settings in [
        vec![("MEM_RERANK_BACKEND", "cloud")],
        vec![
            ("MEM_RERANK_BACKEND", "lexical"),
            ("MEM_RERANK_MODEL", "  "),
        ],
        vec![
            ("MEM_RERANK_BACKEND", "lexical"),
            ("MEM_RERANK_MODEL", "bad\nmodel"),
        ],
        vec![
            ("MEM_RERANK_BACKEND", "http"),
            ("MEM_RERANK_URL", "http://127.0.0.1:8080"),
            ("MEM_RERANK_NORMALIZE_LOGITS", "maybe"),
        ],
        // Non-loopback SSRF rejected at launch without contacting network.
        vec![
            ("MEM_RERANK_BACKEND", "http"),
            ("MEM_RERANK_URL", "http://example.com:8080"),
        ],
        vec![
            ("MEM_RERANK_BACKEND", "http"),
            ("MEM_RERANK_URL", "https://127.0.0.1:8443"),
        ],
    ] {
        let out = mem.run(&settings, &["search", "alpha", "--json"], "");
        assert_eq!(out.status.code(), Some(2), "{settings:?}");
        assert_eq!(
            error_json(&out)["code"],
            "ERR_INVALID_INPUT",
            "{settings:?}"
        );
    }

    // Seed two matching items: one that FTS5 prefers and one our mock HTTP reranker boosts.
    let _dominant = mem.json(
        &[],
        &[
            "save",
            "--kind",
            "fact",
            "--title",
            "nexus nexus nexus primary",
            "--body",
            "nexus repeated token dominates bm25",
            "--json",
        ],
        "",
    )["item"]["id"]
        .clone();
    let boosted = mem.json(
        &[],
        &[
            "save",
            "--kind",
            "fact",
            "--title",
            "nexus target",
            "--body",
            "BOOST_ME_MARKER exact answer",
            "--json",
        ],
        "",
    )["item"]["id"]
        .clone();

    // Off omits reranked.
    let off = mem.json(
        &[("MEM_RERANK_BACKEND", "off")],
        &["search", "nexus", "--json"],
        "",
    );
    assert!(off.get("reranked").is_none());

    // Lexical reranker runs offline and sets reranked: true.
    let lexical = mem.json(
        &[("MEM_RERANK_BACKEND", "lexical")],
        &["search", "nexus", "--json"],
        "",
    );
    assert_eq!(lexical["reranked"], true);

    // Loopback HTTP reranker with custom endpoint and logit sigmoid normalization reorders target first.
    let http_url = fake_rerank_server("/custom/rerank", Duration::ZERO, "BOOST_ME_MARKER", true);
    let http_res = mem.json(
        &[
            ("MEM_RERANK_BACKEND", "http"),
            ("MEM_RERANK_URL", http_url.as_str()),
            ("MEM_RERANK_ENDPOINT", "/custom/rerank"),
            ("MEM_RERANK_NORMALIZE_LOGITS", "1"),
            ("MEM_RERANK_TIMEOUT_MS", "300"),
        ],
        &["search", "nexus", "--json"],
        "",
    );
    assert_eq!(http_res["reranked"], true);
    assert_eq!(http_res["hits"][0]["id"], boosted);

    // Slow HTTP reranker falls back cleanly with stderr warning only and stdout valid JSON without `reranked`.
    let slow_rerank = fake_rerank_server(
        "/v1/rerank",
        Duration::from_millis(120),
        "BOOST_ME_MARKER",
        false,
    );
    let degraded = mem.run(
        &[
            ("MEM_RERANK_BACKEND", "http"),
            ("MEM_RERANK_URL", slow_rerank.as_str()),
            ("MEM_RERANK_TIMEOUT_MS", "15"),
        ],
        &["search", "nexus", "--json"],
        "",
    );
    assert!(degraded.status.success());
    let stderr = String::from_utf8_lossy(&degraded.stderr);
    assert!(stderr.contains("warning: reranker degraded:"), "{stderr}");
    let body: Value = serde_json::from_slice(&degraded.stdout).unwrap();
    assert!(body.get("reranked").is_none());
    assert_eq!(body["hits"].as_array().unwrap().len(), 2);
}

#[test]
fn cli_bitemporal_save_search_no_links_and_query_scoped_links() {
    let mem = Mem::new();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let past_start = (now_ms - 100_000).to_string();
    let past_end = (now_ms - 50_000).to_string();
    let as_of_past = (now_ms - 75_000).to_string();
    let cur_start = (now_ms - 50_000).to_string();

    // Negative and inverted validity windows fail with exit 2.
    for args in [
        vec![
            "save",
            "--kind",
            "fact",
            "--title",
            "bad",
            "--body",
            "b",
            "--valid-from=-1",
            "--json",
        ],
        vec![
            "save",
            "--kind",
            "fact",
            "--title",
            "bad",
            "--body",
            "b",
            "--valid-from",
            "100",
            "--valid-to",
            "50",
            "--json",
        ],
    ] {
        let out = mem.run(&[], &args, "");
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert_eq!(error_json(&out)["code"], "ERR_INVALID_INPUT");
    }

    let hist_id = mem.json(
        &[],
        &[
            "save",
            "--kind",
            "fact",
            "--title",
            "heliosMode legacy",
            "--body",
            "heliosMode ran v1",
            "--valid-from",
            &past_start,
            "--valid-to",
            &past_end,
            "--json",
        ],
        "",
    )["item"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let seed_id = mem.json(
        &[],
        &[
            "save",
            "--kind",
            "fact",
            "--title",
            "heliosMode current",
            "--body",
            "heliosMode runs v2",
            "--valid-from",
            &cur_start,
            "--json",
        ],
        "",
    )["item"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let neighbor_id = mem.json(
        &[],
        &[
            "save",
            "--kind",
            "fact",
            "--title",
            "secondary watchdog",
            "--body",
            "linked neighbor with no query match",
            "--json",
        ],
        "",
    )["item"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Add a scoped link directly via Kernel on the same store.db so CLI search/query can observe it.
    let db_path = mem.home.path().join("store.db");
    let kernel = Kernel::open(
        coding_kernel_config(db_path),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::default(),
    )
    .unwrap();
    let scope = ScopeId::parse("repo:m4b").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    let ctx = RequestContext::new(
        Some(SessionId::parse("session:m4b").unwrap()),
        AuthorId::parse("alice:human").unwrap(),
        ChannelName::parse("cli").unwrap(),
        ScopeChainRequest::single(scope.clone()),
        None,
    );
    kernel
        .upsert_links(UpsertLinksRequest {
            ctx,
            scope_id: scope,
            links: vec![LinkInput {
                src_id: seed_id.clone(),
                rel: "depends_on".to_owned(),
                dst_id: neighbor_id.clone(),
                weight: 1.0,
                meta: json!({}),
            }],
        })
        .unwrap();
    drop(kernel);

    let hit_ids = |val: &Value| -> Vec<String> {
        val["hits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["id"].as_str().unwrap().to_owned())
            .collect()
    };

    // Default current search excludes expired historical item and expands 1-hop neighbor.
    let current = mem.json(&[], &["search", "heliosMode", "--json"], "");
    assert!(hit_ids(&current).contains(&seed_id));
    assert!(!hit_ids(&current).contains(&hist_id));
    assert!(hit_ids(&current).contains(&neighbor_id));

    // --no-links drops neighbor.
    let no_links = mem.json(&[], &["search", "heliosMode", "--no-links", "--json"], "");
    assert!(!hit_ids(&no_links).contains(&neighbor_id));

    // --include-historical reveals expired item.
    let with_hist = mem.json(
        &[],
        &["search", "heliosMode", "--include-historical", "--json"],
        "",
    );
    assert!(hit_ids(&with_hist).contains(&hist_id));

    // --as-of returns historical item only.
    let past = mem.json(
        &[],
        &["search", "heliosMode", "--as-of", &as_of_past, "--json"],
        "",
    );
    assert!(hit_ids(&past).contains(&hist_id));
    assert!(!hit_ids(&past).contains(&seed_id));

    // mem query over scoped_links and scoped_items --as-of.
    let links_q = mem.json(
        &[],
        &[
            "query",
            "SELECT src_id, rel, dst_id FROM scoped_links",
            "--json",
        ],
        "",
    );
    assert_eq!(links_q["row_count"], 1);
    assert_eq!(
        links_q["rows"][0],
        json!([seed_id, "depends_on", neighbor_id])
    );

    let past_q = mem.json(
        &[],
        &[
            "query",
            "SELECT id FROM scoped_items",
            "--as-of",
            &as_of_past,
            "--json",
        ],
        "",
    );
    let past_q_ids: Vec<&str> = past_q["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row[0].as_str().unwrap())
        .collect();
    assert!(past_q_ids.contains(&hist_id.as_str()));
    assert!(past_q_ids.contains(&neighbor_id.as_str()));
    assert!(!past_q_ids.contains(&seed_id.as_str()));
}

#[test]
fn cli_and_mcp_save_similar_active_and_mcp_reranker_wiring() {
    let mem = Mem::new();
    // Loopback mock Ollama returns identical unit vector for all texts (cosine = 1.0 even with
    // zero lexical overlap), proving semantic similar_active enrichment actually runs in both CLI
    // `mem save` and MCP `memory_save`.
    let ollama_url = fake_delayed_ollama(3, Duration::ZERO);
    let ollama = [
        ("MEM_EMBED_BACKEND", "ollama"),
        ("MEM_EMBED_URL", ollama_url.as_str()),
        ("MEM_EMBED_DIMS", "3"),
    ];

    // Seed an initial item with completely disjoint vocabulary and sync vectors.
    let first_id = mem.json(
        &ollama,
        &[
            "save",
            "--kind",
            "fact",
            "--title",
            "alpha zephyr turbine",
            "--body",
            "completely disjoint first wording",
            "--tags",
            "quartz",
            "--json",
        ],
        "",
    )["item"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    mem.json(&ollama, &["embed", "sync", "--json"], "");

    // CLI mem save with disjoint text still surfaces first_id via semantic similar_active.
    let second = mem.json(
        &ollama,
        &[
            "save",
            "--kind",
            "fact",
            "--title",
            "pgbouncer connection retry cap",
            "--body",
            "never exceed two retries on jwt refresh pgbouncer pool",
            "--tags",
            "pgbouncer jwt",
            "--json",
        ],
        "",
    );
    let second_sim: Vec<&str> = second["similar_active"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["item_id"].as_str().unwrap())
        .collect();
    assert!(
        second_sim.contains(&first_id.as_str()),
        "expected disjoint semantic hit {first_id} in {second_sim:?}"
    );

    // Run `mem mcp` with the same mock Ollama + lexical reranker and verify both memory_save
    // disjoint semantic similar_active enrichment and memory_search reranked: true.
    let mcp_in = format!(
        "{}\n{}\n",
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "memory_save",
                "arguments": {
                    "scope": "repo:m4b",
                    "kind": "fact",
                    "title": "omega marble canyon",
                    "body": "third disjoint wording for mcp",
                    "tags": "basalt"
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "memory_search",
                "arguments": {
                    "scope": "repo:m4b",
                    "query": "pgbouncer retry",
                    "verify_anchors": false
                }
            }
        })
    );
    let out = mem.run(
        &[
            ("MEM_EMBED_BACKEND", "ollama"),
            ("MEM_EMBED_URL", ollama_url.as_str()),
            ("MEM_EMBED_DIMS", "3"),
            ("MEM_RERANK_BACKEND", "lexical"),
        ],
        &["mcp"],
        &mcp_in,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);

    let save_sc = &lines[0]["result"]["structuredContent"];
    let mcp_sim: Vec<&str> = save_sc["similar_active"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["item_id"].as_str().unwrap())
        .collect();
    assert!(
        mcp_sim.contains(&first_id.as_str()),
        "expected disjoint semantic hit {first_id} in MCP similar_active {mcp_sim:?}"
    );

    let search_sc = &lines[1]["result"]["structuredContent"];
    assert_eq!(search_sc["reranked"], true);
    assert!(!search_sc["hits"].as_array().unwrap().is_empty());

    // Degraded HTTP reranker over `mem mcp` prints warning strictly to stderr, stdout stays valid JSON-RPC.
    let slow_rerank =
        fake_rerank_server("/v1/rerank", Duration::from_millis(120), "pgbouncer", false);
    let deg_in = format!(
        "{}\n",
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "memory_search",
                "arguments": {
                    "scope": "repo:m4b",
                    "query": "pgbouncer retry",
                    "verify_anchors": false
                }
            }
        })
    );
    let deg_out = mem.run(
        &[
            ("MEM_RERANK_BACKEND", "http"),
            ("MEM_RERANK_URL", slow_rerank.as_str()),
            ("MEM_RERANK_TIMEOUT_MS", "15"),
        ],
        &["mcp"],
        &deg_in,
    );
    assert!(deg_out.status.success());
    let deg_stderr = String::from_utf8_lossy(&deg_out.stderr);
    assert!(
        deg_stderr.contains("warning: reranker degraded:"),
        "{deg_stderr}"
    );
    let deg_resp: Value = serde_json::from_slice(&deg_out.stdout).unwrap();
    assert_eq!(deg_resp["result"]["isError"], false);
    assert!(
        deg_resp["result"]["structuredContent"]
            .get("reranked")
            .is_none()
    );

    // `mem embed status` reports reranker status in both text and JSON modes when enabled (CON-11).
    let status_json = mem.json(
        &[("MEM_RERANK_BACKEND", "lexical")],
        &["embed", "status", "--json"],
        "",
    );
    assert_eq!(status_json["reranker"]["enabled"], true);
    assert_eq!(status_json["reranker"]["backend"], "lexical");
    assert_eq!(status_json["reranker"]["model_id"], "lexical-overlap-v1");

    let status_text = mem.run(
        &[("MEM_RERANK_BACKEND", "lexical")],
        &["embed", "status"],
        "",
    );
    assert!(status_text.status.success());
    let text = String::from_utf8_lossy(&status_text.stdout);
    assert!(
        text.contains("reranker enabled (lexical: lexical-overlap-v1)"),
        "{text}"
    );
}
