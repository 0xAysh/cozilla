#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

use clap::Parser;
use cz_coding::coding_kernel_config;
use cz_core::{AuthorId, EpochMs, Kernel, ScopeId, SessionId};
use cz_testkit::kernel_fixtures::{chain, ctx, ensure_scope, item_request};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::{Value, json};
use tempfile::TempDir;

const KEY: &str = "private-canary-739231";

struct Mem {
    home: TempDir,
}

impl Mem {
    fn new() -> Self {
        Self {
            home: TempDir::new().unwrap(),
        }
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_mem"));
        cmd.env_clear()
            .env("MEM_HOME", self.home.path())
            .env("MEM_SCOPE", "repo:curate")
            .env("MEM_AUTHOR", "alice:human")
            .env("MEM_SESSION_ID", "session:curate")
            .current_dir(self.home.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    fn ingest(&self, body: &str) {
        self.ingest_session("session:curate", [body]);
    }

    fn ingest_session(&self, session: &str, bodies: impl IntoIterator<Item = impl AsRef<str>>) {
        let mut child = self
            .command()
            .env("MEM_SESSION_ID", session)
            .args(["ingest", "--channel", "jsonl"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        for body in bodies {
            writeln!(stdin, "{}", json!({"title":"test","body":body.as_ref()})).unwrap();
        }
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
    }

    fn kernel(&self) -> Kernel<SimClock, SimWorkspaceFs, SimEntropy> {
        Kernel::open(
            coding_kernel_config(self.home.path().join("store.db")),
            SimClock::default(),
            SimWorkspaceFs::new(),
            SimEntropy::default(),
        )
        .unwrap()
    }

    fn curate(&self) -> Command {
        let mut cmd = self.command();
        cmd.args(["curate", "--json"]);
        cmd
    }

    fn configured(&self, server: &Server, backend: &str, mode: &str) -> Command {
        let mut cmd = self.curate();
        cmd.args(["--mode", mode])
            .env("MEM_CURATE_BACKEND", backend)
            .env("MEM_CURATE_URL", &server.url)
            .env("MEM_CURATE_MODEL", "fixture")
            .env("MEM_CURATE_API_KEY", KEY)
            .env("MEM_CURATE_INPUT_USD_PER_MILLION", "2")
            .env("MEM_CURATE_CACHED_INPUT_USD_PER_MILLION", "0.5")
            .env("MEM_CURATE_OUTPUT_USD_PER_MILLION", "10")
            .env("MEM_CURATE_TIMEOUT_MS", "3000");
        cmd
    }

    fn db(&self) -> Vec<u8> {
        std::fs::read(self.home.path().join("store.db")).unwrap()
    }
}

fn result(output: Output, expected: i32) -> Value {
    for bytes in [&output.stdout, &output.stderr] {
        assert!(!String::from_utf8_lossy(bytes).contains(KEY));
    }
    assert_eq!(output.status.code(), Some(expected), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

struct Server {
    listener: TcpListener,
    url: String,
}

impl Server {
    fn new() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        Self {
            url: format!("http://{}", listener.local_addr().unwrap()),
            listener,
        }
    }

    fn no_request(&self) {
        assert_eq!(
            self.listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    fn request(&self, child: &mut Child) -> (TcpStream, String, Value) {
        let (stream, headers, bytes) = self.raw_request(child);
        (stream, headers, serde_json::from_slice(&bytes).unwrap())
    }

    fn raw_request(&self, child: &mut Child) -> (TcpStream, String, Vec<u8>) {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let stream = loop {
            if let Ok((stream, _)) = self.listener.accept() {
                break stream;
            }
            if child.try_wait().unwrap().is_some() || std::time::Instant::now() > deadline {
                let _ = child.kill();
                child.wait().unwrap();
                let mut out = String::new();
                child
                    .stdout
                    .take()
                    .unwrap()
                    .read_to_string(&mut out)
                    .unwrap();
                assert!(out.is_empty(), "provider received no request: {out}");
                unreachable!();
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        read_request(stream)
    }
}

fn read_request(mut stream: TcpStream) -> (TcpStream, String, Vec<u8>) {
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut reader = BufReader::new(&mut stream);
    let mut headers = String::new();
    let mut len = 0;
    loop {
        let mut line = String::new();
        assert!(reader.read_line(&mut line).unwrap() > 0);
        if line == "\r\n" {
            break;
        }
        if let Some((key, value)) = line.split_once(':')
            && key.eq_ignore_ascii_case("content-length")
        {
            len = value.trim().parse().unwrap();
        }
        headers.push_str(&line);
    }
    let mut bytes = vec![0; len];
    reader.read_exact(&mut bytes).unwrap();
    (stream, headers, bytes)
}

fn reply(mut stream: TcpStream, body: Value) {
    let bytes = body.to_string();
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bytes}",
        bytes.len()
    )
    .unwrap();
}

#[test]
fn help_parsing_binding_and_default_off() {
    let mem = Mem::new();
    let help = mem.command().args(["curate", "--help"]).output().unwrap();
    assert!(help.status.success());
    let text = String::from_utf8(help.stdout).unwrap();
    for flag in [
        "--mode",
        "--include-children",
        "--batch",
        "--force",
        "--dry-run",
        "--budget-usd",
        "--scope",
    ] {
        assert!(text.contains(flag));
    }
    for mode in ["auto", "dream", "post-mortem", "rem", "digest"] {
        cz_cli::Cli::try_parse_from([
            "mem",
            "curate",
            "--mode",
            mode,
            "--scope",
            "repo:curate",
            "--batch",
            "--include-children",
            "--force",
            "--dry-run",
            "--budget-usd",
            "0.1",
            "--json",
        ])
        .unwrap();
    }
    assert!(cz_cli::Cli::try_parse_from(["mem", "curate", "--mode", "unknown"]).is_err());
    assert_eq!(
        result(mem.curate().arg("--force").output().unwrap(), 2)["code"],
        "ERR_INVALID_INPUT"
    );
    assert!(!mem.home.path().join("store.db").exists());
    mem.ingest("routine check");
    let db = mem.db();
    assert_eq!(
        result(mem.curate().args(["--scope", "other"]).output().unwrap(), 3)["code"],
        "ERR_PRIVILEGE_VIOLATION"
    );
    assert_eq!(
        result(
            mem.curate()
                .env_remove("MEM_SESSION_ID")
                .arg("--dry-run")
                .output()
                .unwrap(),
            2
        )["skipped"],
        true
    );
    assert_eq!(
        result(mem.curate().args(["--mode", "digest"]).output().unwrap(), 2)["code"],
        "ERR_INVALID_INPUT"
    );
    assert_eq!(mem.db(), db);
    assert_eq!(result(mem.curate().output().unwrap(), 0)["skipped"], true);
    let kernel = mem.kernel();
    let state = kernel
        .read_curation_state(&ScopeId::parse("repo:curate").unwrap())
        .unwrap()
        .unwrap();
    assert!(state.surprise_watermark_ts.0 > 0);
    assert_eq!(state.last_curated_lamport_ts.0, 0);
    assert_eq!(
        kernel.curation_spend_since(EpochMs(0)).unwrap().run_count,
        0
    );
}

#[test]
fn reservation_precedes_send_and_serializes_rolling_budget() {
    let mem = Mem::new();
    mem.ingest("routine check");
    let server = Server::new();
    let mut cmd = mem.configured(&server, "openai", "digest");
    cmd.env("MEM_CURATE_24H_BUDGET_USD", "0.065")
        .args(["--budget-usd", "9"]);
    let mut first = cmd.spawn().unwrap();
    let (stream, headers, request) = server.request(&mut first);
    assert!(headers.contains(&format!("Bearer {KEY}")));
    assert_eq!(request["max_completion_tokens"], 4096);
    let pending = mem.kernel().curation_spend_since(EpochMs(0)).unwrap();
    assert_eq!(pending.run_count, 1);
    assert!(pending.total_cost_micros >= 40960);
    assert_eq!(
        result(cmd.output().unwrap(), 6)["code"],
        "ERR_BUDGET_EXCEEDED"
    );
    server.no_request();
    reply(
        stream,
        json!({"choices":[{"message":{"content":"{\"deltas\":[]}"}}],
        "usage":{"prompt_tokens":100,"prompt_tokens_details":{"cached_tokens":40},"completion_tokens":30,
        "completion_tokens_details":{"reasoning_tokens":10}}}),
    );
    let summary = result(first.wait_with_output().unwrap(), 0);
    assert_eq!(summary["usage"]["total_cost_micros"], 440);
    let spent = mem.kernel().curation_spend_since(EpochMs(0)).unwrap();
    assert_eq!(
        (
            spent.run_count,
            spent.total_cached_input_tokens,
            spent.total_output_tokens,
            spent.total_cost_micros
        ),
        (1, 40, 30, 440)
    );
}

#[test]
fn preview_and_denials_leave_store_unchanged_with_zero_requests() {
    let mem = Mem::new();
    let server = Server::new();
    mem.ingest("No, use the workspace defaults");
    let db = mem.db();
    let cmd = || mem.configured(&server, "openai", "auto");
    let preview = result(
        cmd()
            .arg("--dry-run")
            .env("MEM_CURATE_REM_BACKEND", "invalid")
            .output()
            .unwrap(),
        2,
    );
    assert_eq!(preview["tier"], "deep_dream");
    assert_eq!(preview["batch_size"], 1);
    assert_eq!(preview["reasoning_effort"], "medium");
    assert!(preview["upper_bound_micros"].as_u64().unwrap() > 81920);
    for backend in ["gemini", "ollama"] {
        assert_eq!(
            result(
                mem.configured(&server, backend, "auto")
                    .arg("--batch")
                    .output()
                    .unwrap(),
                2
            )["code"],
            "ERR_INVALID_INPUT"
        );
    }
    for value in ["0", "-1", "NaN", "1e100"] {
        assert_eq!(
            result(cmd().args(["--budget-usd", value]).output().unwrap(), 6)["code"],
            "ERR_BUDGET_EXCEEDED"
        );
    }
    for value in ["", "0", "-1", "NaN", "1e100"] {
        assert_eq!(
            result(
                cmd()
                    .env("MEM_CURATE_OUTPUT_USD_PER_MILLION", value)
                    .output()
                    .unwrap(),
                6
            )["code"],
            "ERR_BUDGET_EXCEEDED"
        );
    }
    assert_eq!(
        result(
            cmd()
                .env_remove("MEM_CURATE_INPUT_USD_PER_MILLION")
                .output()
                .unwrap(),
            6
        )["code"],
        "ERR_BUDGET_EXCEEDED"
    );
    assert_eq!(
        result(
            cmd()
                .env("MEM_CURATE_DREAM_BUDGET_USD", "0.001")
                .output()
                .unwrap(),
            6
        )["code"],
        "ERR_BUDGET_EXCEEDED"
    );
    for (provider, url) in [
        ("openai", "http://example.invalid"),
        ("ollama", "https://example.invalid"),
        ("ollama", "http://localhost.example.invalid"),
        ("openai", "http://user@127.0.0.1"),
    ] {
        assert_eq!(
            result(
                mem.configured(&server, provider, "dream")
                    .env("MEM_CURATE_URL", url)
                    .output()
                    .unwrap(),
                2
            )["code"],
            "ERR_INVALID_INPUT"
        );
    }
    server.no_request();
    assert_eq!(mem.db(), db);
}

fn digest(request: &Value, body: &str) -> String {
    let prompt = request["messages"][0]["content"].as_str().unwrap();
    let id = prompt
        .split("- [")
        .find_map(|s| s.strip_prefix("ev_"))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    json!({"deltas":[{"stratum":"session_digest","title":"2026-01-01 digest","body":body,
        "source_ids":[format!("ev_{id}")]}]})
    .to_string()
}

#[test]
fn local_digest_degrades_once_then_rem_uses_high_effort_and_counts_thoughts() {
    let mem = Mem::new();
    mem.ingest("routine check");
    let server = Server::new();
    let mut child = mem
        .configured(&server, "off", "auto")
        .arg("--force")
        .args(["--budget-usd", "0"])
        .env("MEM_CURATE_DIGEST_BACKEND", "ollama")
        .env("MEM_CURATE_DIGEST_MODEL", "cheap")
        .env("MEM_CURATE_OUTPUT_USD_PER_MILLION", "unknown")
        .env("MEM_EMBED_BACKEND", "hash")
        .spawn()
        .unwrap();
    let (stream, headers, request) = server.request(&mut child);
    assert!(headers.starts_with("POST /api/chat "));
    assert!(!headers.contains(KEY));
    assert_eq!(request["model"], "cheap");
    assert_eq!(request["think"], false);
    reply(
        stream,
        json!({"message":{"content":digest(&request,"Saved routine check")},"done":true,
        "prompt_eval_count":55,"eval_count":11}),
    );
    let output = child.wait_with_output().unwrap();
    let warning = String::from_utf8_lossy(&output.stderr);
    assert_eq!(warning.lines().count(), 1, "{warning}");
    assert!(warning.contains("lexical"));
    let summary = result(output, 0);
    assert_eq!(
        summary["report"]["applied_items"].as_array().unwrap().len(),
        1
    );
    assert_eq!(summary["usage"]["total_cost_micros"], 0);
    assert_eq!(summary["usage"]["total_input_tokens"], 55);
    assert_eq!(summary["upper_bound_micros"], 0);
    assert_eq!(result(mem.curate().output().unwrap(), 0)["skipped"], true);
    let db = mem.db();
    let mut cmd = mem.configured(&server, "gemini", "rem");
    cmd.env("MEM_CURATE_REM_MODEL", "frontier");
    assert_eq!(
        result(cmd.arg("--dry-run").output().unwrap(), 2)["batch_size"],
        1
    );
    assert_eq!(db, mem.db());
    server.no_request();
    let mut child = mem
        .configured(&server, "gemini", "rem")
        .env("MEM_CURATE_REM_MODEL", "frontier")
        .spawn()
        .unwrap();
    let (stream, headers, request) = server.request(&mut child);
    assert!(headers.starts_with("POST /v1beta/models/frontier:generateContent "));
    assert!(headers.contains(&format!("x-goog-api-key: {KEY}")));
    assert_eq!(
        request["generationConfig"]["thinkingConfig"]["thinkingLevel"],
        "HIGH"
    );
    assert_eq!(request["generationConfig"]["maxOutputTokens"], 16384);
    assert!(request.to_string().contains("Saved routine check"));
    reply(
        stream,
        json!({"candidates":[{"content":{"parts":[{"thought":true,"text":"ignored"},{"text":"{\"deltas\":[]}"}]}}],
        "usageMetadata":{"promptTokenCount":100,"cachedContentTokenCount":20,"candidatesTokenCount":4,"thoughtsTokenCount":6}}),
    );
    let summary = result(child.wait_with_output().unwrap(), 0);
    assert_eq!(summary["tier"], "rem_synthesis");
    assert_eq!(summary["usage"]["total_output_tokens"], 10);
    assert_eq!(summary["usage"]["total_cost_micros"], 270);
    assert!(
        mem.kernel()
            .read_curation_state(&ScopeId::parse("repo:curate").unwrap())
            .unwrap()
            .unwrap()
            .last_rem_at
            .is_some()
    );
}

#[test]
fn medium_effort_and_anthropic_cache_accounting() {
    let mem = Mem::new();
    let server = Server::new();
    mem.ingest("No, use the workspace defaults");
    let mut child = mem
        .configured(&server, "anthropic", "auto")
        .env("MEM_CURATE_DREAM_MODEL", "deep")
        .spawn()
        .unwrap();
    let (stream, headers, request) = server.request(&mut child);
    assert!(headers.starts_with("POST /v1/messages "));
    assert!(headers.contains(&format!("x-api-key: {KEY}")));
    assert_eq!(request["cache_control"]["type"], "ephemeral");
    assert_eq!(request["output_config"]["effort"], "medium");
    assert_eq!(request["max_tokens"], 8192);
    assert_eq!(request["model"], "deep");
    reply(
        stream,
        json!({"content":[{"type":"thinking","thinking":"reasoning"},{"type":"text","text":"{\"deltas\":[]}"}],
        "usage":{"input_tokens":40,"cache_read_input_tokens":20,"cache_creation_input_tokens":10,"output_tokens":8}}),
    );
    let summary = result(child.wait_with_output().unwrap(), 0);
    assert_eq!(summary["tier"], "deep_dream");
    assert_eq!(summary["usage"]["total_input_tokens"], 70);
    assert_eq!(summary["usage"]["total_cached_input_tokens"], 20);
    assert_eq!(summary["usage"]["total_cost_micros"], 195);
    mem.ingest("next session");
    let mut child = mem
        .configured(&server, "openai", "post-mortem")
        .spawn()
        .unwrap();
    let (stream, _, request) = server.request(&mut child);
    assert_eq!(request["reasoning_effort"], "medium");
    assert_eq!(request["max_completion_tokens"], 8192);
    reply(
        stream,
        json!({"choices":[{"message":{"content":"{\"deltas\":[]}"}}]}),
    );
    let summary = result(child.wait_with_output().unwrap(), 0);
    assert_eq!(summary["tier"], "post_mortem");
    assert_eq!(
        summary["usage"]["total_cost_micros"],
        summary["upper_bound_micros"]
    );
}

#[test]
fn key_canary_never_reaches_output_or_store() {
    let mem = Mem::new();
    mem.ingest("routine check");
    let server = Server::new();
    let mut cmd = mem.configured(&server, "openai", "digest");
    let mut child = cmd.spawn().unwrap();
    let (stream, _, request) = server.request(&mut child);
    assert!(!request.to_string().contains(KEY));
    let echoed = digest(&request, KEY).replace("private", "pri\\u0076ate");
    reply(
        stream,
        json!({"choices":[{"message":{"content":echoed}}],
        "usage":{"prompt_tokens":10,"completion_tokens":3}}),
    );
    assert_eq!(
        result(child.wait_with_output().unwrap(), 2)["code"],
        "ERR_INVALID_INPUT"
    );
    let mut child = cmd.spawn().unwrap();
    let (mut stream, _, _) = server.request(&mut child);
    write!(
        stream,
        "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{KEY}",
        KEY.len()
    )
    .unwrap();
    drop(stream);
    assert_eq!(
        result(child.wait_with_output().unwrap(), 2)["code"],
        "ERR_INVALID_INPUT"
    );
    assert_eq!(
        result(cmd.env("MEM_CURATE_MODEL", KEY).output().unwrap(), 2)["code"],
        "ERR_INVALID_INPUT"
    );
    server.no_request();
    assert!(!String::from_utf8_lossy(&mem.db()).contains(KEY));
    let kernel = mem.kernel();
    assert!(
        kernel
            .read_curation_state(&ScopeId::parse("repo:curate").unwrap())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        kernel.curation_spend_since(EpochMs(0)).unwrap().run_count,
        1
    );
}

#[test]
fn billed_failures_settle_once_without_advancing() {
    let mem = Mem::new();
    mem.ingest("routine check");
    let server = Server::new();
    let redirect = Server::new();
    let mut expected = 0;
    for (i, scenario) in ["malformed", "validation", "large", "timeout", "redirect"]
        .iter()
        .enumerate()
    {
        let mut cmd = mem.configured(&server, "openai", "digest");
        let bound = result(
            mem.configured(&server, "openai", "digest")
                .arg("--dry-run")
                .output()
                .unwrap(),
            2,
        )["upper_bound_micros"]
            .as_u64()
            .unwrap();
        if *scenario == "timeout" {
            cmd.env("MEM_CURATE_TIMEOUT_MS", "200");
        }
        let mut child = cmd.spawn().unwrap();
        let (mut stream, _, _) = server.request(&mut child);
        match *scenario {
            "malformed" => reply(stream, json!({"choices":[{"message":{"content":"{"}}]})),
            "validation" => {
                let proposal = json!({"deltas":[{
                    "stratum":"session_digest","title":"missing","body":"missing","source_ids":[]
                }]});
                reply(stream, json!({
                    "choices":[{"message":{"content":proposal.to_string()}}],
                    "usage":{"prompt_tokens":10,"completion_tokens":3}
                }));
            }
            "large" => {
                // Otherwise valid output, padded past the response limit.
                let body = json!({"choices":[{"message":{"content":"{\"deltas\":[]}"}}],
                    "padding":" ".repeat(1024 * 1024)}).to_string();
                let _ = write!(stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len());
            }
            "redirect" => write!(stream,
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: {}/redirect\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                redirect.url).unwrap(),
            "timeout" => {},
            _ => unreachable!(),
        }
        let timed_out = *scenario == "timeout";
        let error = result(
            child.wait_with_output().unwrap(),
            if timed_out { 6 } else { 2 },
        );
        if timed_out {
            assert_eq!(error["code"], "ERR_QUERY_TIMEOUT");
        }
        expected += if *scenario == "validation" { 50 } else { bound };
        let kernel = mem.kernel();
        let spend = kernel.curation_spend_since(EpochMs(0)).unwrap();
        assert_eq!(spend.run_count, i as u64 + 1);
        assert_eq!(spend.total_cost_micros, expected);
        assert!(
            kernel
                .read_curation_state(&ScopeId::parse("repo:curate").unwrap())
                .unwrap()
                .is_none()
        );
        redirect.no_request();
    }
}

#[test]
fn preview_skips_routine_prefix_without_consuming_it_or_reading_tainted_sessions() {
    let mem = Mem::new();
    let server = Server::new();
    mem.ingest_session("session:other", ["No, use the forbidden marker"]);
    mem.kernel()
        .mark_session_tainted(
            &SessionId::parse("session:other").unwrap(),
            &ScopeId::parse("repo:curate").unwrap(),
            &AuthorId::parse("alice:human").unwrap(),
            "test",
        )
        .unwrap();
    mem.ingest_session(
        "session:curate",
        (0..100).map(|n| format!("routine progress {n}")),
    );
    mem.ingest("No, use the clean correction");
    let db = mem.db();
    let preview = result(
        mem.configured(&server, "openai", "auto")
            .arg("--dry-run")
            .output()
            .unwrap(),
        2,
    );
    assert_eq!(preview["tier"], "deep_dream");
    assert_eq!(preview["batch_size"], 1);
    assert_eq!(mem.db(), db);
    server.no_request();

    let mut child = mem.configured(&server, "ollama", "digest").spawn().unwrap();
    let (stream, _, request) = server.request(&mut child);
    let text = request["messages"][0]["content"].as_str().unwrap();
    assert!(!text.contains("forbidden marker"));
    assert!(!text.contains("clean correction"));
    assert!(text.contains("routine progress 0\n"));
    reply(stream, json!({"message":{"content":"{\"deltas\":[]}"}}));
    assert_eq!(
        result(child.wait_with_output().unwrap(), 0)["batch_size"],
        100
    );
    let mut child = mem.configured(&server, "ollama", "auto").spawn().unwrap();
    let (stream, _, request) = server.request(&mut child);
    assert!(request.to_string().contains("clean correction"));
    assert!(!request.to_string().contains("routine progress"));
    reply(stream, json!({"message":{"content":"{\"deltas\":[]}"}}));
    assert_eq!(
        result(child.wait_with_output().unwrap(), 0)["batch_size"],
        1
    );
}

#[test]
fn refused_connection_releases_unsent_reservation() {
    let mem = Mem::new();
    mem.ingest("routine check");
    let server = Server::new();
    let mut cmd = mem.configured(&server, "openai", "digest");
    drop(server);
    assert_eq!(
        result(cmd.output().unwrap(), 2)["code"],
        "ERR_INVALID_INPUT"
    );
    assert_eq!(
        mem.kernel()
            .curation_spend_since(EpochMs(0))
            .unwrap()
            .run_count,
        0
    );
}

impl Mem {
    fn batch(&self, server: &Server, backend: &str) -> Command {
        let mut cmd = self.configured(server, backend, "digest");
        cmd.arg("--batch");
        cmd
    }

    fn job(&self) -> std::path::PathBuf {
        let jobs: Vec<_> = std::fs::read_dir(self.home.path().join("curation-jobs"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(jobs.len(), 1);
        jobs[0].clone()
    }

    fn spend(&self) -> cz_core::CurationBudgetSummary {
        self.kernel().curation_spend_since(EpochMs(0)).unwrap()
    }

    fn state(&self) -> Option<cz_core::CurationState> {
        self.kernel()
            .read_curation_state(&ScopeId::parse("repo:curate").unwrap())
            .unwrap()
    }
}

impl Server {
    fn get(&self, child: &mut Child, path: &str, response: Value) {
        let (stream, headers, bytes) = self.raw_request(child);
        assert!(headers.starts_with(&format!("GET {path} ")), "{headers}");
        assert!(headers.contains(KEY));
        assert!(bytes.is_empty());
        reply(stream, response);
    }

    fn submit_anthropic(&self, mem: &Mem) -> Value {
        let mut child = mem.batch(self, "anthropic").spawn().unwrap();
        let (stream, headers, request) = self.request(&mut child);
        assert!(headers.starts_with("POST /v1/messages/batches "));
        assert!(headers.contains(&format!("x-api-key: {KEY}")));
        assert_eq!(request["requests"].as_array().unwrap().len(), 1);
        let pending = std::fs::read_to_string(mem.job()).unwrap();
        assert!(!pending.contains(KEY));
        assert!(!pending.contains("alice:human"));
        assert!(!pending.contains("session:curate"));
        assert!(!pending.contains("approval"));
        assert!(!pending.contains("routine"));
        assert!(serde_json::from_str::<Value>(&pending).unwrap()["provider_job_id"].is_null());
        assert_eq!(mem.spend().run_count, 1);
        reply(
            stream,
            json!({"id":"msgbatch_1","processing_status":"in_progress"}),
        );
        let submitted = result(child.wait_with_output().unwrap(), 0);
        assert_eq!(
            submitted["upper_bound_micros"],
            mem.spend().total_cost_micros
        );
        let job = mem.job();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(job.metadata().unwrap().mode() & 0o7777, 0o600);
            assert_eq!(
                job.parent().unwrap().metadata().unwrap().mode() & 0o7777,
                0o700
            );
        }
        let bytes = std::fs::read_to_string(job).unwrap();
        assert!(!bytes.contains(KEY));
        assert_eq!(
            serde_json::from_str::<Value>(&bytes).unwrap()["provider_job_id"],
            "msgbatch_1"
        );
        request["requests"][0].clone()
    }

    fn complete_anthropic(&self, child: &mut Child, request: &Value) {
        self.get(child, "/v1/messages/batches/msgbatch_1",
            json!({"id":"msgbatch_1","processing_status":"ended","results_url":"https://example.invalid/ignored"}));
        self.get(child, "/v1/messages/batches/msgbatch_1/results",
            json!({"custom_id":request["custom_id"],"result":{"type":"succeeded","message":{
                "content":[{"type":"text","text":digest(&request["params"], "Batch lesson")}],
                "usage":{"input_tokens":40,"cache_read_input_tokens":20,"cache_creation_input_tokens":10,"output_tokens":8}
            }}}));
    }
}

#[test]
fn pending_batch_blocks_plain_cursor_advance_then_another_session_collects() {
    let mem = Mem::new();
    let server = Server::new();
    mem.ingest("routine check");
    let request = server.submit_anthropic(&mem);
    let pending = mem.spend();
    mem.ingest("more routine work");
    let before = mem.state();
    let plain = mem.curate().output().unwrap();
    assert_eq!(
        mem.state(),
        before,
        "routine skip moved the pending cursors"
    );
    assert_eq!(String::from_utf8_lossy(&plain.stderr).lines().count(), 1);
    assert!(String::from_utf8_lossy(&plain.stderr).contains("pending"));
    assert_eq!(result(plain, 0)["skipped"], true);
    let blocked = mem.configured(&server, "openai", "dream").output().unwrap();
    assert_eq!(result(blocked, 0)["skipped"], true);
    assert_eq!(
        result(
            mem.batch(&server, "anthropic")
                .arg("--dry-run")
                .output()
                .unwrap(),
            2
        )["batch_size"],
        2
    );
    server.no_request();
    let mut poll = mem.batch(&server, "anthropic").spawn().unwrap();
    server.get(
        &mut poll,
        "/v1/messages/batches/msgbatch_1",
        json!({"id":"msgbatch_1","processing_status":"in_progress"}),
    );
    let out = poll.wait_with_output().unwrap();
    assert!(String::from_utf8_lossy(&out.stderr).contains("pending"));
    assert_eq!(result(out, 0)["skipped"], true);
    server.no_request();
    assert_eq!(mem.spend(), pending);
    assert_eq!(mem.state(), before);
    let mut collect = mem
        .batch(&server, "anthropic")
        .env("MEM_SESSION_ID", "session:another")
        .env("MEM_CURATE_OUTPUT_USD_PER_MILLION", "500")
        .spawn()
        .unwrap();
    server.complete_anthropic(&mut collect, &request);
    let done = result(collect.wait_with_output().unwrap(), 0);
    assert_eq!(done["report"]["applied_items"].as_array().unwrap().len(), 1);
    assert!(mem.state().unwrap().last_curated_lamport_ts.0 > 0);
    assert_eq!(mem.spend().total_cost_micros, 98);
    assert_eq!(mem.spend().run_count, 1);
    server.no_request();
}

impl Server {
    fn upload(&self, child: &mut Child, mem: &Mem) -> (TcpStream, Value) {
        let (stream, headers, bytes) = self.raw_request(child);
        assert!(headers.starts_with("POST /v1/files "));
        assert!(headers.contains(&format!("Bearer {KEY}")));
        assert!(headers.contains("multipart/form-data; boundary="));
        let body = String::from_utf8(bytes).unwrap();
        assert!(body.contains("name=\"purpose\"\r\n\r\nbatch"));
        assert!(body.contains("name=\"file\""));
        let line = body.lines().find(|l| l.starts_with('{')).unwrap();
        let record: Value = serde_json::from_str(line).unwrap();
        assert_eq!(record["url"], "/v1/chat/completions");
        assert_eq!(record["method"], "POST");
        assert_eq!(record["body"]["model"], "fixture");
        assert!(!body.contains(KEY));
        assert!(mem.job().is_file());
        assert_eq!(mem.spend().run_count, 1);
        (stream, record)
    }

    fn submit_openai(&self, mem: &Mem) -> Value {
        let mut child = mem.batch(self, "openai").spawn().unwrap();
        let (stream, record) = self.upload(&mut child, mem);
        reply(stream, json!({"id":"file-in"}));
        let (stream, headers, creation) = self.request(&mut child);
        assert!(headers.starts_with("POST /v1/batches "));
        assert_eq!(
            creation,
            json!({"input_file_id":"file-in","endpoint":"/v1/chat/completions","completion_window":"24h"})
        );
        reply(stream, json!({"id":"batch_1","status":"validating"}));
        let submitted = result(child.wait_with_output().unwrap(), 0);
        assert_eq!(submitted["batch_status"], "submitted");
        record
    }

    fn complete_openai(&self, child: &mut Child, record: &Value, count: u64) {
        self.get(
            child,
            "/v1/batches/batch_1",
            json!({"id":"batch_1","status":"completed","output_file_id":"file-out"}),
        );
        self.get(child, "/v1/files/file-out/content", json!({
            "custom_id":record["custom_id"],"response":{"status_code":200,"body":{
                "usage":{"prompt_tokens":100,"prompt_tokens_details":{"cached_tokens":40},"completion_tokens":count},
                "choices":[{"message":{"content":digest(&record["body"], "Collected exactly once")}}]
            }},"error":null
        }));
    }
}

#[test]
fn openai_half_price_and_replayed_file_after_commit_are_apply_once() {
    let mem = Mem::new();
    let server = Server::new();
    mem.ingest("routine");
    let preview = |mut command: Command| {
        result(command.arg("--dry-run").output().unwrap(), 2)["upper_bound_micros"]
            .as_u64()
            .unwrap()
    };
    let normal = preview(mem.configured(&server, "openai", "digest"));
    let half = preview(mem.batch(&server, "openai"));
    assert_eq!(half, normal.div_ceil(2));
    assert_eq!(
        result(
            mem.batch(&server, "openai")
                .args(["--budget-usd", "0.000001"])
                .output()
                .unwrap(),
            6
        )["code"],
        "ERR_BUDGET_EXCEEDED"
    );
    server.no_request();
    let record = server.submit_openai(&mem);
    assert_eq!(mem.spend().total_cost_micros, half);
    let job = mem.job();
    let backup = mem.home.path().join("before-cleanup");
    std::fs::copy(&job, &backup).unwrap();
    let mut poll = mem.batch(&server, "openai").spawn().unwrap();
    server.get(
        &mut poll,
        "/v1/batches/batch_1",
        json!({"id":"batch_1","status":"finalizing"}),
    );
    assert_eq!(result(poll.wait_with_output().unwrap(), 0)["skipped"], true);
    server.no_request();
    let mut collect = mem
        .batch(&server, "openai")
        .env_remove("MEM_CURATE_INPUT_USD_PER_MILLION")
        .spawn()
        .unwrap();
    server.complete_openai(&mut collect, &record, 30);
    let done = result(collect.wait_with_output().unwrap(), 0);
    assert_eq!(done["report"]["applied_items"].as_array().unwrap().len(), 1);
    assert!(!job.exists());
    let after = mem.spend();
    assert_eq!((after.run_count, after.total_cost_micros), (1, 220));
    let state = mem.state().unwrap();
    // Restore the exact file that would remain if killed after SQLite commit.
    std::fs::copy(&backup, &job).unwrap();
    let mut again = mem.batch(&server, "openai").spawn().unwrap();
    server.complete_openai(&mut again, &record, 999);
    let replay = result(again.wait_with_output().unwrap(), 0);
    assert_eq!(replay["skipped"], true);
    assert!(replay.get("report").is_none());
    assert_eq!(mem.spend(), after);
    assert_eq!(mem.state().unwrap(), state);
    assert!(!job.exists());
    assert_eq!(
        result(mem.batch(&server, "openai").output().unwrap(), 0)["skipped"],
        true
    );
    server.no_request();
}

#[test]
fn ambiguous_creation_is_never_resubmitted_but_does_not_hold_the_scope() {
    let mem = Mem::new();
    mem.ingest("routine");
    let server = Server::new();
    let mut submission = mem.batch(&server, "anthropic").spawn().unwrap();
    let (stream, _, _) = server.request(&mut submission);
    let reservation = mem.spend();
    reply(stream, json!({"id":KEY}));
    assert_eq!(
        result(submission.wait_with_output().unwrap(), 2)["code"],
        "ERR_INVALID_INPUT"
    );
    let file = std::fs::read_to_string(mem.job()).unwrap();
    assert!(!file.contains(KEY));
    assert!(serde_json::from_str::<Value>(&file).unwrap()["provider_job_id"].is_null());
    let retry = mem
        .batch(&server, "anthropic")
        .env("MEM_CURATE_TIMEOUT_MS", "150")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&retry.stderr).contains("unresolved"));
    assert_eq!(result(retry, 0)["skipped"], true);
    server.no_request();
    assert_eq!(mem.spend(), reservation);
    assert!(mem.state().is_none());
    assert_eq!(result(mem.curate().output().unwrap(), 0)["skipped"], true);
    assert!(mem.state().unwrap().surprise_watermark_ts.0 > 0);
}

#[test]
fn only_an_unsent_creation_releases_spend_and_provider_failure_keeps_cursors() {
    let mem = Mem::new();
    mem.ingest("routine");
    let server = Server::new();
    let mut upload = mem.batch(&server, "openai").spawn().unwrap();
    let (stream, _) = server.upload(&mut upload, &mem);
    reply(stream, json!({"error":"file rejected"}));
    assert_eq!(
        result(upload.wait_with_output().unwrap(), 2)["code"],
        "ERR_INVALID_INPUT"
    );
    server.no_request();
    assert_eq!(mem.spend().run_count, 0);
    for (i, status) in ["errored", "expired", "canceled"].into_iter().enumerate() {
        let mut submit = mem.batch(&server, "anthropic").spawn().unwrap();
        let (stream, _, _) = server.request(&mut submit);
        reply(stream, json!({"id":"msgbatch_1"}));
        result(submit.wait_with_output().unwrap(), 0);
        let reserved = mem.spend();
        assert_eq!(reserved.run_count, i as u64 + 1);
        let mut poll = mem.batch(&server, "anthropic").spawn().unwrap();
        server.get(
            &mut poll,
            "/v1/messages/batches/msgbatch_1",
            json!({"id":"msgbatch_1","processing_status":"ended","request_counts":{(status):1}}),
        );
        assert_eq!(
            result(poll.wait_with_output().unwrap(), 2)["code"],
            "ERR_INVALID_INPUT"
        );
        assert!(mem.state().is_none());
        assert_eq!(mem.spend(), reserved);
        server.no_request();
    }
}

#[test]
fn expired_local_window_allows_plain_run_and_late_result_only_charges() {
    let mem = Mem::new();
    let server = Server::new();
    mem.ingest("routine");
    let request = server.submit_anthropic(&mem);
    std::fs::File::open(mem.job())
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH)
        .unwrap();
    let plain = mem.curate().output().unwrap();
    assert!(String::from_utf8_lossy(&plain.stderr).contains("24-hour"));
    result(plain, 0);
    let state = mem.state().unwrap();
    assert!(state.surprise_watermark_ts.0 > 0);
    let mut late = mem.batch(&server, "anthropic").spawn().unwrap();
    server.complete_anthropic(&mut late, &request);
    let output = late.wait_with_output().unwrap();
    assert!(String::from_utf8_lossy(&output.stderr).contains("no deltas"));
    assert_eq!(result(output, 5)["code"], "ERR_CONFLICT");
    assert_eq!(mem.state().unwrap(), state);
    assert_eq!(
        (mem.spend().run_count, mem.spend().total_cost_micros),
        (1, 98)
    );
    server.no_request();
}

#[test]
fn collection_revalidates_session_taint_and_endpoint() {
    let mem = Mem::new();
    let server = Server::new();
    mem.ingest("routine");
    let request = server.submit_anthropic(&mem);
    let foreign = Server::new();
    assert_eq!(
        result(mem.batch(&foreign, "anthropic").output().unwrap(), 0)["skipped"],
        true
    );
    foreign.no_request();
    server.no_request();
    mem.kernel()
        .mark_session_tainted(
            &SessionId::parse("session:curate").unwrap(),
            &ScopeId::parse("repo:curate").unwrap(),
            &AuthorId::parse("alice:human").unwrap(),
            "new taint",
        )
        .unwrap();
    let mut collect = mem
        .batch(&server, "anthropic")
        .env("MEM_SESSION_ID", "session:clean")
        .spawn()
        .unwrap();
    server.complete_anthropic(&mut collect, &request);
    let out = collect.wait_with_output().unwrap();
    assert!(String::from_utf8_lossy(&out.stderr).contains("no deltas"));
    // The collector is authorized. The proposal now cites invalid evidence.
    let failure = result(out, 2);
    assert_eq!(failure["code"], "ERR_INVALID_INPUT");
    assert!(failure["message"].as_str().unwrap().contains("tainted"));
    assert!(mem.state().is_none());
    assert_eq!(
        (mem.spend().run_count, mem.spend().total_cost_micros),
        (1, 98)
    );
}

#[cfg(unix)]
#[test]
fn unsafe_corrupt_and_foreign_jobs_are_isolated() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let mem = Mem::new();
    let other = Mem::new();
    let server = Server::new();
    for home in [&mem, &other] {
        home.ingest("routine");
    }
    let request = server.submit_anthropic(&mem);
    server.submit_anthropic(&other);
    let original = mem.job();
    let dir = original.parent().unwrap();
    let foreign = other.job();
    std::fs::copy(&foreign, dir.join(foreign.file_name().unwrap())).unwrap();
    let corrupt = dir.join("corrupt.json");
    std::fs::write(&corrupt, "{").unwrap();
    std::fs::set_permissions(&corrupt, std::fs::Permissions::from_mode(0o600)).unwrap();
    let unsafe_path = dir.join("public.json");
    std::fs::copy(&original, &unsafe_path).unwrap();
    std::fs::set_permissions(&unsafe_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    symlink(&original, dir.join("unsafe.json")).unwrap();
    let mut collect = mem.batch(&server, "anthropic").spawn().unwrap();
    server.complete_anthropic(&mut collect, &request);
    let out = collect.wait_with_output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stderr)
            .matches("ignored")
            .count(),
        4
    );
    assert_eq!(
        result(out, 0)["report"]["applied_items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(!original.exists());
    assert!(unsafe_path.exists());
    assert_eq!(mem.spend().run_count, 1);
    assert!(other.state().is_none());
    server.no_request();
}

#[test]
fn pending_reservation_ages_from_submission_and_uses_the_rolling_cap() {
    use cz_core::{CurationTier, CurationUsage, KernelError, ReserveCurationRunRequest};
    let mem = Mem::new();
    let server = Server::new();
    mem.ingest("routine");
    server.submit_anthropic(&mem);
    let kernel = mem.kernel();
    let submitted = mem
        .job()
        .metadata()
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let request = ReserveCurationRunRequest {
        ctx: ctx(Some("session:another"), chain("repo:curate", &[])),
        scope_id: ScopeId::parse("repo:curate").unwrap(),
        tier: CurationTier::Digest,
        model_id: "fixture".into(),
        reasoning_effort: None,
        upper_bound: CurationUsage {
            estimated_cost_micros: 1,
            ..Default::default()
        },
        per_run_cap_micros: 1,
        rolling_24h_cap_micros: 1,
    };
    kernel.clock().set_now_ms(submitted + 23 * 3_600_000);
    assert!(matches!(
        kernel.reserve_curation_run(request.clone()),
        Err(KernelError::BudgetExceeded(_))
    ));
    kernel.clock().advance_ms(2 * 3_600_000);
    let id = kernel.reserve_curation_run(request.clone()).unwrap();
    assert!(
        kernel
            .release_unsent_curation_run(&request.ctx, &id)
            .unwrap()
    );
    assert_eq!(mem.spend().run_count, 1);
}

fn seed_children(mem: &Mem) {
    use cz_core::{CurationEventsRequest, EnsureScopeRequest, LamportTs, SaveItemRequest};
    mem.ingest("routine work");
    let kernel = mem.kernel();
    let parent = "repo:curate";
    let event = kernel
        .list_curation_events(CurationEventsRequest {
            ctx: ctx(Some("seed"), chain(parent, &[])),
            scope_chain: chain(parent, &[]),
            since_lamport_ts: LamportTs::ZERO,
            limit: 1,
        })
        .unwrap()
        .remove(0);
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: ScopeId::parse("learnings:global").unwrap(),
            parent_id: None,
            ephemeral: false,
            protected: true,
        })
        .unwrap();
    for (scope, owner) in [
        ("ws:a", parent),
        ("ws:b", parent),
        ("ws:unbound", parent),
        ("ws:grandchild", "ws:a"),
    ] {
        ensure_scope(&kernel, scope, Some(owner));
        let writer = ctx(Some("seed"), chain(scope, &[]));
        kernel
            .save_item(SaveItemRequest {
                root_id: Some(format!("root-{scope}")),
                kind: "playbook".into(),
                body: "retry with jitter".into(),
                source_ids: vec![event.id.to_string()],
                ..item_request(&writer, scope, "Bounded retry")
            })
            .unwrap();
    }
}

#[test]
fn bound_children_promote_only_to_bound_targets_and_warn_once_without_children() {
    let mem = Mem::new();
    seed_children(&mem);
    let server = Server::new();
    let mut run = mem
        .configured(&server, "ollama", "digest")
        .arg("--include-children")
        .spawn()
        .unwrap();
    let (stream, _, request) = server.request(&mut run);
    reply(
        stream,
        json!({"message":{"content":digest(&request,"parent digest")}}),
    );
    let out = run.wait_with_output().unwrap();
    let warning = String::from_utf8_lossy(&out.stderr);
    assert_eq!(warning.lines().count(), 1);
    assert!(warning.contains("MEM_EXTRA_ROOTS"));
    assert_eq!(
        result(out, 0)["report"]["applied_items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let inbox = || result(mem.command().args(["inbox", "--json"]).output().unwrap(), 0);
    let promote = |roots: &str| {
        result(
            mem.curate()
                .env("MEM_EXTRA_ROOTS", roots)
                .arg("--include-children")
                .output()
                .unwrap(),
            0,
        )
    };
    let one = promote("ws:a,ws:grandchild");
    assert!(
        one["promotions"]["applied_items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let local = promote("ws:a,ws:b");
    assert_eq!(
        local["promotions"]["applied_items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(inbox(), json!([]));
    let all = "ws:a,ws:b,learnings:global";
    let shared = promote(all);
    assert_eq!(
        shared["promotions"]["quarantined_items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(inbox()[0]["scope_id"], "learnings:global");
    assert_eq!(inbox()[0]["meta"]["proposal_type"], "cross_scope_promotion");
    assert_eq!(
        promote(all)["promotions"]["skipped_duplicates"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(inbox().as_array().unwrap().len(), 1);
    assert!(mem.state().unwrap().last_rem_at.is_none());
    server.no_request();
}

#[test]
fn rem_requires_explicit_mode_and_current_authorization_for_saved_children() {
    let mem = Mem::new();
    seed_children(&mem);
    let server = Server::new();
    let roots = "ws:a,ws:b,ws:grandchild,learnings:global";
    let auto = mem
        .configured(&server, "anthropic", "auto")
        .env("MEM_EXTRA_ROOTS", roots)
        .args(["--include-children", "--dry-run"])
        .output()
        .unwrap();
    assert_ne!(result(auto, 2)["tier"], "rem_synthesis");
    let mut submit = mem
        .configured(&server, "anthropic", "rem")
        .env("MEM_EXTRA_ROOTS", roots)
        .args(["--include-children", "--batch"])
        .spawn()
        .unwrap();
    let (stream, _, request) = server.request(&mut submit);
    let params = &request["requests"][0]["params"];
    let prompt = params["messages"][0]["content"].as_str().unwrap();
    assert!(prompt.contains("ws:a") && prompt.contains("ws:b"));
    assert!(!prompt.contains("ws:unbound") && !prompt.contains("ws:grandchild"));
    assert_eq!(params["output_config"]["effort"], "high");
    reply(stream, json!({"id":"msgbatch_1"}));
    result(submit.wait_with_output().unwrap(), 0);
    let before = mem.spend();
    let denied = mem
        .batch(&server, "anthropic")
        .env("MEM_EXTRA_ROOTS", "ws:a")
        .output()
        .unwrap();
    assert_eq!(result(denied, 3)["code"], "ERR_PRIVILEGE_VIOLATION");
    server.no_request();
    assert_eq!(mem.spend(), before);
    assert!(mem.state().is_none());
    let mut collect = mem
        .batch(&server, "anthropic")
        .env("MEM_EXTRA_ROOTS", roots)
        .spawn()
        .unwrap();
    server.get(
        &mut collect,
        "/v1/messages/batches/msgbatch_1",
        json!({"id":"msgbatch_1","processing_status":"ended"}),
    );
    server.get(
        &mut collect,
        "/v1/messages/batches/msgbatch_1/results",
        json!({
            "custom_id":request["requests"][0]["custom_id"],"result":{"type":"succeeded","message":{
                "content":[{"type":"text","text":"{\"deltas\":[]}"}]
            }}
        }),
    );
    let collected = result(collect.wait_with_output().unwrap(), 0);
    assert_eq!(collected["tier"], "rem_synthesis");
    assert_eq!(
        collected["promotions"]["quarantined_items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(mem.state().unwrap().last_rem_at.is_some());
    assert_eq!(mem.spend(), before);
}

#[test]
fn helpful_item_reaches_inbox_once_after_settlement() {
    use cz_coding::{CodingHarness, GateRequest};
    let mem = Mem::new();
    let server = Server::new();
    mem.ingest("routine");
    let kernel = mem.kernel();
    let scope = "repo:curate";
    let writer = ctx(Some("session:helpful"), chain(scope, &[]));
    let title = "PgBouncer transaction pooling";
    let item = kernel
        .save_item(item_request(&writer, scope, title))
        .unwrap()
        .item;
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();
    for _ in 0..2 {
        let trace = harness
            .run_gate(GateRequest {
                ctx: writer.clone(),
                scope_chain: chain(scope, &[]),
                prompt: title.to_owned(),
                open_files: Vec::new(),
                active_resources: Vec::new(),
                force_cold_refresh: false,
                turn_id: None,
                turn_cursor: None,
                external_candidates: Vec::new(),
            })
            .unwrap();
        assert!(trace.gate_fired);
        kernel
            .record_turn_outcome(&trace.trace_id.unwrap(), &format!("Used {}", item.id))
            .unwrap();
    }
    drop(kernel);
    let request = server.submit_anthropic(&mem);
    let inbox = || result(mem.command().args(["inbox", "--json"]).output().unwrap(), 0);
    assert_eq!(inbox(), json!([]));
    let mut collect = mem.batch(&server, "anthropic").spawn().unwrap();
    server.complete_anthropic(&mut collect, &request);
    let summary = result(collect.wait_with_output().unwrap(), 0);
    assert_eq!(
        summary["outcome_reviews"]["proposed_pins"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(inbox()[0]["meta"]["proposal_type"], "pin_candidate");
    result(mem.curate().output().unwrap(), 0);
    assert_eq!(inbox().as_array().unwrap().len(), 1);
}

#[test]
fn con_11_describes_curation_configuration_and_defaults() {
    let spec = include_str!("../../../specs/01-CONTRACTS.md");
    let section = spec
        .split("### 4.5 CLI Surface & Exit Codes")
        .nth(1)
        .unwrap()
        .split("\n## ")
        .next()
        .unwrap();
    let paragraph = section
        .split("\n\n")
        .find(|p| p.contains("MEM_CURATE_BACKEND"))
        .unwrap();
    for setting in [
        "BACKEND",
        "MODEL",
        "DIGEST_MODEL",
        "DREAM_MODEL",
        "POST_MORTEM_MODEL",
        "REM_MODEL",
        "URL",
        "API_KEY",
        "TIMEOUT_MS",
        "INPUT_USD_PER_MILLION",
        "CACHED_INPUT_USD_PER_MILLION",
        "OUTPUT_USD_PER_MILLION",
        "BUDGET_USD",
        "24H_BUDGET_USD",
    ] {
        assert!(
            paragraph.contains(&format!("`MEM_CURATE_{setting}`")),
            "{setting}"
        );
    }
    for default in [
        cz_coding::DEFAULT_SESSION_RUN_CAP_MICROS,
        cz_coding::DEFAULT_REM_RUN_CAP_MICROS,
        cz_coding::DEFAULT_ROLLING_CAP_MICROS,
    ] {
        assert!(paragraph.contains(&format!("${:.2}", default as f64 / 1_000_000.)));
    }
    for term in [
        "60000",
        "https://api.openai.com",
        "https://api.anthropic.com",
        "https://generativelanguage.googleapis.com",
        "http://127.0.0.1:11434",
        "50%",
        "--batch",
        "MEM_EXTRA_ROOTS",
        "direct child",
        "continues on the parent",
    ] {
        assert!(paragraph.contains(term), "{term}");
    }
}

#[test]
fn simultaneous_collectors_share_one_receipt_and_one_digest() {
    let mem = Mem::new();
    let server = Server::new();
    mem.ingest("routine");
    let record = server.submit_openai(&mem);
    let mut first = mem.batch(&server, "openai").spawn().unwrap();
    let (stream, headers, _) = server.raw_request(&mut first);
    assert!(headers.starts_with("GET /v1/batches/batch_1 "));
    let mut second = mem.batch(&server, "openai").spawn().unwrap();
    server.complete_openai(&mut second, &record, 30);
    let done = result(second.wait_with_output().unwrap(), 0);
    assert_eq!(done["report"]["applied_items"].as_array().unwrap().len(), 1);
    reply(
        stream,
        json!({"id":"batch_1","status":"completed","output_file_id":"file-out"}),
    );
    server.get(
        &mut first,
        "/v1/files/file-out/content",
        json!({
            "custom_id":record["custom_id"],"response":{"status_code":200,"body":{
                "usage":{"prompt_tokens":100,"completion_tokens":999},
                "choices":[{"message":{"content":digest(&record["body"], "Duplicate")}}]
            }}
        }),
    );
    assert_eq!(
        result(first.wait_with_output().unwrap(), 0)["skipped"],
        true
    );
    assert_eq!(
        (mem.spend().run_count, mem.spend().total_cost_micros),
        (1, 220)
    );
    let scope = chain("repo:curate", &[]);
    let items = mem
        .kernel()
        .list_curation_items(cz_core::CurationItemsRequest {
            ctx: ctx(Some("session:curate"), scope.clone()),
            scope_chain: scope,
            limit: 10,
        })
        .unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].body, "Collected exactly once");
    server.no_request();
}

#[test]
fn corrupt_receipt_never_recreates_the_same_paid_batch() {
    let mem = Mem::new();
    let server = Server::new();
    mem.ingest("routine");
    server.submit_anthropic(&mem);
    let spend = mem.spend();
    std::fs::write(mem.job(), "{").unwrap();
    let retry = mem
        .batch(&server, "anthropic")
        .env("MEM_CURATE_TIMEOUT_MS", "150")
        .output()
        .unwrap();
    server.no_request();
    assert_eq!(result(retry, 0)["skipped"], true);
    assert_eq!(mem.spend(), spend);
    assert!(mem.state().is_none());
}

#[test]
fn newly_tainted_collector_cannot_write_even_with_clean_evidence() {
    let mem = Mem::new();
    let server = Server::new();
    mem.ingest("routine");
    let request = server.submit_anthropic(&mem);
    let mut collect = mem
        .batch(&server, "anthropic")
        .env("MEM_SESSION_ID", "session:collector")
        .spawn()
        .unwrap();
    let (stream, headers, _) = server.raw_request(&mut collect);
    assert!(headers.starts_with("GET /v1/messages/batches/msgbatch_1 "));
    mem.kernel()
        .mark_session_tainted(
            &SessionId::parse("session:collector").unwrap(),
            &ScopeId::parse("repo:curate").unwrap(),
            &AuthorId::parse("alice:human").unwrap(),
            "new taint",
        )
        .unwrap();
    reply(
        stream,
        json!({"id":"msgbatch_1","processing_status":"ended","results_url":"https://example.invalid/ignored"}),
    );
    server.get(
        &mut collect,
        "/v1/messages/batches/msgbatch_1/results",
        json!({"custom_id":request["custom_id"],"result":{"type":"succeeded","message":{
            "content":[{"type":"text","text":digest(&request["params"], "Batch lesson")}],
            "usage":{"input_tokens":40,"cache_read_input_tokens":20,"cache_creation_input_tokens":10,"output_tokens":8}
        }}}),
    );
    let out = collect.wait_with_output().unwrap();
    assert!(String::from_utf8_lossy(&out.stderr).contains("no deltas"));
    assert_eq!(result(out, 3)["code"], "ERR_PRIVILEGE_VIOLATION");
    assert!(mem.state().is_none());
    assert_eq!(
        (mem.spend().run_count, mem.spend().total_cost_micros),
        (1, 98)
    );
}

fn lookup_launch(mem: &Mem, server: &Server, backend: &str) -> cz_cli::LaunchConfig {
    cz_cli::LaunchConfig::from_lookup(&Default::default(), Some(mem.home.path()), None, |key| {
        Some(
            match key {
                "MEM_HOME" => mem.home.path().to_str()?,
                "MEM_AUTHOR" => "alice:human",
                "MEM_SCOPE" => "repo:curate",
                "MEM_SESSION_ID" => "session:curate",
                "MEM_CURATE_BACKEND" => backend,
                "MEM_CURATE_URL" => &server.url,
                "MEM_CURATE_API_KEY" => KEY,
                "MEM_CURATE_MODEL" => "shared",
                "MEM_CURATE_DIGEST_MODEL" => "tier-model",
                "MEM_CURATE_DREAM_TIMEOUT_MS" => "bad",
                "MEM_CURATE_INPUT_USD_PER_MILLION"
                | "MEM_CURATE_CACHED_INPUT_USD_PER_MILLION"
                | "MEM_CURATE_OUTPUT_USD_PER_MILLION" => "1",
                _ => return None,
            }
            .to_owned(),
        )
    })
    .unwrap()
}

fn run_lookup(mem: &Mem, launch: &cz_cli::LaunchConfig, args: &[&str]) -> (u8, Value) {
    let cli =
        cz_cli::Cli::try_parse_from(["mem", "--json"].into_iter().chain(args.iter().copied()))
            .unwrap();
    let mut io =
        cz_cli::BufferedCliIo::with_stdin("{\"title\":\"test\",\"body\":\"routine check\"}\n");
    let code = cz_cli::run_cli_with_kernel(
        &mem.kernel(),
        cli,
        launch,
        &mut io.as_io(),
        &mut cz_cli::ScriptedTtyApproval::Unattended,
    );
    (code, serde_json::from_slice(&io.stdout).unwrap())
}

#[test]
fn lookup_sends_tier_model_to_paid_and_zero_budget_local_providers() {
    for backend in ["openai", "ollama"] {
        let mem = Mem::new();
        let server = Server::new();
        let launch = lookup_launch(&mem, &server, backend);
        let debug = format!("{launch:?}");
        assert!(!debug.contains(KEY) && !debug.contains(&server.url));
        assert_eq!(
            run_lookup(&mem, &launch, &["ingest", "--channel", "jsonl"]).0,
            0
        );
        let mut args = vec!["curate", "--mode", "digest"];
        if backend == "ollama" {
            args.extend(["--budget-usd", "0"]);
        }
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                let deadline = std::time::Instant::now() + Duration::from_secs(3);
                while std::time::Instant::now() < deadline {
                    if let Ok((stream, _)) = server.listener.accept() {
                        let (stream, _, bytes) = read_request(stream);
                        let request: Value = serde_json::from_slice(&bytes).unwrap();
                        assert_eq!(request["model"], "tier-model");
                        let content = digest(&request, "Saved routine check");
                        reply(stream, if backend == "ollama" {
                            json!({"message":{"content":content},"done":true,"prompt_eval_count":10,"eval_count":5})
                        } else {
                            json!({"choices":[{"message":{"content":content}}],"usage":{"prompt_tokens":10,"completion_tokens":5}})
                        });
                        return true;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                false
            });
            let (code, output) = run_lookup(&mem, &launch, &args);
            assert_eq!(code, 0, "{output}");
            assert!(worker.join().unwrap(), "no provider request");
        });
    }
}

#[test]
fn lookup_zero_budget_denies_paid_calls_before_network() {
    let mem = Mem::new();
    let server = Server::new();
    let launch = lookup_launch(&mem, &server, "openai");
    assert_eq!(
        run_lookup(&mem, &launch, &["ingest", "--channel", "jsonl"]).0,
        0
    );
    let mut args = vec!["curate", "--mode", "digest", "--budget-usd", "0"];
    for batch in [false, true] {
        if batch {
            args.push("--batch");
        }
        let (code, error) = run_lookup(&mem, &launch, &args);
        assert_eq!(code, 6, "{error}");
        assert_eq!(error["code"], "ERR_BUDGET_EXCEEDED");
        server.no_request();
    }
}

#[test]
fn standalone_curate_skips_previews_and_applies_digest() {
    let mem = Mem::new();
    let server = Server::new();
    mem.ingest("routine work");
    let mut auto = mem.curate();
    auto.env_remove("MEM_SESSION_ID");
    let db = mem.db();
    assert_eq!(result(auto.output().unwrap(), 0)["skipped"], true);
    assert_ne!(mem.db(), db);
    assert_eq!(mem.spend().run_count, 0);
    assert_eq!(
        result(auto.args(["--scope", "other"]).output().unwrap(), 3)["code"],
        "ERR_PRIVILEGE_VIOLATION"
    );

    let digest_cmd = || {
        let mut cmd = mem.configured(&server, "ollama", "digest");
        cmd.env_remove("MEM_SESSION_ID");
        cmd
    };
    let db = mem.db();
    let preview = result(digest_cmd().arg("--dry-run").output().unwrap(), 2);
    assert_eq!(preview["batch_size"], 1);
    assert_eq!(mem.db(), db);
    server.no_request();

    mem.kernel()
        .mark_session_tainted(
            &SessionId::parse("session:tainted").unwrap(),
            &ScopeId::parse("repo:curate").unwrap(),
            &AuthorId::parse("alice:human").unwrap(),
            "test taint",
        )
        .unwrap();
    let tainted = digest_cmd()
        .env("MEM_SESSION_ID", "session:tainted")
        .output()
        .unwrap();
    assert_eq!(result(tainted, 3)["code"], "ERR_PRIVILEGE_VIOLATION");
    server.no_request();
    assert_eq!(mem.state().unwrap().last_curated_lamport_ts.0, 0);

    let mut child = digest_cmd().spawn().unwrap();
    let (stream, _, request) = server.request(&mut child);
    reply(
        stream,
        json!({"message":{"content":digest(&request, "Standalone digest")}}),
    );
    let summary = result(child.wait_with_output().unwrap(), 0);
    assert_eq!(
        summary["report"]["applied_items"].as_array().unwrap().len(),
        1
    );
    assert!(mem.state().unwrap().last_curated_lamport_ts.0 > 0);
}

fn refuse(mut stream: TcpStream, status: u16) {
    write!(
        stream,
        "HTTP/1.1 {status} Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{KEY}",
        KEY.len()
    )
    .unwrap();
}

#[test]
fn post_refusals_release_spend_but_ambiguous_statuses_keep_it() {
    let mem = Mem::new();
    let server = Server::new();
    mem.ingest("routine");
    for status in [400, 401, 403, 404, 405, 413, 415, 422, 429, 408, 409, 500] {
        let before = mem.spend();
        let mut child = mem.configured(&server, "openai", "digest").spawn().unwrap();
        let (stream, _, _) = server.request(&mut child);
        let reserved = mem.spend();
        assert!(reserved.total_cost_micros > before.total_cost_micros);
        refuse(stream, status);
        assert_eq!(
            result(child.wait_with_output().unwrap(), 2)["code"],
            "ERR_INVALID_INPUT"
        );
        assert_eq!(
            mem.spend(),
            if matches!(status, 408 | 409 | 500) {
                reserved
            } else {
                before
            },
            "status {status}"
        );
        assert!(mem.state().is_none());
        assert!(!mem.home.path().join("curation-jobs").exists());
    }
}

#[test]
fn standalone_batch_retries_refused_creation_and_collects_after_poll_refusal() {
    let mem = Mem::new();
    let server = Server::new();
    mem.ingest("routine");
    let mut batch = mem.batch(&server, "anthropic");
    batch
        .env_remove("MEM_SESSION_ID")
        .env("MEM_CURATE_API_KEY", "wrong-key");
    let before = mem.spend();
    let mut child = batch.spawn().unwrap();
    let (stream, headers, _) = server.request(&mut child);
    assert!(headers.starts_with("POST /v1/messages/batches "));
    assert!(headers.contains("x-api-key: wrong-key"));
    refuse(stream, 401);
    let output = child.wait_with_output().unwrap();
    assert!(!String::from_utf8_lossy(&output.stdout).contains("wrong-key"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("wrong-key"));
    assert_eq!(result(output, 2)["code"], "ERR_INVALID_INPUT");
    assert_eq!(mem.spend(), before);
    assert_eq!(
        std::fs::read_dir(mem.home.path().join("curation-jobs"))
            .unwrap()
            .count(),
        0
    );

    let mut child = batch.env("MEM_CURATE_API_KEY", KEY).spawn().unwrap();
    let (stream, headers, request) = server.request(&mut child);
    assert!(headers.contains(KEY));
    reply(stream, json!({"id":"msgbatch_1"}));
    assert_eq!(
        result(child.wait_with_output().unwrap(), 0)["batch_status"],
        "submitted"
    );
    let job = mem.job();
    let saved = std::fs::read_to_string(&job).unwrap();
    assert!(!saved.contains(KEY));
    let reserved = mem.spend();
    assert!(reserved.total_cost_micros > before.total_cost_micros);
    let mut child = batch.spawn().unwrap();
    let (stream, headers, _) = server.raw_request(&mut child);
    assert!(headers.starts_with("GET /v1/messages/batches/msgbatch_1 "));
    refuse(stream, 401);
    assert_eq!(
        result(child.wait_with_output().unwrap(), 2)["code"],
        "ERR_INVALID_INPUT"
    );
    assert_eq!(mem.spend(), reserved);
    assert_eq!(std::fs::read_to_string(&job).unwrap(), saved);
    assert!(mem.state().is_none());

    let mut child = batch.spawn().unwrap();
    server.complete_anthropic(&mut child, &request["requests"][0]);
    let summary = result(child.wait_with_output().unwrap(), 0);
    assert_eq!(summary["batch_status"], "collected");
    assert_eq!(
        summary["report"]["applied_items"].as_array().unwrap().len(),
        1
    );
    assert_eq!(mem.spend().run_count, 1);
    assert!(!job.exists());
    let db = mem.db();
    for key in [KEY, "wrong-key"] {
        assert!(!String::from_utf8_lossy(&db).contains(key));
    }
}

#[test]
fn ambiguous_batch_creation_keeps_file_and_reservation() {
    for timeout in [false, true] {
        let mem = Mem::new();
        let server = Server::new();
        mem.ingest("routine");
        let mut child = mem
            .batch(&server, "anthropic")
            .env("MEM_CURATE_TIMEOUT_MS", "500")
            .spawn()
            .unwrap();
        let (stream, _, _) = server.request(&mut child);
        let reserved = mem.spend();
        let job = mem.job();
        let saved = std::fs::read_to_string(&job).unwrap();
        assert!(!saved.contains(KEY));
        assert!(reserved.total_cost_micros > 0);
        if timeout {
            let error = result(child.wait_with_output().unwrap(), 6);
            assert_eq!(error["code"], "ERR_QUERY_TIMEOUT");
            drop(stream);
        } else {
            refuse(stream, 500);
            assert_eq!(
                result(child.wait_with_output().unwrap(), 2)["code"],
                "ERR_INVALID_INPUT"
            );
        }
        assert_eq!(mem.spend(), reserved);
        assert_eq!(std::fs::read_to_string(&job).unwrap(), saved);
        assert!(mem.state().is_none());
    }
}

#[test]
fn ollama_requests_full_prompt_and_refusal_keeps_cursor() {
    let mem = Mem::new();
    let server = Server::new();
    mem.ingest_session(
        "session:writer",
        (0..20).map(|n| format!("routine {n} {}", "évidence ".repeat(120))),
    );
    let mut child = mem.configured(&server, "ollama", "digest").spawn().unwrap();
    let (stream, _, request) = server.request(&mut child);
    refuse(stream, 400);
    assert_eq!(
        result(child.wait_with_output().unwrap(), 2)["code"],
        "ERR_INVALID_INPUT"
    );
    assert!(mem.state().is_none());
    let scope = chain("repo:curate", &[]);
    assert!(
        mem.kernel()
            .list_curation_items(cz_core::CurationItemsRequest {
                ctx: ctx(Some("reader"), scope.clone()),
                scope_chain: scope,
                limit: 10,
            })
            .unwrap()
            .is_empty()
    );
    let prompt = request["messages"][0]["content"].as_str().unwrap();
    assert!(prompt.len() > 4096 * 3);
    assert_eq!(request["truncate"], false);
    assert_eq!(request["shift"], false);
    let options = &request["options"];
    assert_eq!(
        options["num_ctx"],
        options["num_predict"].as_u64().unwrap() + (prompt.len() as u64).div_ceil(3)
    );
}

#[test]
fn empty_semantic_lookup_emits_no_warning() {
    let mem = Mem::new();
    let server = Server::new();
    mem.ingest("routine");
    result(
        mem.command()
            .args(["embed", "sync", "--json"])
            .env("MEM_EMBED_BACKEND", "hash")
            .output()
            .unwrap(),
        0,
    );
    let mut child = mem
        .configured(&server, "ollama", "digest")
        .env("MEM_EMBED_BACKEND", "hash")
        .spawn()
        .unwrap();
    let (stream, _, request) = server.request(&mut child);
    reply(
        stream,
        json!({"message":{"content":digest(&request, "Digest without neighbours")}}),
    );
    let output = child.wait_with_output().unwrap();
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        result(output, 0)["report"]["applied_items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn tainted_session_is_refused_before_spending_or_collecting_batch() {
    let mem = Mem::new();
    let server = Server::new();
    mem.ingest("routine work");
    mem.kernel()
        .mark_session_tainted(
            &SessionId::parse("session:tainted").unwrap(),
            &ScopeId::parse("repo:curate").unwrap(),
            &AuthorId::parse("alice:human").unwrap(),
            "web tool used",
        )
        .unwrap();

    // --dry-run remains allowed from a tainted Session without network calls or writes.
    let before_spend = mem.spend();
    let before_state = mem.state();
    let preview = result(
        mem.configured(&server, "openai", "digest")
            .env("MEM_SESSION_ID", "session:tainted")
            .arg("--dry-run")
            .output()
            .unwrap(),
        2,
    );
    assert_eq!(preview["batch_size"], 1);
    server.no_request();
    assert_eq!(mem.spend(), before_spend);
    assert_eq!(mem.state(), before_state);

    // digest, dream, and auto refuse before any provider request, ledger row, or cursor move;
    // repeating a mode yields the same refusal with no side effects.
    for mode in ["digest", "dream", "auto", "digest"] {
        let output = mem
            .configured(&server, "openai", mode)
            .env("MEM_SESSION_ID", "session:tainted")
            .output()
            .unwrap();
        let err = result(output, 3);
        assert_eq!(err["code"], "ERR_PRIVILEGE_VIOLATION", "mode {mode}");
        let msg = err["message"].as_str().unwrap();
        assert!(msg.contains("tainted"), "mode {mode}: {msg}");
        assert!(msg.contains("clean Session"), "mode {mode}: {msg}");
        server.no_request();
        assert_eq!(mem.spend(), before_spend, "mode {mode}");
        assert_eq!(mem.state(), before_state, "mode {mode}");
    }

    // With a pending batch job, --batch from the tainted Session sends no request and leaves
    // the job file and its reservation untouched; a clean Session then collects and applies once.
    let request = server.submit_anthropic(&mem);
    let job = mem.job();
    let saved_job = std::fs::read_to_string(&job).unwrap();
    let reserved = mem.spend();
    let before_state = mem.state();

    let blocked = mem
        .batch(&server, "anthropic")
        .env("MEM_SESSION_ID", "session:tainted")
        .output()
        .unwrap();
    let err = result(blocked, 3);
    assert_eq!(err["code"], "ERR_PRIVILEGE_VIOLATION");
    let msg = err["message"].as_str().unwrap();
    assert!(msg.contains("tainted"), "{msg}");
    assert!(msg.contains("clean Session"), "{msg}");
    server.no_request();
    assert_eq!(mem.spend(), reserved);
    assert_eq!(mem.state(), before_state);
    assert_eq!(std::fs::read_to_string(&job).unwrap(), saved_job);

    let mut collect = mem
        .batch(&server, "anthropic")
        .env("MEM_SESSION_ID", "session:clean-collector")
        .spawn()
        .unwrap();
    server.complete_anthropic(&mut collect, &request);
    let summary = result(collect.wait_with_output().unwrap(), 0);
    assert_eq!(summary["batch_status"], "collected");
    assert_eq!(
        summary["report"]["applied_items"].as_array().unwrap().len(),
        1
    );
    assert_eq!(mem.spend().run_count, 1);
    assert!(!job.exists());
    assert!(mem.state().unwrap().last_curated_lamport_ts.0 > 0);
}

const TIGHT_USD: &str = "0.08";

fn oversized_backlog(mem: &Mem, count: usize) {
    mem.ingest_session(
        "session:curate",
        (0..count).map(|i| format!("routine check {i} {}", "x".repeat(2_000))),
    );
}

#[test]
fn oversized_backlog_drains_in_order_under_the_run_cap() {
    let mem = Mem::new();
    let server = Server::new();
    oversized_backlog(&mem, 20);
    let command = || {
        let mut cmd = mem.configured(&server, "openai", "digest");
        cmd.args(["--budget-usd", TIGHT_USD]);
        cmd
    };
    let db = mem.db();
    let preview = result(command().arg("--dry-run").output().unwrap(), 2);
    let first = preview["batch_size"].as_u64().unwrap();
    assert!((1..20).contains(&first), "{preview}");
    assert!(preview["upper_bound_micros"].as_u64().unwrap() <= 80_000);
    assert_eq!(mem.db(), db);

    let mut seen = Vec::new();
    while seen.len() < 20 {
        let mut child = command().spawn().unwrap();
        let (stream, _, request) = server.request(&mut child);
        let prompt = request["messages"][0]["content"].as_str().unwrap();
        let sent: Vec<usize> = (0..20)
            .filter(|i| prompt.contains(&format!("routine check {i} x")))
            .collect();
        reply(
            stream,
            json!({"choices":[{"message":{"content":digest(&request, "Backlog lesson")}}],
                "usage":{"prompt_tokens":100,"completion_tokens":30}}),
        );
        let summary = result(child.wait_with_output().unwrap(), 0);
        assert_eq!(summary["batch_size"], sent.len());
        assert!(summary["upper_bound_micros"].as_u64().unwrap() <= 80_000);
        assert!(!sent.is_empty());
        seen.extend(sent);
    }
    assert_eq!(seen, (0..20).collect::<Vec<_>>());
    assert_eq!(result(command().output().unwrap(), 0)["skipped"], true);
    server.no_request();
}

#[test]
fn single_event_over_the_run_cap_is_still_denied_before_network() {
    let mem = Mem::new();
    let server = Server::new();
    oversized_backlog(&mem, 3);
    let db = mem.db();
    let output = mem
        .configured(&server, "openai", "digest")
        .args(["--budget-usd", "0.001"])
        .output()
        .unwrap();
    assert_eq!(result(output, 6)["code"], "ERR_BUDGET_EXCEEDED");
    server.no_request();
    assert_eq!(mem.db(), db);
}

#[test]
fn trimmed_batch_with_ambiguous_creation_is_not_resubmitted() {
    let mem = Mem::new();
    let server = Server::new();
    oversized_backlog(&mem, 20);
    let command = || {
        let mut cmd = mem.batch(&server, "anthropic");
        cmd.args(["--budget-usd", "0.04"]);
        cmd
    };
    let size = result(command().arg("--dry-run").output().unwrap(), 2)["batch_size"]
        .as_u64()
        .unwrap();
    assert!((1..20).contains(&size));
    let mut child = command().spawn().unwrap();
    let (stream, _, _) = server.request(&mut child);
    drop(stream);
    assert!(!child.wait_with_output().unwrap().status.success());
    let spent = mem.spend();
    assert_eq!(spent.run_count, 1);
    assert_eq!(result(command().output().unwrap(), 0)["skipped"], true);
    server.no_request();
    assert_eq!(mem.spend(), spent);
}
