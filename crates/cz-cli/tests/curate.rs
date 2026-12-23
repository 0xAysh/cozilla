#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

use clap::Parser;
use cz_coding::coding_kernel_config;
use cz_core::{AuthorId, EpochMs, Kernel, ScopeId, SessionId};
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
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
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
        (stream, headers, serde_json::from_slice(&bytes).unwrap())
    }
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
            mem.curate().env_remove("MEM_SESSION_ID").output().unwrap(),
            3
        )["code"],
        "ERR_PRIVILEGE_VIOLATION"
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
    assert_eq!(
        result(cmd().arg("--batch").output().unwrap(), 2)["code"],
        "ERR_INVALID_INPUT"
    );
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
        2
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
