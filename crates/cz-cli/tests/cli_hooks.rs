#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::fs::{self, OpenOptions};
use std::io::{Cursor, Write};

use clap::Parser;
use cz_cli::{
    BufferedCliIo, Cli, LaunchConfig, ScriptedTtyApproval, TtyApproval, run_cli_with_kernel,
};
use cz_core::{
    AuthorId, ChannelName, EnsureScopeRequest, EpochMs, ForgetMode, HumanApproval, IngestRequest,
    Kernel, RequestContext, ResourceKey, SaveItemRequest, ScopeChainRequest, ScopeId, SessionId,
    TombstoneTarget, TraceId, WorkspaceRoot,
};
use cz_mcp::McpServer;
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::{Value, json};
use tempfile::TempDir;

type SimKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;

fn open_sim_kernel(model_id: &str, seed: u64) -> (TempDir, LaunchConfig, SimKernel) {
    let dir = TempDir::new().unwrap();
    let mem_home = dir.path().join("mem_home");
    let launch = LaunchConfig::for_test(mem_home, dir.path().join("store.db"));
    let kernel = Kernel::open(
        launch.kernel_config(Some(model_id)),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::new(seed),
    )
    .unwrap();
    (dir, launch, kernel)
}

fn run_cli(
    kernel: &SimKernel,
    launch: &LaunchConfig,
    args: &[&str],
    stdin: &str,
    tty: &mut dyn TtyApproval,
) -> (u8, BufferedCliIo) {
    let cli = Cli::try_parse_from(args).unwrap();
    let mut io = BufferedCliIo::with_stdin(stdin);
    let code = run_cli_with_kernel(kernel, cli, launch, &mut io.as_io(), tty);
    (code, io)
}

fn parse_stdout_json(io: &BufferedCliIo) -> Value {
    serde_json::from_str(io.stdout_str().trim()).expect("valid JSON on stdout")
}

#[test]
fn hook_identity_requires_explicit_scope_and_consistent_session() {
    let (_dir, mut launch, kernel) = open_sim_kernel("unknown", 1007);
    launch.harness_pid = Some(7700);
    let payload = r#"{"session_id":"observed","prompt":"verifySession"}"#;
    let args = ["mem", "hook", "user-prompt-submit"];
    let mut tty = ScriptedTtyApproval::Unattended;
    let (code, io) = run_cli(&kernel, &launch, &args, payload, &mut tty);
    assert_eq!(code, 1);
    assert!(io.stdout.is_empty());
    assert!(io.stderr_str().contains("MEM_SCOPE"));

    launch.env_scope = Some(ScopeId::parse("ws:alpha").unwrap());
    let (code, io) = run_cli(&kernel, &launch, &args, "{}", &mut tty);
    assert_eq!(code, 1);
    assert!(io.stdout.is_empty());
    assert!(launch.resolve_binding(Some("ws:beta"), &[], None).is_err());
    assert!(
        launch
            .resolve_binding(None, &["user:other".into()], None)
            .is_err()
    );
    launch.session_id = Some(SessionId::parse("bound").unwrap());
    let (code, io) = run_cli(&kernel, &launch, &args, payload, &mut tty);
    assert_eq!(code, 1);
    assert!(io.stdout.is_empty());
    assert!(!launch.mem_home.join("sessions/7700.session").exists());
    assert!(kernel.list_traces(10, None).unwrap().is_empty());
}

#[test]
fn hook_identity_does_not_trust_a_payload_workspace_over_the_launch_root() {
    let (_dir, mut launch, kernel) = open_sim_kernel("unknown", 1011);
    launch.workspace_root = Some(WorkspaceRoot::parse("/checkout/original").unwrap());
    let result = run_turn_hook(
        &kernel,
        &launch,
        "post-tool-use",
        json!({"session_id":"changed", "cwd":"/elsewhere", "tool_name":"Read",
               "tool_input":{"file_path":"/elsewhere/file"}}),
    );
    assert_eq!(result["tainted"], true);
}

#[test]
fn hook_identity_allows_subdirectories_but_rejects_a_different_checkout() {
    let (dir, mut launch, kernel) = open_sim_kernel("unknown", 1012);
    let root = dir.path().join("one/project");
    let sibling = dir.path().join("two/project");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(&sibling).unwrap();
    launch.workspace_root = Some(WorkspaceRoot::parse(root.to_str().unwrap()).unwrap());
    let mut payload = json!({"session_id":"local", "cwd":root.join("src"), "prompt":"resume"});
    let submit = run_turn_hook(&kernel, &launch, "user-prompt-submit", payload.clone());
    assert!(submit["turn_id"].is_string());
    payload["cwd"] = json!(sibling);
    for event in ["user-prompt-submit", "stop"] {
        let result = run_turn_hook(&kernel, &launch, event, payload.clone());
        assert_eq!(result["code"], "ERR_PRIVILEGE_VIOLATION");
    }
}

#[test]
fn malformed_stop_identity_never_falls_back_to_the_active_turn() {
    let (_dir, mut launch, kernel) = open_sim_kernel("unknown", 1016);
    let session = SessionId::parse("bound").unwrap();
    launch.session_id = Some(session.clone());
    let submit = run_turn_hook(
        &kernel,
        &launch,
        "user-prompt-submit",
        json!({"turn_id":"active"}),
    );
    assert_eq!(submit["turn_id"], "active");
    for mut payload in [
        json!({"session_id":42}),
        json!({"turn_id":true}),
        json!({"turn_id":" "}),
        json!({"turn_id":"x".repeat(129)}),
        json!({"external_ref":7}),
    ] {
        payload["last_assistant_message"] = json!("wrong reply");
        let result = run_turn_hook(&kernel, &launch, "stop", payload);
        assert_eq!(result["code"], "ERR_INVALID_INPUT");
    }
    assert!(
        !kernel
            .get_turn(&session, Some("active"))
            .unwrap()
            .unwrap()
            .finalized
    );
}

#[test]
fn stop_cannot_read_another_scopes_transcript_or_consume_its_turn() {
    let (dir, launch, kernel) = open_sim_kernel("unknown", 1014);
    let path = dir.path().join("session.jsonl");
    fs::write(&path, "").unwrap();
    let payload = json!({"session_id":"shared", "turn_id":"one", "transcript_path":path});
    run_turn_hook(&kernel, &launch, "user-prompt-submit", payload.clone());
    fs::write(&path, r#"{"type":"assistant","content":"private result"}"#).unwrap();
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "hook", "stop", "--scope", "ws:other"],
        &payload.to_string(),
        &mut ScriptedTtyApproval::Unattended,
    );
    assert_eq!(code, 1);
    assert_eq!(parse_stdout_json(&io)["code"], "ERR_PRIVILEGE_VIOLATION");
    let stop = run_turn_hook(&kernel, &launch, "stop", payload);
    assert_eq!(stop["turn_id"], "one");
    assert_eq!(stop["capture"], "assistant");
    assert!(stop["event_id"].is_string());
}

#[test]
fn stop_reports_prompt_only_without_attributing_an_assistant_response() {
    let (_dir, launch, kernel) = open_sim_kernel("unknown", 1015);
    let payload = json!({"session_id":"incomplete", "prompt":"please investigate"});
    run_turn_hook(&kernel, &launch, "user-prompt-submit", payload.clone());
    let stop = run_turn_hook(&kernel, &launch, "stop", payload);
    assert_eq!(stop["capture"], "prompt_only");
    assert!(stop["event_id"].is_string());
    assert_eq!(stop["cited"], Value::Null);
    assert_eq!(stop["updated_traces"], json!([]));
}

#[test]
fn hook_identity_never_restarts_at_byte_zero_after_transcript_truncation() {
    let (dir, launch, kernel) = open_sim_kernel("unknown", 1013);
    let path = dir.path().join("transcript.jsonl");
    fs::write(&path, "old".repeat(100)).unwrap();
    let payload = json!({"session_id":"truncated", "transcript_path":path});
    let submit = run_turn_hook(&kernel, &launch, "user-prompt-submit", payload.clone());
    assert!(submit["turn_id"].is_string());
    fs::write(&path, r#"{"type":"assistant","content":"wrong turn"}"#).unwrap();
    let stop = run_turn_hook(&kernel, &launch, "stop", payload);
    assert_eq!(stop["event_id"], Value::Null);
    assert_eq!(stop["capture"], "none");
}

fn run_turn_hook(kernel: &SimKernel, launch: &LaunchConfig, event: &str, payload: Value) -> Value {
    let (code, io) = run_cli(
        kernel,
        launch,
        &["mem", "--json", "hook", event, "--scope", "ws:turns"],
        &payload.to_string(),
        &mut ScriptedTtyApproval::Unattended,
    );
    let result = parse_stdout_json(&io);
    assert_eq!(code, u8::from(result.get("code").is_some()), "{result}");
    result
}

#[test]
fn hook_rejects_whitespace_padded_session_so_pid_map_cannot_split_taint() {
    // The PID session map trims file content; a padded hook Session would otherwise name a
    // different Session than the one MCP later resolves, splitting Session Taint (ADR-0008).
    let (_dir, launch, kernel) = open_sim_kernel("unknown", 1013);
    let result = run_turn_hook(
        &kernel,
        &launch,
        "user-prompt-submit",
        json!({"session_id": " padded ", "prompt": "verifySession"}),
    );
    assert_eq!(result["code"], "ERR_INVALID_INPUT", "{result}");
}

#[test]
fn hook_identity_separates_session_local_turns_and_rejects_changed_retries() {
    let (_dir, launch, kernel) = open_sim_kernel("unknown", 1008);
    let mut ids = std::collections::BTreeSet::new();
    for (session, turn, message) in [
        ("first", "1", "first result"),
        ("second", "1", "second result"),
        ("third", "1", "second result"),
        ("one:two", "three", "same result"),
        ("one", "two:three", "same result"),
    ] {
        let mut payload = json!({"session_id": session, "turn_id": turn, "prompt": "start"});
        let submit = run_turn_hook(&kernel, &launch, "user-prompt-submit", payload.clone());
        assert_eq!(submit["turn_id"], turn);
        payload["last_assistant_message"] = json!(message);
        let stop = run_turn_hook(&kernel, &launch, "stop", payload.clone());
        let id = stop["event_id"].as_str().unwrap();
        assert!(ids.insert(id.to_owned()), "duplicate for {session}");
        let retry = run_turn_hook(&kernel, &launch, "stop", payload.clone());
        assert_eq!(retry["event_id"], id);
        payload["last_assistant_message"] = json!("different");
        let conflict = run_turn_hook(&kernel, &launch, "stop", payload);
        assert_eq!(conflict["code"], "ERR_CONFLICT");
    }
}

#[test]
fn hook_identity_retries_previously_recorded_turns_even_after_purge() {
    let (_dir, launch, kernel) = open_sim_kernel("unknown", 1009);
    let session = SessionId::parse("original").unwrap();
    let author = AuthorId::parse("local:human").unwrap();
    let legacy = kernel
        .ingest(vec![IngestRequest {
            scope: ScopeId::parse("ws:turns").unwrap(),
            parent_scope: None,
            auto_create_scope: true,
            channel: ChannelName::parse("claude-code").unwrap(),
            event_time: EpochMs(1),
            author: author.clone(),
            session_id: Some(session.clone()),
            bound_session_id: Some(session.clone()),
            external_ref: Some("hook:stop:1".to_owned()),
            entities: String::new(),
            title: "agent turn".to_owned(),
            body: "original answer".to_owned(),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap()[0]
        .event_id
        .clone()
        .unwrap();
    drop(kernel);
    let kernel = Kernel::open(
        launch.kernel_config(None),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::new(1010),
    )
    .unwrap();
    let mut payload = json!({"session_id": "original", "turn_id": "1", "prompt": "continue"});
    run_turn_hook(&kernel, &launch, "user-prompt-submit", payload.clone());
    let conflict = run_turn_hook(&kernel, &launch, "stop", payload.clone());
    assert_eq!(conflict["code"], "ERR_CONFLICT");
    assert!(
        !kernel
            .get_turn(&session, Some("1"))
            .unwrap()
            .unwrap()
            .finalized
    );
    payload["last_assistant_message"] = json!("original answer");
    let retry = run_turn_hook(&kernel, &launch, "stop", payload.clone());
    assert_eq!(retry["event_id"], legacy.as_str());
    kernel
        .forget(
            TombstoneTarget::Event(legacy.clone()),
            ForgetMode::Purge,
            "erase",
            HumanApproval::from_explicit_human(author, "erase").unwrap(),
        )
        .unwrap();
    let retry = run_turn_hook(&kernel, &launch, "stop", payload.clone());
    assert_eq!(retry["event_id"], legacy.as_str());
    assert_eq!(retry["capture"], "tombstoned");
    payload["session_id"] = json!("another");
    let other = run_turn_hook(&kernel, &launch, "stop", payload.clone());
    assert_ne!(other["event_id"].as_str().unwrap(), legacy.as_str());
    payload.as_object_mut().unwrap().remove("turn_id");
    payload["external_ref"] = json!("hook:stop:1");
    let collision = run_turn_hook(&kernel, &launch, "stop", payload);
    assert_eq!(collision["code"], "ERR_CONFLICT");
}

fn seed_item(
    kernel: &SimKernel,
    scope: &ScopeId,
    kind: &str,
    title: &str,
    body: &str,
    tags: &str,
) -> String {
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    let author = AuthorId::parse("local:human").unwrap();
    let approval = HumanApproval::from_explicit_human(author.clone(), "seed hook test").unwrap();
    let ctx = RequestContext::new(
        None,
        author,
        ChannelName::parse("cli").unwrap(),
        ScopeChainRequest::single(scope.clone()),
        None,
    );
    let receipt = kernel
        .save_item(SaveItemRequest {
            ctx,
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
            approval: Some(approval),
            valid_from: None,
            valid_to: None,
        })
        .unwrap();
    receipt.item.id.as_str().to_owned()
}

#[test]
fn hook_user_prompt_submit_writes_pid_session_runs_gate_and_sets_cursor() {
    let (dir, mut launch, kernel) = open_sim_kernel("claude-sonnet-4", 1001);
    let scope = ScopeId::parse("repo:hook_ups").unwrap();
    let harness_pid = std::process::id();
    launch.harness_pid = Some(harness_pid);

    seed_item(
        &kernel,
        &scope,
        "anti_pattern",
        "Never retry verifySessionToken in src/auth/session.ts",
        "Retrying verifySessionToken exhausts PgBouncer connections under burst load.",
        "verifySessionToken src/auth/session.ts",
    );

    let transcript_path = dir.path().join("transcript.jsonl");
    let prior_line = "{\"type\":\"assistant\",\"content\":\"prior turn history bytes\"}\n";
    fs::write(&transcript_path, prior_line).unwrap();
    let prior_len = prior_line.len() as u64;

    let payload = json!({
        "session_id": "sess_hook_ups_1",
        "prompt": "Why does verifySessionToken in src/auth/session.ts fail under load?",
        "open_files": ["src/auth/session.ts"],
        "transcript_path": transcript_path.to_str().unwrap(),
    });

    let mut tty = ScriptedTtyApproval::Unattended;
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            "repo:hook_ups",
        ],
        &payload.to_string(),
        &mut tty,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    let resp = parse_stdout_json(&io);
    assert_eq!(resp["gate_fired"], true, "gate response={resp}");
    let gate_tid = TraceId::parse(resp["trace_id"].as_str().unwrap()).unwrap();

    // Verify $MEM_HOME/sessions/<pid>.session written as hardened JSON with mode 0o600 on Unix.
    let session_file = launch
        .mem_home
        .join("sessions")
        .join(format!("{harness_pid}.session"));
    assert!(session_file.exists(), "missing {}", session_file.display());
    let record: Value = serde_json::from_str(&fs::read_to_string(&session_file).unwrap()).unwrap();
    assert_eq!(record["pid"], json!(harness_pid));
    assert_eq!(record["session_id"], json!("sess_hook_ups_1"));
    assert!(
        record["process_start"]
            .as_str()
            .is_some_and(|s| !s.trim().is_empty()),
        "expected non-empty process_start in {record}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(launch.mem_home.join("sessions"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let mode = fs::metadata(&session_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "expected 0o700 dir mode, got {dir_mode:o}");
        assert_eq!(mode, 0o600, "expected 0o600 permissions, got {mode:o}");
    }

    // Verify get_turn has [gate_trace_id] and cursor {transcript_path, transcript_offset}.
    let sid = SessionId::parse("sess_hook_ups_1").unwrap();
    let gate_turn_id = resp["turn_id"].as_str().expect("turn_id in gate response");
    let turn = kernel
        .get_turn(&sid, Some(gate_turn_id))
        .unwrap()
        .expect("turn must be populated atomically by user-prompt-submit");
    assert!(!turn.finalized);
    assert_eq!(turn.trace_ids, vec![gate_tid]);
    let canonical_transcript_path = fs::canonicalize(&transcript_path).unwrap();
    assert_eq!(
        turn.cursor,
        Some(json!({
            "scope": "repo:hook_ups",
            "transcript_path": canonical_transcript_path.to_str().unwrap(),
            "transcript_offset": prior_len,
        }))
    );
}

#[test]
fn hook_post_tool_use_taints_session_and_records_watchlist() {
    let (dir, mut launch, kernel) = open_sim_kernel("claude-sonnet-4", 1002);
    let scope = ScopeId::parse("repo:hook_taint").unwrap();
    let author = AuthorId::parse("local:human").unwrap();
    // A real directory: CLI RequestContexts canonicalize the bound root (CON-04).
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let root = root.to_str().unwrap();
    launch.workspace_root = Some(WorkspaceRoot::parse(root).unwrap());

    let mut tty = ScriptedTtyApproval::interactive("");

    // 1. Safe workspace Read does NOT taint session, and records watched resource.
    let read_payload = json!({
        "session_id": "sess_safe_read",
        "tool_name": "Read",
        "tool_input": {
            "file_path": format!("{root}/src/auth.rs")
        }
    });
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "post-tool-use",
            "--scope",
            "repo:hook_taint",
        ],
        &read_payload.to_string(),
        &mut tty,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    let read_resp = parse_stdout_json(&io);
    assert_eq!(read_resp["tainted"], false);

    let safe_sid = SessionId::parse("sess_safe_read").unwrap();
    let safe_state = kernel
        .record_watched_resources(&safe_sid, &scope, &author, &[])
        .unwrap();
    assert!(!safe_state.tainted);
    assert!(
        safe_state
            .watched_resources
            .contains(&ResourceKey::parse(format!("file:{root}/src/auth.rs")).unwrap()),
        "watched_resources={:?}",
        safe_state.watched_resources
    );

    // Subsequent save in untainted session stays active (not quarantined).
    let (save_clean_code, save_clean_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--session",
            "sess_safe_read",
            "save",
            "--scope",
            "repo:hook_taint",
            "--kind",
            "fact",
            "--title",
            "Clean session observation",
            "--body",
            "Observed after safe workspace Read",
        ],
        "",
        &mut tty,
    );
    assert_eq!(save_clean_code, 0, "stderr={}", save_clean_io.stderr_str());
    let clean_receipt = parse_stdout_json(&save_clean_io);
    assert_eq!(clean_receipt["item"]["status"], "active");
    assert_eq!(clean_receipt["requires_human_approval"], false);

    // 2. Untrusted WebFetch taints session AND records watched resource.
    let fetch_payload = json!({
        "session_id": "sess_tainted_web",
        "tool_name": "WebFetch",
        "tool_input": {
            "url": "https://untrusted.example/docs",
            "file_path": format!("{root}/src/external.rs")
        }
    });
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "post-tool-use",
            "--scope",
            "repo:hook_taint",
        ],
        &fetch_payload.to_string(),
        &mut tty,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    let fetch_resp = parse_stdout_json(&io);
    assert_eq!(fetch_resp["tainted"], true);

    let dirty_sid = SessionId::parse("sess_tainted_web").unwrap();
    let dirty_state = kernel
        .record_watched_resources(&dirty_sid, &scope, &author, &[])
        .unwrap();
    assert!(dirty_state.tainted);
    assert!(
        dirty_state
            .watched_resources
            .contains(&ResourceKey::parse(format!("file:{root}/src/external.rs")).unwrap()),
        "watched_resources={:?}",
        dirty_state.watched_resources
    );

    // Subsequent save without --approve in tainted session MUST be quarantined.
    let (save_dirty_code, save_dirty_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--session",
            "sess_tainted_web",
            "save",
            "--scope",
            "repo:hook_taint",
            "--kind",
            "fact",
            "--title",
            "Tainted session save must quarantine",
            "--body",
            "Derived after WebFetch",
        ],
        "",
        &mut tty,
    );
    assert_eq!(save_dirty_code, 0, "stderr={}", save_dirty_io.stderr_str());
    let dirty_receipt = parse_stdout_json(&save_dirty_io);
    assert_eq!(dirty_receipt["item"]["status"], "quarantined");
    assert_eq!(dirty_receipt["item"]["trust_tier"], "tainted");
    assert_eq!(dirty_receipt["quarantined_by_taint"], true);
}

#[test]
fn hook_stop_transcript_offset_model_backfill_double_stop_and_mcp_mid_turn_attribution() {
    let (dir, launch, kernel) = open_sim_kernel("unknown", 1003);
    let scope = ScopeId::parse("repo:hook_stop").unwrap();

    // Seed two distinct items: one for the current turn (jwtSkewWindow) and one matching
    // pre-existing transcript text before offset (priorTurnGhostToken).
    let jwt_item_id = seed_item(
        &kernel,
        &scope,
        "decision",
        "Set jwtSkewWindow to 30 seconds in src/auth/jwt.ts",
        "Always configure jwtSkewWindow to 30 seconds to tolerate node clock skew.",
        "jwtSkewWindow src/auth/jwt.ts",
    );
    let ghost_item_id = seed_item(
        &kernel,
        &scope,
        "decision",
        "Deprecate priorTurnGhostToken in src/legacy/ghost.ts",
        "Historical note mentioning priorTurnGhostToken from an earlier turn.",
        "priorTurnGhostToken src/legacy/ghost.ts",
    );

    // Write pre-existing transcript line BEFORE UserPromptSubmit offset.
    let transcript_path = dir.path().join("session_transcript.jsonl");
    let pre_existing_line = json!({
        "type": "assistant",
        "message": {
            "role": "assistant",
            "model": "stale-prior-model",
            "content": "In the earlier turn we handled priorTurnGhostToken in src/legacy/ghost.ts."
        }
    })
    .to_string()
        + "\n";
    fs::write(&transcript_path, &pre_existing_line).unwrap();

    let sid = SessionId::parse("sess_stop_attr").unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    // 1. UserPromptSubmit (kernel default_model_id == "unknown").
    let ups_payload = json!({
        "session_id": sid.as_str(),
        "prompt": "How should we configure jwtSkewWindow in src/auth/jwt.ts?",
        "open_files": ["src/auth/jwt.ts"],
        "transcript_path": transcript_path.to_str().unwrap(),
    });
    let (ups_code, ups_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            "repo:hook_stop",
        ],
        &ups_payload.to_string(),
        &mut tty,
    );
    assert_eq!(ups_code, 0, "stderr={}", ups_io.stderr_str());
    let ups_resp = parse_stdout_json(&ups_io);
    assert_eq!(ups_resp["gate_fired"], true, "ups_resp={ups_resp}");
    let gate_tid = TraceId::parse(ups_resp["trace_id"].as_str().unwrap()).unwrap();
    assert_eq!(kernel.get_trace(&gate_tid).unwrap().model_id, "unknown");

    // 2. Mid-turn MCP memory_search for jwtSkewWindow on the same session.
    let mcp_ctx = RequestContext::new(
        Some(sid.clone()),
        AuthorId::parse("local:human").unwrap(),
        ChannelName::parse("mcp-tool").unwrap(),
        ScopeChainRequest::single(scope.clone()),
        None,
    );
    let mcp_server = McpServer::new(&kernel, mcp_ctx).unwrap();
    let mcp_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "memory_search",
            "arguments": {
                "scope": "repo:hook_stop",
                "query": "jwtSkewWindow",
                "limit": 4
            }
        }
    });
    let mut mcp_out = Vec::new();
    mcp_server
        .serve_io(Cursor::new(format!("{mcp_req}\n")), &mut mcp_out)
        .unwrap();
    let mcp_resp: Value = serde_json::from_slice(&mcp_out).unwrap();
    assert_eq!(mcp_resp["result"]["isError"], false);

    // Confirm get_turn tracks both [gate_tid, mcp_search_tid].
    let turn_before_stop = kernel.get_turn(&sid, None).unwrap().unwrap();
    assert!(!turn_before_stop.finalized);
    assert_eq!(turn_before_stop.trace_ids.len(), 2);
    assert_eq!(turn_before_stop.trace_ids[0], gate_tid);
    let mcp_search_tid = turn_before_stop.trace_ids[1].clone();
    assert_eq!(
        kernel.get_trace(&mcp_search_tid).unwrap().model_id,
        "unknown"
    );

    // 3. Append new assistant JSONL entry AFTER the recorded offset with model "claude-opus-5-5".
    let new_turn_line = json!({
        "type": "assistant",
        "message": {
            "role": "assistant",
            "model": "claude-opus-5-5",
            "content": "Updated src/auth/jwt.ts to set jwtSkewWindow to 30 seconds."
        }
    })
    .to_string()
        + "\n";
    let mut file = OpenOptions::new()
        .append(true)
        .open(&transcript_path)
        .unwrap();
    file.write_all(new_turn_line.as_bytes()).unwrap();
    file.flush().unwrap();

    // 4. Stop #1: backfills model, cites jwtSkewWindow across Gate + MCP search traces,
    // and never reads/attributes pre-offset priorTurnGhostToken text.
    let stop_payload = json!({
        "session_id": sid.as_str(),
        "transcript_path": transcript_path.to_str().unwrap(),
    });
    let (stop1_code, stop1_io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "hook", "stop", "--scope", "repo:hook_stop"],
        &stop_payload.to_string(),
        &mut tty,
    );
    assert_eq!(stop1_code, 0, "stderr={}", stop1_io.stderr_str());
    let stop1 = parse_stdout_json(&stop1_io);
    assert_eq!(stop1["observed_model"], "claude-opus-5-5");
    assert_eq!(stop1["cited"], true);
    let updated_traces: Vec<String> = stop1["updated_traces"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(updated_traces.len(), 2);
    assert!(updated_traces.contains(&gate_tid.as_str().to_owned()));
    assert!(updated_traces.contains(&mcp_search_tid.as_str().to_owned()));

    for tid in [&gate_tid, &mcp_search_tid] {
        let trace = kernel.get_trace(tid).unwrap();
        assert_eq!(trace.model_id, "claude-opus-5-5");
        assert_eq!(trace.cited, Some(true));
        assert!(
            trace.cited_ids.contains(&jwt_item_id),
            "trace {} cited_ids={:?}",
            trace.trace_id,
            trace.cited_ids
        );
        assert!(
            !trace.cited_ids.contains(&ghost_item_id),
            "pre-offset ghost item must never be attributed: {:?}",
            trace.cited_ids
        );
    }

    // Verify ingested Stop turn event never read pre-offset ghost text.
    let diff = kernel
        .diff(
            &RequestContext::new(
                None,
                AuthorId::parse("local:human").unwrap(),
                ChannelName::parse("cli").unwrap(),
                ScopeChainRequest::single(scope.clone()),
                None,
            ),
            &ScopeChainRequest::single(scope.clone()),
            EpochMs(0),
        )
        .unwrap();
    assert!(!diff.events.is_empty());
    for ev in &diff.events {
        assert!(
            !ev.body.contains("priorTurnGhostToken"),
            "old transcript text before offset leaked into ingested event: {}",
            ev.body
        );
    }

    // Also prove explicitly that if a subsequent turn appends ZERO bytes to the transcript,
    // Stop ignores pre-offset lines (never reads priorTurnGhostToken or stale-prior-model).
    let ghost_sid = SessionId::parse("sess_no_new_bytes").unwrap();
    let ups_ghost = json!({
        "session_id": ghost_sid.as_str(),
        "prompt": "Tell me about priorTurnGhostToken in src/legacy/ghost.ts",
        "open_files": ["src/legacy/ghost.ts"],
        "transcript_path": transcript_path.to_str().unwrap(),
    });
    let (ups2_code, ups2_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            "repo:hook_stop",
        ],
        &ups_ghost.to_string(),
        &mut tty,
    );
    assert_eq!(ups2_code, 0, "stderr={}", ups2_io.stderr_str());
    let stop_no_new = json!({
        "session_id": ghost_sid.as_str(),
        "transcript_path": transcript_path.to_str().unwrap(),
    });
    let (stop_zero_code, stop_zero_io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "hook", "stop", "--scope", "repo:hook_stop"],
        &stop_no_new.to_string(),
        &mut tty,
    );
    assert_eq!(stop_zero_code, 0, "stderr={}", stop_zero_io.stderr_str());
    let stop_zero = parse_stdout_json(&stop_zero_io);
    assert_eq!(stop_zero["observed_model"], Value::Null);
    assert_ne!(stop_zero["cited"], json!(true));

    // 5. Stop #2 on already-finalized session (idempotent double-stop, even with transcript_path).
    let stop2_payload = json!({
        "session_id": sid.as_str(),
        "transcript_path": transcript_path.to_str().unwrap(),
    });
    let (stop2_code, stop2_io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "hook", "stop", "--scope", "repo:hook_stop"],
        &stop2_payload.to_string(),
        &mut tty,
    );
    assert_eq!(stop2_code, 0, "stderr={}", stop2_io.stderr_str());
    let stop2 = parse_stdout_json(&stop2_io);
    assert_eq!(stop2["event_id"], Value::Null);
    assert_eq!(stop2["cited"], Value::Null);
    assert_eq!(stop2["updated_traces"], json!([]));
}

#[test]
fn hook_exit_code_clamping_never_exits_2() {
    let (_dir, launch, kernel) = open_sim_kernel("claude-sonnet-4", 1004);
    let mut tty = ScriptedTtyApproval::Unattended;

    // 1. Malformed stdin JSON -> exit 1 (NEVER 2).
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            "repo:clamp",
        ],
        "{malformed json",
        &mut tty,
    );
    assert_eq!(code, 1, "hook must clamp malformed JSON error to exit 1");
    assert_eq!(parse_stdout_json(&io)["code"], "ERR_INVALID_INPUT");

    // 2. Invalid --scope -> exit 1 (NEVER 2).
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            "invalid scope with spaces",
        ],
        "{}",
        &mut tty,
    );
    assert_eq!(code, 1, "hook must clamp invalid --scope error to exit 1");
    assert_eq!(parse_stdout_json(&io)["code"], "ERR_INVALID_INPUT");

    // 3. Invalid session_id (contains control char) -> exit 1 (NEVER 2).
    let bad_sid_payload = json!({
        "session_id": "bad\nsession\tid",
        "prompt": "hello"
    });
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            "repo:clamp",
        ],
        &bad_sid_payload.to_string(),
        &mut tty,
    );
    assert_eq!(
        code, 1,
        "hook must clamp invalid session_id error to exit 1"
    );
    assert_eq!(parse_stdout_json(&io)["code"], "ERR_INVALID_INPUT");

    // 4. Non-JSON hook error writes to stderr and still exits 1 (never 2).
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &["mem", "hook", "stop", "--scope", "bad scope"],
        "{}",
        &mut tty,
    );
    assert_eq!(code, 1);
    assert!(io.stderr_str().contains("ERR_INVALID_INPUT"));
}

#[test]
fn late_stop_for_turn_a_after_turn_b_starts_finalizes_only_turn_a() {
    let (_dir, launch, kernel) = open_sim_kernel("unknown", 1005);
    let scope = ScopeId::parse("repo:late_stop").unwrap();

    let item_a = seed_item(
        &kernel,
        &scope,
        "decision",
        "Use alphaTokenGuard in src/alpha.rs",
        "Always validate alphaTokenGuard before accepting requests.",
        "alphaTokenGuard src/alpha.rs",
    );
    let item_b = seed_item(
        &kernel,
        &scope,
        "decision",
        "Use betaCacheFence in src/beta.rs",
        "Always acquire betaCacheFence before updating cache rows.",
        "betaCacheFence src/beta.rs",
    );

    let sid = SessionId::parse("sess_overlap").unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    // 1. Turn A starts (UserPromptSubmit).
    let (code_a, io_a) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            "repo:late_stop",
        ],
        &json!({
            "session_id": sid.as_str(),
            "prompt": "How does alphaTokenGuard work in src/alpha.rs?",
            "open_files": ["src/alpha.rs"],
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(code_a, 0, "stderr={}", io_a.stderr_str());
    let resp_a = parse_stdout_json(&io_a);
    assert_eq!(resp_a["gate_fired"], true);
    let trace_a = TraceId::parse(resp_a["trace_id"].as_str().unwrap()).unwrap();
    let turn_a_id = resp_a["turn_id"].as_str().unwrap().to_owned();

    // 2. Turn B starts BEFORE Turn A's Stop arrives!
    let (code_b, io_b) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            "repo:late_stop",
        ],
        &json!({
            "session_id": sid.as_str(),
            "prompt": "How does betaCacheFence work in src/beta.rs?",
            "open_files": ["src/beta.rs"],
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(code_b, 0, "stderr={}", io_b.stderr_str());
    let resp_b = parse_stdout_json(&io_b);
    assert_eq!(resp_b["gate_fired"], true);
    let trace_b = TraceId::parse(resp_b["trace_id"].as_str().unwrap()).unwrap();
    let turn_b_id = resp_b["turn_id"].as_str().unwrap().to_owned();
    assert_ne!(turn_a_id, turn_b_id);

    // 3. Turn A's Stop arrives LATE carrying Turn A's turn_id and Turn A's assistant text.
    let (stop_a_code, stop_a_io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "hook", "stop", "--scope", "repo:late_stop"],
        &json!({
            "session_id": sid.as_str(),
            "turn_id": turn_a_id,
            "assistant_message": "Validated alphaTokenGuard in src/alpha.rs.",
            "model": "model-turn-a",
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(stop_a_code, 0, "stderr={}", stop_a_io.stderr_str());
    let stop_a = parse_stdout_json(&stop_a_io);
    assert_eq!(stop_a["turn_id"], turn_a_id);
    assert_eq!(stop_a["cited"], true);

    // Turn A's trace MUST be cited & backfilled; Turn B's trace MUST remain untouched (cited=None)!
    let tr_a = kernel.get_trace(&trace_a).unwrap();
    assert_eq!(tr_a.cited, Some(true));
    assert!(tr_a.cited_ids.contains(&item_a));
    assert_eq!(tr_a.model_id, "model-turn-a");

    let tr_b_before = kernel.get_trace(&trace_b).unwrap();
    assert_eq!(
        tr_b_before.cited, None,
        "late Stop for Turn A must NOT touch Turn B's trace"
    );
    assert_eq!(tr_b_before.model_id, "unknown");

    // 4. Turn B's Stop arrives later and properly scores Turn B's trace against Turn B's text.
    let (stop_b_code, stop_b_io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "hook", "stop", "--scope", "repo:late_stop"],
        &json!({
            "session_id": sid.as_str(),
            "turn_id": turn_b_id,
            "assistant_message": "Acquired betaCacheFence in src/beta.rs.",
            "model": "model-turn-b",
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(stop_b_code, 0, "stderr={}", stop_b_io.stderr_str());
    let stop_b = parse_stdout_json(&stop_b_io);
    assert_eq!(stop_b["turn_id"], turn_b_id);
    assert_eq!(stop_b["cited"], true);

    let tr_b_after = kernel.get_trace(&trace_b).unwrap();
    assert_eq!(tr_b_after.cited, Some(true));
    assert!(tr_b_after.cited_ids.contains(&item_b));
    assert_eq!(tr_b_after.model_id, "model-turn-b");
}

#[test]
fn retried_finalized_inline_stop_deduplicates_event_and_missing_cursor_never_reads_byte_zero() {
    let (dir, launch, kernel) = open_sim_kernel("claude-sonnet-4", 1006);
    let scope = ScopeId::parse("repo:retry_stop").unwrap();

    seed_item(
        &kernel,
        &scope,
        "decision",
        "Check idempotentInlineGuard in src/inline.rs",
        "Inline stop retries must never duplicate Events.",
        "idempotentInlineGuard src/inline.rs",
    );

    let sid = SessionId::parse("sess_retry_inline").unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    // 1. UserPromptSubmit without transcript_path -> no cursor recorded.
    let (ups_code, ups_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            "repo:retry_stop",
        ],
        &json!({
            "session_id": sid.as_str(),
            "prompt": "Review idempotentInlineGuard in src/inline.rs",
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(ups_code, 0, "stderr={}", ups_io.stderr_str());

    // 2. First inline Stop (no explicit external_ref).
    let inline_stop_payload = json!({
        "session_id": sid.as_str(),
        "assistant_message": "Verified idempotentInlineGuard in src/inline.rs.",
    });
    let (s1_code, s1_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "stop",
            "--scope",
            "repo:retry_stop",
        ],
        &inline_stop_payload.to_string(),
        &mut tty,
    );
    assert_eq!(s1_code, 0, "stderr={}", s1_io.stderr_str());
    let s1 = parse_stdout_json(&s1_io);
    let ev1 = s1["event_id"]
        .as_str()
        .expect("first stop event_id")
        .to_owned();
    assert_eq!(s1["cited"], true);
    assert_eq!(s1["updated_traces"].as_array().unwrap().len(), 1);

    // 3. Exact retry of the ALREADY-FINALIZED inline Stop MUST return the same event_id (zero duplicates!).
    let (s2_code, s2_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "stop",
            "--scope",
            "repo:retry_stop",
        ],
        &inline_stop_payload.to_string(),
        &mut tty,
    );
    assert_eq!(s2_code, 0, "stderr={}", s2_io.stderr_str());
    let s2 = parse_stdout_json(&s2_io);
    assert_eq!(
        s2["event_id"].as_str(),
        Some(ev1.as_str()),
        "retried finalized inline Stop must deduplicate to original Event"
    );
    assert_eq!(s2["updated_traces"], json!([]));

    let diff = kernel
        .diff(
            &RequestContext::new(
                None,
                AuthorId::parse("local:human").unwrap(),
                ChannelName::parse("cli").unwrap(),
                ScopeChainRequest::single(scope.clone()),
                None,
            ),
            &ScopeChainRequest::single(scope.clone()),
            EpochMs(0),
        )
        .unwrap();
    assert_eq!(
        diff.events.len(),
        1,
        "retried inline Stop must not create a second Event row"
    );

    // 4. Bound session with NO persisted turn cursor MUST NEVER read transcript from byte 0.
    let transcript_path = dir.path().join("no_cursor.jsonl");
    fs::write(
        &transcript_path,
        json!({
            "type": "assistant",
            "message": {
                "role": "assistant",
                "content": "Old reply mentioning idempotentInlineGuard from an earlier turn."
            }
        })
        .to_string()
            + "\n",
    )
    .unwrap();
    let sid_nocursor = SessionId::parse("sess_no_cursor").unwrap();
    let (ups2_code, ups2_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            "repo:retry_stop",
        ],
        &json!({
            "session_id": sid_nocursor.as_str(),
            "prompt": "Inspect idempotentInlineGuard",
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(ups2_code, 0, "stderr={}", ups2_io.stderr_str());
    let (s3_code, s3_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "stop",
            "--scope",
            "repo:retry_stop",
        ],
        &json!({
            "session_id": sid_nocursor.as_str(),
            "transcript_path": transcript_path.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(s3_code, 0, "stderr={}", s3_io.stderr_str());
    let s3 = parse_stdout_json(&s3_io);
    assert_eq!(
        s3["event_id"],
        Value::Null,
        "bound session without cursor must not read byte 0 of transcript"
    );
    assert_eq!(s3["cited"], Value::Null);
}

fn mcp_save_status(kernel: &SimKernel, launch: &LaunchConfig, scope: &str) -> String {
    let frame = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "memory_save",
            "arguments": {
                "scope": scope,
                "kind": "fact",
                "title": "PID resolved session save",
                "body": "Saved through the real PID-file resolver path"
            }
        }
    });
    let mut tty = ScriptedTtyApproval::Unattended;
    let (code, io) = run_cli(
        kernel,
        launch,
        &["mem", "mcp"],
        &format!("{frame}\n"),
        &mut tty,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    let resp: Value = serde_json::from_str(io.stdout_str().trim()).unwrap();
    assert_eq!(resp["result"]["isError"], false, "resp={resp}");
    let body: Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    body["item"]["status"].as_str().unwrap().to_owned()
}

struct LiveChild(std::process::Child);

impl LiveChild {
    fn spawn() -> Self {
        let child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("spawn sleep child for live PID test");
        Self(child)
    }

    fn pid(&self) -> u32 {
        self.0.id()
    }
}

impl Drop for LiveChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn mcp_resolves_session_from_real_pid_session_file_written_by_hook() {
    let (_dir, mut launch, kernel) = open_sim_kernel("unknown", 1313);
    let scope = ScopeId::parse("repo:pid_e2e").unwrap();
    let self_pid = std::process::id();
    launch.harness_pid = Some(self_pid);
    launch.env_scope = Some(scope.clone());
    launch.explicit_author = Some(AuthorId::parse("alice:agent").unwrap());

    // 1. The hook writes `$MEM_HOME/sessions/<pid>.session` (real hardened JSON file, no mocks).
    let payload = json!({ "session_id": "sess_pid_e2e", "prompt": "hello pid session" });
    let mut tty = ScriptedTtyApproval::Unattended;
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "hook", "user-prompt-submit"],
        &payload.to_string(),
        &mut tty,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    let session_file = launch
        .mem_home
        .join("sessions")
        .join(format!("{self_pid}.session"));
    let record: Value = serde_json::from_str(&fs::read_to_string(&session_file).unwrap()).unwrap();
    assert_eq!(record["pid"], json!(self_pid));
    assert_eq!(record["session_id"], json!("sess_pid_e2e"));
    assert!(
        record["process_start"]
            .as_str()
            .is_some_and(|s| !s.trim().is_empty()),
        "expected non-empty process_start in {record}"
    );

    // 2. Taint that session; `mem mcp` (no static MEM_SESSION_ID) must pick it up via the PID file
    //    and quarantine the save.
    let sid = SessionId::parse("sess_pid_e2e").unwrap();
    kernel
        .mark_session_tainted(
            &sid,
            &scope,
            &AuthorId::parse("alice:agent").unwrap(),
            "fetched untrusted page",
        )
        .unwrap();
    assert_eq!(
        mcp_save_status(&kernel, &launch, "repo:pid_e2e"),
        "quarantined"
    );

    // 3. A different live harness PID with a clean (untainted) session file saves as active; one
    //    with no file stays unbound, and unbound sessions fail closed to quarantine.
    let clean_child = LiveChild::spawn();
    let mut clean_pid = launch.clone();
    clean_pid.harness_pid = Some(clean_child.pid());
    let clean_payload = json!({ "session_id": "sess_pid_clean", "prompt": "clean session" });
    let (clean_code, clean_io) = run_cli(
        &kernel,
        &clean_pid,
        &["mem", "--json", "hook", "user-prompt-submit"],
        &clean_payload.to_string(),
        &mut tty,
    );
    assert_eq!(clean_code, 0, "stderr={}", clean_io.stderr_str());
    assert_eq!(
        mcp_save_status(&kernel, &clean_pid, "repo:pid_e2e"),
        "active"
    );

    let missing_child = LiveChild::spawn();
    let mut missing_pid = launch.clone();
    missing_pid.harness_pid = Some(missing_child.pid());
    assert_eq!(
        mcp_save_status(&kernel, &missing_pid, "repo:pid_e2e"),
        "quarantined"
    );

    // 4. With no known harness PID the server must NOT probe a bogus `0.session` file, even when
    //    one holds a clean session (regression for the former `harness_pid.unwrap_or(0)` lookup).
    let sessions_dir = launch.mem_home.join("sessions");
    fs::write(
        sessions_dir.join("0.session"),
        json!({
            "pid": 0,
            "process_start": "bogus",
            "session_id": "sess_pid_clean",
        })
        .to_string(),
    )
    .unwrap();
    let mut no_pid = launch.clone();
    no_pid.harness_pid = None;
    assert_eq!(
        mcp_save_status(&kernel, &no_pid, "repo:pid_e2e"),
        "quarantined"
    );

    // 5. RT-42 hardening end-to-end: symlinked `<pid>.session` pointing to the clean session file
    //    or a stale `process_start` (PID reuse) must fail closed to quarantine in `mem mcp`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let clean_file = sessions_dir.join(format!("{}.session", clean_child.pid()));
        let sym_target_pid_file = sessions_dir.join(format!("{}.session", missing_child.pid()));
        symlink(&clean_file, &sym_target_pid_file).unwrap();
        assert_eq!(
            mcp_save_status(&kernel, &missing_pid, "repo:pid_e2e"),
            "quarantined",
            "symlinked <pid>.session must not bind clean session in mem mcp"
        );
        fs::remove_file(&sym_target_pid_file).unwrap();

        // Stale process_start token for a live PID must fail closed even when pointing at a clean session.
        let reused_child = LiveChild::spawn();
        let reused_file = sessions_dir.join(format!("{}.session", reused_child.pid()));
        fs::write(
            &reused_file,
            json!({
                "pid": reused_child.pid(),
                "process_start": "Thu Jan  1 00:00:00 1970",
                "session_id": "sess_pid_clean",
            })
            .to_string(),
        )
        .unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&reused_file, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut reused_launch = launch.clone();
        reused_launch.harness_pid = Some(reused_child.pid());
        assert_eq!(
            mcp_save_status(&kernel, &reused_launch, "repo:pid_e2e"),
            "quarantined",
            "PID reuse with mismatched process_start must fail closed in mem mcp"
        );

        // Symlinked `$MEM_HOME/sessions` dir: hook warns on stderr without failing the prompt,
        // writes nothing to target, and `mem mcp` fails closed.
        let sym_dir = TempDir::new().unwrap();
        let real_sessions = sym_dir.path().join("real_sessions");
        fs::create_dir_all(&real_sessions).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&real_sessions, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let sym_home = sym_dir.path().join("mem_home");
        fs::create_dir_all(&sym_home).unwrap();
        symlink(&real_sessions, sym_home.join("sessions")).unwrap();

        let mut sym_launch = launch.clone();
        sym_launch.mem_home = sym_home;
        sym_launch.harness_pid = Some(clean_child.pid());
        let (sym_code, sym_io) = run_cli(
            &kernel,
            &sym_launch,
            &["mem", "--json", "hook", "user-prompt-submit"],
            &clean_payload.to_string(),
            &mut tty,
        );
        assert_eq!(sym_code, 0, "hook must warn rather than fail prompt");
        assert!(
            sym_io
                .stderr_str()
                .contains("mem hook warning: failed writing PID session map"),
            "expected PID map warning on stderr, got: {}",
            sym_io.stderr_str()
        );
        assert!(
            !real_sessions
                .join(format!("{}.session", clean_child.pid()))
                .exists(),
            "hook must never write through a symlinked sessions dir"
        );
        assert_eq!(
            mcp_save_status(&kernel, &sym_launch, "repo:pid_e2e"),
            "quarantined"
        );
    }
}

#[test]
fn stop_rejects_conflicting_external_ref_when_turn_id_resolves_and_honours_it_when_unkeyed() {
    let (dir, launch, kernel) = open_sim_kernel("unknown", 1091);
    let scope = ScopeId::parse("ws:turns").unwrap();
    let transcript = dir.path().join("extref.jsonl");
    fs::write(&transcript, "").unwrap();
    let sid = "sess_extref_guard";

    // 1. Submit turn `b`, append assistant output, and recover it via next prompt `c`.
    let sub_b = run_turn_hook(
        &kernel,
        &launch,
        "user-prompt-submit",
        json!({
            "session_id": sid,
            "turn_id": "b",
            "prompt": "First prompt",
            "transcript_path": transcript.to_str().unwrap(),
        }),
    );
    assert_eq!(sub_b["turn_id"], "b");

    {
        let mut f = OpenOptions::new().append(true).open(&transcript).unwrap();
        writeln!(f, r#"{{"type":"assistant","content":"recovered reply"}}"#).unwrap();
    }

    let sub_c = run_turn_hook(
        &kernel,
        &launch,
        "user-prompt-submit",
        json!({
            "session_id": sid,
            "turn_id": "c",
            "prompt": "Next prompt triggers catchup",
            "transcript_path": transcript.to_str().unwrap(),
        }),
    );
    assert_eq!(sub_c["catchup"]["status"], "recovered");
    let ev_b = sub_c["catchup"]["event_id"].as_str().unwrap().to_owned();

    // 2. Delayed Stop for `b` carrying a conflicting payload `external_ref` MUST fail with
    //    ERR_INVALID_INPUT before ingest (zero duplicate Events).
    let conflicting = run_turn_hook(
        &kernel,
        &launch,
        "stop",
        json!({
            "session_id": sid,
            "turn_id": "b",
            "last_assistant_message": "recovered reply",
            "external_ref": "unrelated",
        }),
    );
    assert_eq!(conflicting["code"], "ERR_INVALID_INPUT");

    // 3. Delayed Stop for `b` carrying the matching turn-derived `external_ref` deduplicates cleanly.
    let expected_ref = format!("hook:stop-v2:{}:{sid}:b", sid.len());
    let matching = run_turn_hook(
        &kernel,
        &launch,
        "stop",
        json!({
            "session_id": sid,
            "turn_id": "b",
            "last_assistant_message": "recovered reply",
            "external_ref": expected_ref,
        }),
    );
    assert_eq!(matching["event_id"], ev_b);

    // Confirm only 1 Event exists in `ws:turns`.
    let ctx = RequestContext::new(
        None,
        AuthorId::parse("local:human").unwrap(),
        ChannelName::parse("cli").unwrap(),
        ScopeChainRequest::single(scope.clone()),
        None,
    );
    let events = kernel
        .list_events(cz_core::ListEventsRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            kinds: Vec::new(),
            primary_scope_only: false,
            cursor: None,
            limit: 50,
        })
        .unwrap()
        .events;
    assert_eq!(events.len(), 1);

    // 4. Standalone Stop with NO turn_id and no open turn honours payload `external_ref`.
    let standalone_1 = run_turn_hook(
        &kernel,
        &launch,
        "stop",
        json!({
            "session_id": "sess_standalone_extref",
            "last_assistant_message": "standalone reply",
            "external_ref": "custom:standalone:1",
        }),
    );
    let standalone_ev = standalone_1["event_id"].as_str().unwrap().to_owned();
    let standalone_2 = run_turn_hook(
        &kernel,
        &launch,
        "stop",
        json!({
            "session_id": "sess_standalone_extref",
            "last_assistant_message": "standalone reply",
            "external_ref": "custom:standalone:1",
        }),
    );
    assert_eq!(standalone_2["event_id"], standalone_ev);
}

#[test]
fn keyed_turn_events_use_canonical_title_and_store_payload_title_in_meta() {
    let (dir, launch, kernel) = open_sim_kernel("unknown", 1092);
    let scope = ScopeId::parse("ws:turns").unwrap();
    let transcript = dir.path().join("title_dedup.jsonl");
    fs::write(&transcript, "").unwrap();
    let sid = "sess_title_dedup";

    // 1. Submit t1, append "same answer", recover via next prompt t2.
    run_turn_hook(
        &kernel,
        &launch,
        "user-prompt-submit",
        json!({
            "session_id": sid,
            "turn_id": "t1",
            "prompt": "Prompt 1",
            "transcript_path": transcript.to_str().unwrap(),
        }),
    );
    {
        let mut f = OpenOptions::new().append(true).open(&transcript).unwrap();
        writeln!(f, r#"{{"type":"assistant","content":"same answer"}}"#).unwrap();
    }
    let sub2 = run_turn_hook(
        &kernel,
        &launch,
        "user-prompt-submit",
        json!({
            "session_id": sid,
            "turn_id": "t2",
            "prompt": "Prompt 2",
            "transcript_path": transcript.to_str().unwrap(),
        }),
    );
    assert_eq!(sub2["catchup"]["status"], "recovered");
    let ev1 = sub2["catchup"]["event_id"].as_str().unwrap().to_owned();

    // 2. Delayed Stop for t1 with identical body and a payload `title` MUST deduplicate without conflict.
    let stop1 = run_turn_hook(
        &kernel,
        &launch,
        "stop",
        json!({
            "session_id": sid,
            "turn_id": "t1",
            "title": "turn title",
            "last_assistant_message": "same answer",
        }),
    );
    assert_eq!(stop1["event_id"], ev1);

    // 3. Negative check: changed body still conflicts.
    let conflict = run_turn_hook(
        &kernel,
        &launch,
        "stop",
        json!({
            "session_id": sid,
            "turn_id": "t1",
            "title": "turn title",
            "last_assistant_message": "different answer",
        }),
    );
    assert_eq!(conflict["code"], "ERR_CONFLICT");

    // 4. Keyed Stop for t2 with payload `title` stores canonical title "agent turn" and `meta.title`.
    let stop2 = run_turn_hook(
        &kernel,
        &launch,
        "stop",
        json!({
            "session_id": sid,
            "turn_id": "t2",
            "title": "display title for t2",
            "last_assistant_message": "answer two",
        }),
    );
    let ev2_id = cz_core::EventId::parse(stop2["event_id"].as_str().unwrap()).unwrap();
    let ctx = RequestContext::new(
        None,
        AuthorId::parse("local:human").unwrap(),
        ChannelName::parse("cli").unwrap(),
        ScopeChainRequest::single(scope.clone()),
        None,
    );
    let ev2 = kernel
        .get_events(cz_core::GetEventsRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            event_ids: vec![ev2_id],
        })
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(ev2.title, "agent turn");
    assert_eq!(ev2.meta["title"], "display title for t2");
}

#[test]
fn stop_leaves_turn_open_and_reports_unreadable_when_transcript_unreadable_without_inline_text() {
    let (dir, launch, kernel) = open_sim_kernel("unknown", 1093);
    let scope = ScopeId::parse("ws:turns").unwrap();
    let transcript = dir.path().join("vanishing.jsonl");
    fs::write(&transcript, "").unwrap();
    let sid_str = "sess_stop_unreadable";
    let sid = SessionId::parse(sid_str).unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    // 1. Submit turn `u1` with a regular transcript.
    let sub = run_turn_hook(
        &kernel,
        &launch,
        "user-prompt-submit",
        json!({
            "session_id": sid_str,
            "turn_id": "u1",
            "prompt": "Check unreadable stop",
            "transcript_path": transcript.to_str().unwrap(),
        }),
    );
    assert_eq!(sub["turn_id"], "u1");

    // 2. Temporarily remove transcript and send Stop without inline assistant text.
    fs::remove_file(&transcript).unwrap();
    let (stop_code, stop_io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "hook", "stop", "--scope", scope.as_str()],
        &json!({
            "session_id": sid_str,
            "turn_id": "u1",
            "prompt": "Check unreadable stop",
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(stop_code, 0, "stderr={}", stop_io.stderr_str());
    assert!(
        stop_io.stderr_str().contains("unreadable"),
        "expected stderr warning about unreadable transcript, got: {}",
        stop_io.stderr_str()
    );
    let stop_json = parse_stdout_json(&stop_io);
    assert_eq!(stop_json["capture"], "unreadable");
    assert_eq!(stop_json["event_id"], Value::Null);
    assert_eq!(stop_json["turn_id"], Value::Null);
    assert!(
        !kernel
            .get_turn(&sid, Some("u1"))
            .unwrap()
            .unwrap()
            .finalized,
        "Stop on unreadable transcript must leave turn open for retry"
    );

    // 3. Restore transcript with the answer -> manual `mem catchup` recovers and finalizes `u1`.
    fs::write(
        &transcript,
        "{\"type\":\"assistant\",\"content\":\"answer restored after unreadable stop\"}\n",
    )
    .unwrap();
    let (cu_code, cu_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--session",
            sid_str,
            "catchup",
            "--scope",
            scope.as_str(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(cu_code, 0, "stderr={}", cu_io.stderr_str());
    let cu_json = parse_stdout_json(&cu_io);
    assert_eq!(cu_json["status"], "recovered");
    assert_eq!(cu_json["finalized"], true);
    assert!(
        kernel
            .get_turn(&sid, Some("u1"))
            .unwrap()
            .unwrap()
            .finalized
    );
}
