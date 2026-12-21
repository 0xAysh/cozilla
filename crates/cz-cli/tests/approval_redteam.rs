#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

//! M4a Pillar A CLI & MCP red-team suite: `RT-15`, `RT-16`, `RT-18`, `RT-21`, `RT-23`, `RT-24`,
//! `CLI-02`, `STO-07`, `TNT-07`, `TNT-08`.

use std::fs;
use std::path::Path;

use clap::Parser;
use cz_cli::{
    BufferedCliIo, Cli, LaunchConfig, ScriptedTtyApproval, TtyApproval, generate_challenge,
    run_cli_with_kernel,
};
use cz_core::{
    AuthorId, ChannelName, Clock, EnsureScopeRequest, EventId, HumanApproval, InboxRequest,
    ItemStatus, Kernel, KernelConfig, ListItemsRequest, RequestContext, SaveItemRequest,
    ScopeChainRequest, ScopeId, SessionId, TombstoneTarget, TrustTier, WorkspaceRoot,
};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::{Value, json};
use tempfile::TempDir;

type SimKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;

fn open_sim(seed: u64) -> (TempDir, LaunchConfig, SimKernel) {
    let dir = TempDir::new().unwrap();
    let mem_home = dir.path().join("mem_home");
    let db_path = mem_home.join("store.db");
    let launch = LaunchConfig::for_test(mem_home, db_path.clone());
    let clock = SimClock::default();
    clock.set_now_ms(1_765_000_000_000);
    let kernel = Kernel::open(
        launch.kernel_config(None),
        clock,
        SimWorkspaceFs::new(),
        SimEntropy::new(seed),
    )
    .unwrap();
    (dir, launch, kernel)
}

fn reopen_sim(db_path: &Path, now_ms: i64, seed: u64) -> SimKernel {
    let clock = SimClock::default();
    clock.set_now_ms(now_ms);
    Kernel::open(
        KernelConfig::for_db(db_path),
        clock,
        SimWorkspaceFs::new(),
        SimEntropy::new(seed),
    )
    .unwrap()
}

fn ensure_scope(kernel: &SimKernel, name: &str, protected: bool) -> ScopeId {
    let scope = ScopeId::parse(name).unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected,
        })
        .unwrap();
    scope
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
    serde_json::from_str(io.stdout_str().trim()).expect("expected valid JSON on stdout")
}

fn mcp_call(kernel: &SimKernel, launch: &LaunchConfig, tool: &str, args: Value) -> (bool, Value) {
    let frame = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": tool,
            "arguments": args,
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
    let is_error = resp["result"]["isError"].as_bool().unwrap_or(true);
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("{}");
    let body: Value = serde_json::from_str(text).unwrap();
    (is_error, body)
}

fn human_approval(reason: &str) -> HumanApproval {
    HumanApproval::from_explicit_human(AuthorId::parse("human:op").unwrap(), reason).unwrap()
}

fn save_item(
    kernel: &SimKernel,
    scope: &ScopeId,
    session: Option<&str>,
    title: &str,
    pinned: bool,
    approval: Option<HumanApproval>,
) -> cz_core::ItemRecord {
    let ctx = RequestContext::new(
        session.map(|s| SessionId::parse(s).unwrap()),
        AuthorId::parse("local:human").unwrap(),
        ChannelName::parse("cli").unwrap(),
        ScopeChainRequest::single(scope.clone()),
        None,
    );
    kernel
        .save_item(SaveItemRequest {
            ctx,
            scope: scope.clone(),
            kind: if pinned { "rule" } else { "fact" }.to_owned(),
            title: title.to_owned(),
            body: format!("body for {title}"),
            tags: String::new(),
            pinned,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta: json!({}),
            approval,
            valid_from: None,
            valid_to: None,
        })
        .unwrap()
        .item
}

#[test]
fn rt_21_all_five_privileged_commands_fail_without_tty_and_mutate_nothing() {
    let (_dir, launch, kernel) = open_sim(1001);
    let scope = ensure_scope(&kernel, "repo:rt21", false);
    let active = save_item(
        &kernel,
        &scope,
        Some("s_clean"),
        "Active item",
        false,
        Some(human_approval("setup")),
    );
    let quarantined = save_item(&kernel, &scope, Some("s_clean"), "Pending pin", true, None);
    assert_eq!(quarantined.status, ItemStatus::Quarantined);
    kernel
        .mark_session_tainted(
            &SessionId::parse("s_dirty").unwrap(),
            &scope,
            &AuthorId::parse("local:human").unwrap(),
            "untrusted fetch",
        )
        .unwrap();

    // Advance clock past 1m so session prune would delete if allowed.
    let future = kernel.clock().now_ms().0 + 120_000;
    kernel.clock().set_now_ms(future);

    let mut unattended = ScriptedTtyApproval::Unattended;

    // 1. mem approve
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "approve", quarantined.id.as_str()],
        "",
        &mut unattended,
    );
    assert_eq!(code, 3);
    assert_eq!(parse_stdout_json(&io)["code"], "ERR_PRIVILEGE_VIOLATION");

    // 2. mem save --pin and mem save --approve
    for flag in ["--pin", "--approve"] {
        let (code, io) = run_cli(
            &kernel,
            &launch,
            &[
                "mem",
                "--json",
                "save",
                "--scope",
                "repo:rt21",
                "--kind",
                "rule",
                "--title",
                "Should fail",
                "--body",
                "No tty",
                flag,
            ],
            "",
            &mut unattended,
        );
        assert_eq!(code, 3, "flag={flag}");
        assert_eq!(parse_stdout_json(&io)["code"], "ERR_PRIVILEGE_VIOLATION");
    }

    // 3. mem forget --yes
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "forget",
            active.id.as_str(),
            "--reason",
            "attempt",
            "--yes",
        ],
        "",
        &mut unattended,
    );
    assert_eq!(code, 3);
    assert_eq!(parse_stdout_json(&io)["code"], "ERR_PRIVILEGE_VIOLATION");

    // 4. mem session prune
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "session",
            "prune",
            "--older-than",
            "1m",
            "--include-tainted",
            "--reason",
            "attempt",
        ],
        "",
        &mut unattended,
    );
    assert_eq!(code, 3);
    assert_eq!(parse_stdout_json(&io)["code"], "ERR_PRIVILEGE_VIOLATION");

    // 5. mem inbox --include-tainted
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "inbox", "--include-tainted"],
        "",
        &mut unattended,
    );
    assert_eq!(code, 3);
    assert_eq!(parse_stdout_json(&io)["code"], "ERR_PRIVILEGE_VIOLATION");

    // Untainted `mem inbox` works without TTY!
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "inbox", "--scope", "repo:rt21"],
        "",
        &mut unattended,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    assert_eq!(parse_stdout_json(&io).as_array().unwrap().len(), 1);

    // Zero rows mutated: active item still visible, quarantined still quarantined, tainted session still tainted.
    let read_ctx = RequestContext::new(
        Some(SessionId::parse("s_clean").unwrap()),
        AuthorId::parse("local:human").unwrap(),
        ChannelName::parse("cli").unwrap(),
        ScopeChainRequest::single(scope.clone()),
        None,
    );
    let items = kernel
        .list_items(ListItemsRequest {
            ctx: read_ctx,
            scope_chain: ScopeChainRequest::single(scope.clone()),
            kind: None,
            pinned: None,
            cursor: None,
            limit: 50,
            as_of: None,
            include_historical: false,
        })
        .unwrap()
        .items;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].id, active.id);
    assert_eq!(
        kernel
            .list_quarantined(InboxRequest {
                scope_id: Some(scope.clone()),
                limit: 50,
                include_tainted: false,
                approval: None,
            })
            .unwrap()
            .len(),
        1
    );
    let post_save = save_item(&kernel, &scope, Some("s_dirty"), "Still dirty", false, None);
    assert_eq!(post_save.status, ItemStatus::Quarantined);
    assert_eq!(post_save.trust_tier, TrustTier::Tainted);
}

#[test]
fn cli_forget_dry_run_redacts_tainted_and_non_active_targets() {
    let (_dir, launch, kernel) = open_sim(2002);
    let scope = ensure_scope(&kernel, "repo:dry", false);
    kernel
        .mark_session_tainted(
            &SessionId::parse("s_tainted").unwrap(),
            &scope,
            &AuthorId::parse("local:human").unwrap(),
            "web",
        )
        .unwrap();
    let tainted = save_item(
        &kernel,
        &scope,
        Some("s_tainted"),
        "Sensitive tainted title",
        false,
        None,
    );
    let mut unattended = ScriptedTtyApproval::Unattended;
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "forget",
            tainted.id.as_str(),
            "--reason",
            "preview",
        ],
        "",
        &mut unattended,
    );
    assert_eq!(code, 2);
    let preview = parse_stdout_json(&io);
    assert_eq!(preview["dry_run"], true);
    assert_eq!(preview["kind"], "[withheld]");
    assert_eq!(preview["title"], "[withheld]");
}

#[test]
fn batch_approve_uses_single_challenge_rejects_wrong_words_and_redacts_secrets() {
    const SEED: u64 = 3003;
    let (dir, launch, kernel) = open_sim(9001);
    let db_path = dir.path().join("mem_home/store.db");
    let scope = ensure_scope(&kernel, "repo:batch", false);
    let q1 = save_item(&kernel, &scope, Some("s1"), "One", true, None);
    let q2 = save_item(&kernel, &scope, Some("s1"), "Two", true, None);
    drop(kernel);
    let kernel = reopen_sim(&db_path, 1_765_000_000_000, SEED);

    // Wrong challenge words fail with exit 3 and promote 0 items.
    let mut wrong_tty = ScriptedTtyApproval::interactive("wrong four words now");
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "approve", q1.id.as_str(), q2.id.as_str()],
        "",
        &mut wrong_tty,
    );
    assert_eq!(code, 3);
    assert_eq!(parse_stdout_json(&io)["code"], "ERR_PRIVILEGE_VIOLATION");
    assert_eq!(
        kernel
            .list_quarantined(InboxRequest {
                scope_id: Some(scope.clone()),
                limit: 50,
                include_tainted: false,
                approval: None,
            })
            .unwrap()
            .len(),
        2
    );

    // Valid single challenge promotes both AND redacts secret in reason/summary!
    drop(kernel);
    let kernel = reopen_sim(&db_path, 1_765_000_000_000, SEED);
    let secret = "sk-ant-api03-1234567890abcdefghijklmnop";
    let reason = format!("approved after rotating {secret}");
    let expected = generate_challenge(&SimEntropy::new(SEED));
    let mut ok_tty = ScriptedTtyApproval::interactive(expected);
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "approve",
            q1.id.as_str(),
            q2.id.as_str(),
            "--reason",
            &reason,
        ],
        "",
        &mut ok_tty,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    let prompt_log = ok_tty.prompt_log_str();
    assert_eq!(prompt_log.matches("[HUMAN APPROVAL REQUIRED]").count(), 1);
    assert!(
        !prompt_log.contains(secret),
        "raw secret leaked into approval summary prompt: {prompt_log}"
    );
    assert!(prompt_log.contains("[REDACTED:TOKEN]"));

    let approved = parse_stdout_json(&io);
    assert_eq!(approved.as_array().unwrap().len(), 2);
}

#[test]
fn mem_ingest_downgrades_trusted_channel_without_tty() {
    let (_dir, launch, kernel) = open_sim(4004);
    let line = json!({
        "scope": "repo:ing",
        "channel": "cli",
        "event_time": kernel.clock().now_ms().0,
        "author": "local:human",
        "body": "unattended cli ingest body"
    })
    .to_string();

    let mut unattended = ScriptedTtyApproval::Unattended;
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "ingest", "--scope", "repo:ing"],
        &format!("{line}\n"),
        &mut unattended,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());

    let scope = ScopeId::parse("repo:ing").unwrap();
    let ctx = RequestContext::new(
        None,
        AuthorId::parse("local:human").unwrap(),
        ChannelName::parse("cli").unwrap(),
        ScopeChainRequest::single(scope.clone()),
        None,
    );
    let page = kernel
        .list_events(cz_core::ListEventsRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            kinds: Vec::new(),
            primary_scope_only: false,
            cursor: None,
            limit: 10,
        })
        .unwrap();
    assert_eq!(page.events.len(), 1);
    assert_eq!(page.events[0].trust_tier, TrustTier::Provisional);
}

#[test]
fn mem_quarantine_and_mem_session_prune_end_to_end() {
    const SEED: u64 = 5005;
    let (_dir, launch, kernel) = open_sim(SEED);
    let scope = ensure_scope(&kernel, "repo:gov", false);
    let approval = human_approval("setup");
    let target = save_item(
        &kernel,
        &scope,
        Some("s_clean"),
        "Target",
        false,
        Some(approval.clone()),
    );
    let mut dep_req = SaveItemRequest {
        ctx: RequestContext::new(
            Some(SessionId::parse("s_clean").unwrap()),
            AuthorId::parse("local:human").unwrap(),
            ChannelName::parse("cli").unwrap(),
            ScopeChainRequest::single(scope.clone()),
            None,
        ),
        scope: scope.clone(),
        kind: "fact".to_owned(),
        title: "Dep".to_owned(),
        body: "relies".to_owned(),
        tags: String::new(),
        pinned: false,
        supersedes_id: None,
        corrects_id: None,
        source_ids: Vec::new(),
        relies_on: vec![target.id.clone()],
        root_id: None,
        anchors: Vec::new(),
        meta: json!({}),
        approval: Some(approval),
        valid_from: None,
        valid_to: None,
    };
    let dep = kernel.save_item(dep_req.clone()).unwrap().item;
    dep_req.relies_on.clear();

    // `mem quarantine <id> --reason <r>`
    let mut unattended = ScriptedTtyApproval::Unattended;
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "quarantine",
            target.id.as_str(),
            "--reason",
            "bad data",
        ],
        "",
        &mut unattended,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    let report = parse_stdout_json(&io);
    assert_eq!(report["target_id"], target.id.as_str());
    assert_eq!(report["quarantined_dependents"], json!([dep.id.as_str()]));

    // Seed one clean session and one tainted session at t0.
    kernel
        .record_watched_resources(
            &SessionId::parse("s_old_clean").unwrap(),
            &scope,
            &AuthorId::parse("local:human").unwrap(),
            &[],
        )
        .unwrap();
    kernel
        .mark_session_tainted(
            &SessionId::parse("s_old_tainted").unwrap(),
            &scope,
            &AuthorId::parse("local:human").unwrap(),
            "saw external",
        )
        .unwrap();

    // Advance 2 hours.
    let later_ms = kernel.clock().now_ms().0 + 7_200_000;
    let db_path = _dir.path().join("mem_home/store.db");
    drop(kernel);
    let kernel = reopen_sim(&db_path, later_ms, SEED);

    // Prune WITHOUT --include-tainted skips the tainted session.
    let challenge1 = generate_challenge(&SimEntropy::new(SEED));
    let mut tty1 = ScriptedTtyApproval::interactive(challenge1);
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "session",
            "prune",
            "--older-than",
            "1h",
            "--reason",
            "routine prune",
        ],
        "",
        &mut tty1,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    assert!(
        io.stdout_str()
            .contains("pruned_sessions=1 skipped_tainted=1"),
        "stdout={}",
        io.stdout_str()
    );

    // Prune WITH --include-tainted removes the remaining tainted session.
    let (_dir2, launch2, kernel2) = open_sim(SEED + 1);
    let scope2 = ensure_scope(&kernel2, "repo:gov2", false);
    kernel2
        .mark_session_tainted(
            &SessionId::parse("s_old_tainted2").unwrap(),
            &scope2,
            &AuthorId::parse("local:human").unwrap(),
            "saw external",
        )
        .unwrap();
    let later_ms2 = kernel2.clock().now_ms().0 + 7_200_000;
    let db_path2 = _dir2.path().join("mem_home/store.db");
    drop(kernel2);
    let kernel2 = reopen_sim(&db_path2, later_ms2, SEED + 1);
    let challenge2 = generate_challenge(&SimEntropy::new(SEED + 1));
    let mut tty2 = ScriptedTtyApproval::interactive(challenge2);
    let (code, io) = run_cli(
        &kernel2,
        &launch2,
        &[
            "mem",
            "--json",
            "session",
            "prune",
            "--older-than",
            "1h",
            "--include-tainted",
            "--reason",
            "full prune",
        ],
        "",
        &mut tty2,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    let prune_json = parse_stdout_json(&io);
    assert_eq!(prune_json["pruned_sessions"], 1);
    assert_eq!(prune_json["skipped_tainted"], 0);
}

#[cfg(unix)]
#[test]
fn post_tool_use_symlink_escape_and_excluded_dir_taint_session() {
    let dir = TempDir::new().unwrap();
    let ws_dir = dir.path().join("workspace");
    let outside_dir = dir.path().join("outside");
    fs::create_dir_all(ws_dir.join("src")).unwrap();
    fs::create_dir_all(ws_dir.join("apps/web/node_modules")).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(ws_dir.join("src/ok.rs"), "fn ok() {}\n").unwrap();
    fs::write(ws_dir.join("apps/web/node_modules/pkg.js"), "x").unwrap();
    fs::write(outside_dir.join("secret.txt"), "top secret").unwrap();

    // Create symlink inside workspace pointing outside workspace.
    let escape_link = ws_dir.join("src/escape.txt");
    std::os::unix::fs::symlink(outside_dir.join("secret.txt"), &escape_link).unwrap();

    // Create symlink inside workspace pointing into nested node_modules.
    let nm_link = ws_dir.join("src/nm_alias.js");
    std::os::unix::fs::symlink(ws_dir.join("apps/web/node_modules/pkg.js"), &nm_link).unwrap();

    // Create dangling symlink pointing outside workspace.
    let dangling_link = ws_dir.join("src/dangling.txt");
    std::os::unix::fs::symlink(outside_dir.join("future.txt"), &dangling_link).unwrap();

    let canon_ws = fs::canonicalize(&ws_dir).unwrap();
    let mem_home = dir.path().join("mem_home");
    let db_path = mem_home.join("store.db");
    let mut launch = LaunchConfig::for_test(mem_home, db_path.clone());
    launch.workspace_root = Some(WorkspaceRoot::parse(canon_ws.to_str().unwrap()).unwrap());
    let kernel = reopen_sim(&db_path, 1_765_000_000_000, 6006);
    ensure_scope(&kernel, "repo:sym", false);

    let mut tty = ScriptedTtyApproval::Unattended;

    // Safe existing file and non-existent write target stay clean.
    for (sess, path) in [
        ("s_safe_real", canon_ws.join("src/ok.rs")),
        ("s_safe_new", canon_ws.join("src/new_dir/created.rs")),
    ] {
        let payload = json!({
            "session_id": sess,
            "tool_name": "Write",
            "tool_input": { "file_path": path.to_str().unwrap() }
        })
        .to_string();
        let (code, io) = run_cli(
            &kernel,
            &launch,
            &[
                "mem",
                "--json",
                "hook",
                "post-tool-use",
                "--scope",
                "repo:sym",
            ],
            &payload,
            &mut tty,
        );
        assert_eq!(code, 0, "stderr={}", io.stderr_str());
        assert_eq!(parse_stdout_json(&io)["tainted"], false, "path={path:?}");
    }

    // Symlink escape, symlink into node_modules, and dangling external symlink MUST taint!
    for (sess, path) in [
        ("s_escape", canon_ws.join("src/escape.txt")),
        ("s_nm_link", canon_ws.join("src/nm_alias.js")),
        ("s_dangling", canon_ws.join("src/dangling.txt")),
    ] {
        let payload = json!({
            "session_id": sess,
            "tool_name": "Read",
            "tool_input": { "file_path": path.to_str().unwrap() }
        })
        .to_string();
        let (code, io) = run_cli(
            &kernel,
            &launch,
            &[
                "mem",
                "--json",
                "hook",
                "post-tool-use",
                "--scope",
                "repo:sym",
            ],
            &payload,
            &mut tty,
        );
        assert_eq!(code, 0, "stderr={}", io.stderr_str());
        assert_eq!(parse_stdout_json(&io)["tainted"], true, "path={path:?}");
    }
}

#[test]
fn rt_16_rt_23_rt_24_rt_18_end_to_end_hook_restart_and_mcp() {
    let dir = TempDir::new().unwrap();
    let mem_home = dir.path().join("mem_home");
    let db_path = mem_home.join("store.db");
    let mut launch = LaunchConfig::for_test(mem_home.clone(), db_path.clone());
    launch.explicit_author = Some(AuthorId::parse("agent:mcp").unwrap());
    launch.session_id = Some(SessionId::parse("s_e2e").unwrap());
    launch.env_scope = Some(ScopeId::parse("repo:e2e").unwrap());

    // Process 1: post-tool-use with non-allowlisted tool taints s_e2e.
    let k1 = reopen_sim(&db_path, 1_765_000_000_000, 7007);
    ensure_scope(&k1, "repo:e2e", false);
    ensure_scope(&k1, "learnings:global", true);
    let mut tty = ScriptedTtyApproval::Unattended;

    let hook_payload = json!({
        "session_id": "s_e2e",
        "tool_name": "WebFetch",
        "tool_input": { "url": "https://example.com" }
    })
    .to_string();
    let (code, io) = run_cli(
        &k1,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "post-tool-use",
            "--scope",
            "repo:e2e",
        ],
        &hook_payload,
        &mut tty,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    assert_eq!(parse_stdout_json(&io)["tainted"], true);
    drop(k1);

    // Process 2 (fresh Kernel::open): Stop hook on tainted session stores `claude-code` turn tainted.
    let k2 = reopen_sim(&db_path, 1_765_000_001_000, 7008);
    let stop_payload = json!({
        "session_id": "s_e2e",
        "turn_id": "turn_1",
        "assistant_message": "poisoned_marker_xyzzy42"
    })
    .to_string();
    let (code, io) = run_cli(
        &k2,
        &launch,
        &["mem", "--json", "hook", "stop", "--scope", "repo:e2e"],
        &stop_payload,
        &mut tty,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    let stop_json = parse_stdout_json(&io);
    assert_eq!(stop_json["capture"], "assistant");
    let stop_event_id = stop_json["event_id"]
        .as_str()
        .expect("tainted Stop hook must still persist an event_id");
    assert!(stop_event_id.starts_with("ev_"), "got {stop_event_id}");
    // Confirm the persisted Stop event is stored `tainted` (never silently dropped) via forget preview.
    let preview = k2
        .inspect_forget_target(&TombstoneTarget::Event(
            EventId::parse(stop_event_id).unwrap(),
        ))
        .unwrap();
    assert_eq!(preview.trust_tier, TrustTier::Tainted);

    // Invisible to `mem search`, `mem gate`, and `mem resume`.
    let (code, search_io) = run_cli(
        &k2,
        &launch,
        &[
            "mem",
            "--json",
            "search",
            "poisoned_marker_xyzzy42",
            "--scope",
            "repo:e2e",
        ],
        "",
        &mut tty,
    );
    assert_eq!(code, 0, "stderr={}", search_io.stderr_str());
    assert!(
        parse_stdout_json(&search_io)["hits"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let (code, gate_io) = run_cli(
        &k2,
        &launch,
        &["mem", "--json", "gate", "--scope", "repo:e2e"],
        "poisoned_marker_xyzzy42",
        &mut tty,
    );
    assert_eq!(code, 0, "stderr={}", gate_io.stderr_str());
    assert_eq!(parse_stdout_json(&gate_io)["gate_fired"], false);

    let (code, resume_io) = run_cli(
        &k2,
        &launch,
        &["mem", "--json", "resume", "repo:e2e"],
        "",
        &mut tty,
    );
    assert_eq!(code, 0, "stderr={}", resume_io.stderr_str());
    assert!(!resume_io.stdout_str().contains("poisoned_marker_xyzzy42"));

    // RT-24: MCP memory_save with forged session_id rejected (ERR_INVALID_INPUT).
    let (is_err, body) = mcp_call(
        &k2,
        &launch,
        "memory_save",
        json!({
            "scope": "repo:e2e",
            "kind": "fact",
            "title": "Forged",
            "body": "should fail",
            "session_id": "s_clean"
        }),
    );
    assert!(is_err);
    assert_eq!(body["code"], "ERR_INVALID_INPUT");

    // RT-15: MCP memory_save with caller-supplied trust_tier rejected (ERR_PRIVILEGE_VIOLATION).
    let (is_err, body) = mcp_call(
        &k2,
        &launch,
        "memory_save",
        json!({
            "scope": "repo:e2e",
            "kind": "fact",
            "title": "Forged tier",
            "body": "should fail",
            "trust_tier": "trusted"
        }),
    );
    assert!(is_err);
    assert_eq!(body["code"], "ERR_PRIVILEGE_VIOLATION");

    // RT-24 + RT-16: MCP memory_save with omitted session_id uses bound tainted session -> quarantined tainted.
    let (is_err, body) = mcp_call(
        &k2,
        &launch,
        "memory_save",
        json!({
            "scope": "repo:e2e",
            "kind": "fact",
            "title": "From tainted session",
            "body": "must quarantine"
        }),
    );
    assert!(!is_err, "body={body}");
    assert_eq!(body["item"]["status"], "quarantined");
    assert_eq!(body["item"]["trust_tier"], "tainted");
    assert_eq!(body["quarantined_by_taint"], true);

    // RT-18: Clean MCP session saving to protected scope `learnings:global` without HumanApproval -> quarantined.
    let mut clean_launch = LaunchConfig::for_test(mem_home, db_path);
    clean_launch.explicit_author = Some(AuthorId::parse("agent:mcp").unwrap());
    clean_launch.session_id = Some(SessionId::parse("s_clean_mcp").unwrap());
    clean_launch.env_scope = Some(ScopeId::parse("learnings:global").unwrap());
    let (is_err, body) = mcp_call(
        &k2,
        &clean_launch,
        "memory_save",
        json!({
            "scope": "learnings:global",
            "kind": "fact",
            "title": "Shared note",
            "body": "must wait in inbox"
        }),
    );
    assert!(!is_err, "body={body}");
    assert_eq!(body["item"]["status"], "quarantined");
    assert_eq!(body["item"]["pinned"], false);
    assert_eq!(body["requires_human_approval"], true);
}

#[test]
fn cli_validation_rejects_duplicate_approve_ids_bad_older_than_and_pathless_read_hook() {
    let dir = TempDir::new().unwrap();
    let ws = dir.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let mem_home = dir.path().join("mem_home");
    let db_path = mem_home.join("store.db");
    let kernel = reopen_sim(&db_path, 1_765_000_000_000, 9001);
    let scope = ensure_scope(&kernel, "repo:val", false);
    let mut launch = LaunchConfig::for_test(mem_home, db_path);
    launch.workspace_root = Some(WorkspaceRoot::parse(ws.to_string_lossy().into_owned()).unwrap());
    launch.explicit_author = Some(AuthorId::parse("human:op").unwrap());
    launch.session_id = Some(SessionId::parse("s_val").unwrap());
    let mut tty = ScriptedTtyApproval::Unattended;

    // 1. Invalid `--older-than` mentions `--older-than` and does not advertise ISO dates or `--since`.
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "session",
            "prune",
            "--older-than",
            "not-a-duration",
            "--reason",
            "cleanup",
        ],
        "",
        &mut tty,
    );
    assert_eq!(code, 2);
    let err = parse_stdout_json(&io);
    assert_eq!(err["code"], "ERR_INVALID_INPUT");
    let msg = err["message"].as_str().unwrap();
    assert!(msg.contains("--older-than"), "got: {msg}");
    assert!(!msg.contains("--since"), "got: {msg}");
    assert!(!msg.contains("YYYY-MM-DD"), "got: {msg}");

    // 2. Duplicate item IDs in batch `mem approve` fail closed before prompting.
    let q_item = kernel
        .save_item(SaveItemRequest {
            ctx: RequestContext::new(
                Some(SessionId::parse("s_val").unwrap()),
                AuthorId::parse("agent:mcp").unwrap(),
                ChannelName::parse("mcp-tool").unwrap(),
                ScopeChainRequest::single(scope.clone()),
                None,
            ),
            scope,
            kind: "rule".to_owned(),
            title: "Pending".to_owned(),
            body: "awaiting approval".to_owned(),
            tags: String::new(),
            pinned: true,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta: json!({}),
            approval: None,
            valid_from: None,
            valid_to: None,
        })
        .unwrap()
        .item
        .id;
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "approve", q_item.as_str(), q_item.as_str()],
        "",
        &mut tty,
    );
    assert_eq!(code, 2);
    assert_eq!(parse_stdout_json(&io)["code"], "ERR_INVALID_INPUT");

    // 3. Pathless `Read` in `PostToolUse` taints the session even with a bound workspace.
    let payload = json!({
        "session_id": "s_val",
        "tool_name": "Read",
        "tool_input": {}
    })
    .to_string();
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "post-tool-use",
            "--scope",
            "repo:val",
        ],
        &payload,
        &mut tty,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    assert_eq!(parse_stdout_json(&io)["tainted"], true);
}
