#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::Parser;
use cz_cli::{
    BufferedCliIo, Cli, CliOverrides, LaunchConfig, ScriptedTtyApproval, run_cli_with_kernel,
};
use cz_core::{
    AuthorId, ChannelName, Kernel, KernelError, RequestContext, ScopeChainRequest, ScopeId,
};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::Value;
use tempfile::TempDir;

type SimKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;

struct TestEnv {
    _root: TempDir,
    scratch_dir: PathBuf,
    home_dir: PathBuf,
    repo_dir: PathBuf,
    mem_bin: PathBuf,
    dummy_kernel: SimKernel,
}

impl TestEnv {
    fn new(seed: u64) -> Self {
        let root = TempDir::new().unwrap();
        let root_canon = fs::canonicalize(root.path()).unwrap();
        let scratch_dir = root_canon.join("scratch");
        let home_dir = root_canon.join("home");
        let bin_dir = root_canon.join("bin");
        fs::create_dir_all(&scratch_dir).unwrap();
        fs::create_dir_all(&home_dir).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();

        let repo_dir = init_git_repo(&root_canon.join("repo"));
        let mem_bin = create_fake_executable(&bin_dir.join("mem"));

        let dummy_db = scratch_dir.join("dummy.db");
        let dummy_kernel = Kernel::open(
            cz_coding::coding_kernel_config(&dummy_db),
            SimClock::default(),
            SimWorkspaceFs::new(),
            SimEntropy::new(seed),
        )
        .unwrap();

        Self {
            _root: root,
            scratch_dir,
            home_dir,
            repo_dir,
            mem_bin,
            dummy_kernel,
        }
    }

    fn launch_with_env(&self, cwd: &Path, extra_env: &[(&str, &str)]) -> LaunchConfig {
        let mut env = BTreeMap::new();
        env.insert(
            "HOME".to_owned(),
            self.home_dir.to_string_lossy().into_owned(),
        );
        for &(k, v) in extra_env {
            env.insert(k.to_owned(), v.to_owned());
        }
        let mut launch =
            LaunchConfig::from_lookup(&CliOverrides::default(), Some(cwd), None, |key| {
                env.get(key).cloned()
            })
            .unwrap();
        launch.mem_binary = Some(self.mem_bin.clone());
        launch
    }
}

fn create_fake_executable(path: &Path) -> PathBuf {
    fs::write(path, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::canonicalize(path).unwrap()
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Cozilla Test")
        .env("GIT_AUTHOR_EMAIL", "test@cozilla.local")
        .env("GIT_COMMITTER_NAME", "Cozilla Test")
        .env("GIT_COMMITTER_EMAIL", "test@cozilla.local")
        .output()
        .expect("git CLI must be available for test fixtures");
    assert!(
        out.status.success(),
        "git {:?} in {} failed:\nstdout: {}\nstderr: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn init_git_repo(path: &Path) -> PathBuf {
    fs::create_dir_all(path).unwrap();
    run_git(path, &["init"]);
    fs::write(path.join("README.md"), "# test\n").unwrap();
    run_git(path, &["add", "README.md"]);
    run_git(path, &["commit", "-m", "init"]);
    fs::canonicalize(path).unwrap()
}

fn run_cli(kernel: &SimKernel, launch: &LaunchConfig, args: &[&str]) -> (u8, BufferedCliIo) {
    let cli = Cli::try_parse_from(args).unwrap();
    let mut io = BufferedCliIo::with_stdin("");
    let mut tty = ScriptedTtyApproval::Unattended;
    let code = run_cli_with_kernel(kernel, cli, launch, &mut io.as_io(), &mut tty);
    (code, io)
}

fn parse_stdout_json(io: &BufferedCliIo) -> Value {
    serde_json::from_str(io.stdout_str().trim()).expect("valid JSON on stdout")
}

#[test]
fn bare_init_creates_mem_home_0700_store_db_and_matches_scope_resolve_binding() {
    let env = TestEnv::new(4001);
    let launch = env.launch_with_env(&env.repo_dir, &[]);
    assert!(!launch.mem_home.exists());
    assert!(!launch.db_path.exists());

    let (code, io) = run_cli(&env.dummy_kernel, &launch, &["mem", "--json", "init"]);
    assert_eq!(
        code,
        0,
        "stdout={} stderr={}",
        io.stdout_str(),
        io.stderr_str()
    );
    let report = parse_stdout_json(&io);

    assert_eq!(report["mem_home"], launch.mem_home.to_str().unwrap());
    assert_eq!(report["db_path"], launch.db_path.to_str().unwrap());
    assert_eq!(report["mem_binary"], env.mem_bin.to_str().unwrap());
    assert_eq!(report["harness"], Value::Null);
    assert_eq!(report["mode"], "write");
    assert_eq!(report["files"], serde_json::json!([]));
    assert_eq!(report["notices"], serde_json::json!([]));

    // `$MEM_HOME` exists with mode 0700 (process `store.db` creation is verified in `cli_process.rs`).
    assert!(launch.mem_home.is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&launch.mem_home)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700, "MEM_HOME must be created with mode 0700");
    }

    // Binding object MUST be byte-identical to `mem scope resolve --json` for the same workspace.
    let (res_code, res_io) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "scope", "resolve"],
    );
    assert_eq!(res_code, 0);
    let resolve_json = parse_stdout_json(&res_io);
    assert_eq!(report["binding"], resolve_json);

    // `mem init` MUST NOT create scopes inside the open Kernel.
    let primary = ScopeId::parse(resolve_json["primary"].as_str().unwrap()).unwrap();
    let ctx = RequestContext::new(
        None,
        AuthorId::parse("local:human").unwrap(),
        ChannelName::parse("cli").unwrap(),
        ScopeChainRequest::single(primary.clone()),
        None,
    );
    assert!(matches!(
        env.dummy_kernel
            .scope_stats(&ctx, &ScopeChainRequest::single(primary)),
        Err(KernelError::ScopeNotFound(_))
    ));

    // Existing looser permissions (0755) on owned `$MEM_HOME` are tightened back to 0700.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&launch.mem_home, fs::Permissions::from_mode(0o755)).unwrap();
        let (code2, io2) = run_cli(&env.dummy_kernel, &launch, &["mem", "--json", "init"]);
        assert_eq!(code2, 0, "stderr={}", io2.stderr_str());
        let mode2 = fs::symlink_metadata(&launch.mem_home)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode2, 0o700);
    }

    // Non-executable `mem_binary` fails with exit 2 (`ERR_INVALID_INPUT`).
    let non_exec = env.scratch_dir.join("not-exec-mem");
    fs::write(&non_exec, "hello").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();
    }
    let mut bad_launch = launch.clone();
    bad_launch.mem_binary = Some(non_exec);
    let (bad_code, bad_io) = run_cli(&env.dummy_kernel, &bad_launch, &["mem", "--json", "init"]);
    assert_eq!(bad_code, 2);
    assert_eq!(parse_stdout_json(&bad_io)["code"], "ERR_INVALID_INPUT");

    // Symlinked `$MEM_HOME` fails with exit 3 (`ERR_PRIVILEGE_VIOLATION`).
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real_dir = env.scratch_dir.join("real_mem_home");
        fs::create_dir_all(&real_dir).unwrap();
        let sym_home = env.scratch_dir.join("sym_mem_home");
        symlink(&real_dir, &sym_home).unwrap();
        let mut sym_launch =
            env.launch_with_env(&env.repo_dir, &[("MEM_HOME", sym_home.to_str().unwrap())]);
        sym_launch.mem_binary = Some(env.mem_bin.clone());
        let (sym_code, sym_io) =
            run_cli(&env.dummy_kernel, &sym_launch, &["mem", "--json", "init"]);
        assert_eq!(sym_code, 3);
        assert_eq!(
            parse_stdout_json(&sym_io)["code"],
            "ERR_PRIVILEGE_VIOLATION"
        );
    }
}

#[test]
fn home_inside_git_worktree_is_refused_with_privilege_violation_and_writes_nothing() {
    let env = TestEnv::new(4003);
    let home_in_repo = env.repo_dir.join("fake-home");
    fs::create_dir_all(&home_in_repo).unwrap();

    // Case 1: HOME inside the Git worktree with `--harness claude` and MEM_HOME outside the repo.
    let outside_mem_home = env.scratch_dir.join("outside_mem_home");
    let launch_claude = env.launch_with_env(
        &env.repo_dir,
        &[
            ("HOME", home_in_repo.to_str().unwrap()),
            ("MEM_HOME", outside_mem_home.to_str().unwrap()),
        ],
    );
    let (code, io) = run_cli(
        &env.dummy_kernel,
        &launch_claude,
        &["mem", "--json", "init", "--harness", "claude"],
    );
    assert_eq!(
        code,
        3,
        "stdout={} stderr={}",
        io.stdout_str(),
        io.stderr_str()
    );
    assert_eq!(parse_stdout_json(&io)["code"], "ERR_PRIVILEGE_VIOLATION");
    assert!(!home_in_repo.join(".claude").exists());
    assert!(!home_in_repo.join(".claude.json").exists());
    assert!(
        !outside_mem_home.exists(),
        "nothing should be written when INV-03 refuses the target"
    );

    // Case 2: Bare `mem init` with HOME (and thus default MEM_HOME) inside the Git worktree.
    let launch_bare =
        env.launch_with_env(&env.repo_dir, &[("HOME", home_in_repo.to_str().unwrap())]);
    let (code2, io2) = run_cli(&env.dummy_kernel, &launch_bare, &["mem", "--json", "init"]);
    assert_eq!(
        code2,
        3,
        "stdout={} stderr={}",
        io2.stdout_str(),
        io2.stderr_str()
    );
    assert_eq!(parse_stdout_json(&io2)["code"], "ERR_PRIVILEGE_VIOLATION");
    assert!(!home_in_repo.join(".cozilla").exists());
}

#[test]
fn claude_init_on_empty_home_creates_hooks_12_deny_rules_mcp_and_is_idempotent() {
    let env = TestEnv::new(4010);
    let launch = env.launch_with_env(&env.repo_dir, &[]);

    let (code, io) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "claude"],
    );
    assert_eq!(
        code,
        0,
        "stdout={} stderr={}",
        io.stdout_str(),
        io.stderr_str()
    );
    let report = parse_stdout_json(&io);
    assert_eq!(report["harness"], "claude");
    assert_eq!(report["mode"], "write");
    assert_eq!(report["notices"], serde_json::json!([]));

    let files = report["files"].as_array().unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(files[0]["action"], "created");
    assert_eq!(files[1]["action"], "created");
    assert!(files[0].get("snippet").is_none());
    assert!(files[1].get("snippet").is_none());

    let settings_path = env.home_dir.join(".claude/settings.json");
    let claude_json_path = env.home_dir.join(".claude.json");
    assert_eq!(files[0]["path"], settings_path.to_str().unwrap());
    assert_eq!(files[1]["path"], claude_json_path.to_str().unwrap());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::symlink_metadata(&launch.mem_home)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(env.home_dir.join(".claude"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(&settings_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::symlink_metadata(&claude_json_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    let settings_raw = fs::read_to_string(&settings_path).unwrap();
    assert!(settings_raw.ends_with('\n'));
    let settings: Value = serde_json::from_str(&settings_raw).unwrap();
    let bin = env.mem_bin.to_str().unwrap();

    // Verify all 3 hook groups use shell form (no `args`), correct author, no `MEM_SCOPE`, and exact timeouts.
    let ups = settings["hooks"]["UserPromptSubmit"].as_array().unwrap();
    assert_eq!(ups.len(), 1);
    assert!(ups[0].get("matcher").is_none());
    let ups_h = &ups[0]["hooks"][0];
    assert_eq!(ups_h["type"], "command");
    assert_eq!(
        ups_h["command"],
        format!("MEM_AUTHOR=claude-code:agent '{bin}' hook user-prompt-submit")
    );
    assert_eq!(ups_h["timeout"], 10);
    assert!(ups_h.get("args").is_none());

    let ptu = settings["hooks"]["PostToolUse"].as_array().unwrap();
    assert_eq!(ptu.len(), 1);
    assert_eq!(ptu[0]["matcher"], "*");
    let ptu_h = &ptu[0]["hooks"][0];
    assert_eq!(ptu_h["type"], "command");
    assert_eq!(
        ptu_h["command"],
        format!("MEM_AUTHOR=claude-code:agent '{bin}' hook post-tool-use")
    );
    assert_eq!(ptu_h["timeout"], 10);
    assert!(ptu_h.get("args").is_none());

    let stop = settings["hooks"]["Stop"].as_array().unwrap();
    assert_eq!(stop.len(), 1);
    assert!(stop[0].get("matcher").is_none());
    let stop_h = &stop[0]["hooks"][0];
    assert_eq!(stop_h["type"], "command");
    assert_eq!(
        stop_h["command"],
        format!("MEM_AUTHOR=claude-code:agent '{bin}' hook stop")
    );
    assert_eq!(stop_h["timeout"], 15);
    assert!(stop_h.get("args").is_none());

    // Verify all 12 deny rules (6 bare `mem` + 6 absolute binary path).
    let deny: Vec<&str> = settings["permissions"]["deny"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let expected_deny = vec![
        "Bash(mem approve *)".to_owned(),
        "Bash(mem forget *)".to_owned(),
        "Bash(mem session prune *)".to_owned(),
        "Bash(mem inbox *--include-tainted*)".to_owned(),
        "Bash(mem save *--pin*)".to_owned(),
        "Bash(mem save *--approve*)".to_owned(),
        format!("Bash({bin} approve *)"),
        format!("Bash({bin} forget *)"),
        format!("Bash({bin} session prune *)"),
        format!("Bash({bin} inbox *--include-tainted*)"),
        format!("Bash({bin} save *--pin*)"),
        format!("Bash({bin} save *--approve*)"),
    ];
    assert_eq!(deny.len(), 12);
    for rule in &expected_deny {
        assert!(deny.contains(&rule.as_str()), "missing deny rule: {rule}");
    }

    // Verify `.claude.json` top-level `mcpServers.mem`.
    let claude_raw = fs::read_to_string(&claude_json_path).unwrap();
    assert!(claude_raw.ends_with('\n'));
    let claude_json: Value = serde_json::from_str(&claude_raw).unwrap();
    assert_eq!(
        claude_json["mcpServers"]["mem"],
        serde_json::json!({
            "type": "stdio",
            "command": bin,
            "args": ["mcp"],
            "env": {
                "MEM_AUTHOR": "claude-code:agent"
            }
        })
    );

    // Second run must be completely idempotent: every file `unchanged` and byte-identical.
    let (code2, io2) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "claude"],
    );
    assert_eq!(code2, 0, "stderr={}", io2.stderr_str());
    let report2 = parse_stdout_json(&io2);
    for entry in report2["files"].as_array().unwrap() {
        assert_eq!(entry["action"], "unchanged", "entry={entry}");
    }
    assert_eq!(fs::read_to_string(&settings_path).unwrap(), settings_raw);
    assert_eq!(fs::read_to_string(&claude_json_path).unwrap(), claude_raw);
    assert!(
        !env.home_dir
            .join(".claude/settings.json.mem-init.bak")
            .exists()
    );
    assert!(!env.home_dir.join(".claude.json.mem-init.bak").exists());

    // Verify `CLAUDE_CONFIG_DIR` override and POSIX single-quote escaping in binary path.
    let custom_claude_dir = env.scratch_dir.join("custom-claude");
    let quoted_bin_dir = env.scratch_dir.join("dir'with'quote");
    fs::create_dir_all(&quoted_bin_dir).unwrap();
    let quoted_bin = create_fake_executable(&quoted_bin_dir.join("mem"));
    let mut custom_launch = env.launch_with_env(
        &env.repo_dir,
        &[("CLAUDE_CONFIG_DIR", custom_claude_dir.to_str().unwrap())],
    );
    custom_launch.mem_binary = Some(quoted_bin);
    let (code3, io3) = run_cli(
        &env.dummy_kernel,
        &custom_launch,
        &["mem", "--json", "init", "--harness", "claude"],
    );
    assert_eq!(code3, 0, "stderr={}", io3.stderr_str());
    let custom_settings: Value =
        serde_json::from_str(&fs::read_to_string(custom_claude_dir.join("settings.json")).unwrap())
            .unwrap();
    let scratch_prefix = env.scratch_dir.to_str().unwrap();
    assert!(
        !scratch_prefix.contains('\''),
        "temp scratch dir should not contain single quotes: {scratch_prefix}"
    );
    assert_eq!(
        custom_settings["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"],
        format!(
            "MEM_AUTHOR=claude-code:agent '{scratch_prefix}/dir'\\''with'\\''quote/mem' hook user-prompt-submit"
        )
    );
    assert!(custom_claude_dir.join(".claude.json").is_file());
}

#[test]
fn claude_init_merges_existing_config_creates_one_time_backup_and_rejects_invalid_json() {
    let env = TestEnv::new(4011);
    let claude_dir = env.home_dir.join(".claude");
    fs::create_dir_all(&claude_dir).unwrap();

    let settings_path = claude_dir.join("settings.json");
    let orig_settings = r#"{
  "theme": "solarized",
  "hooks": {
    "UserPromptSubmit": [
      { "hooks": [{ "type": "command", "command": "echo foreign-hook" }] }
    ],
    "CustomEvent": [
      { "hooks": [{ "type": "command", "command": "echo keep-me" }] }
    ]
  },
  "permissions": {
    "allow": ["Read"],
    "deny": ["Bash(rm -rf *)", "Bash(mem approve *)"]
  }
}
"#;
    fs::write(&settings_path, orig_settings).unwrap();

    let claude_json_path = env.home_dir.join(".claude.json");
    let orig_claude_json = r#"{
  "projects": { "/tmp/demo": { "trusted": true } },
  "mcpServers": {
    "mem": {
      "type": "stdio",
      "command": "/custom/mem",
      "args": ["mcp"]
    }
  }
}
"#;
    fs::write(&claude_json_path, orig_claude_json).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&settings_path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&claude_json_path, fs::Permissions::from_mode(0o644)).unwrap();
    }

    let launch = env.launch_with_env(&env.repo_dir, &[]);
    let (code, io) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "claude"],
    );
    assert_eq!(
        code,
        0,
        "stdout={} stderr={}",
        io.stdout_str(),
        io.stderr_str()
    );
    let report = parse_stdout_json(&io);
    let files = report["files"].as_array().unwrap();
    assert_eq!(files[0]["action"], "updated");
    assert_eq!(files[1]["action"], "unchanged");

    // Notice emitted because existing `mcpServers.mem` differs from generated config.
    let notices: Vec<&str> = report["notices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        notices.iter().any(|n| n.contains("mcpServers.mem")),
        "expected notice about existing different mcpServers.mem, got {notices:?}"
    );
    // Existing `.claude.json` was left byte-identical and no backup created for it.
    assert_eq!(
        fs::read_to_string(&claude_json_path).unwrap(),
        orig_claude_json
    );
    assert!(!env.home_dir.join(".claude.json.mem-init.bak").exists());

    // `settings.json` preserved unknown keys, foreign hooks, and allow/deny rules.
    let merged: Value = serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
    assert_eq!(merged["theme"], "solarized");
    assert_eq!(
        merged["hooks"]["CustomEvent"][0]["hooks"][0]["command"],
        "echo keep-me"
    );
    let ups = merged["hooks"]["UserPromptSubmit"].as_array().unwrap();
    assert_eq!(ups.len(), 2);
    assert_eq!(ups[0]["hooks"][0]["command"], "echo foreign-hook");
    assert_eq!(merged["permissions"]["allow"], serde_json::json!(["Read"]));
    let deny = merged["permissions"]["deny"].as_array().unwrap();
    assert_eq!(
        deny.len(),
        13,
        "1 foreign + 12 mem rules (deduped): {deny:?}"
    );
    assert_eq!(deny[0], "Bash(rm -rf *)");

    // One-time backup created with original bytes and preserved mode 0644.
    let backup_path = claude_dir.join("settings.json.mem-init.bak");
    assert_eq!(fs::read_to_string(&backup_path).unwrap(), orig_settings);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::symlink_metadata(&settings_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert_eq!(
            fs::symlink_metadata(&backup_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
    }

    // Modifying settings.json and re-running updates settings.json without overwriting the one-time backup.
    let mut edited = merged.clone();
    edited["permissions"]["deny"].as_array_mut().unwrap().pop();
    fs::write(
        &settings_path,
        serde_json::to_string_pretty(&edited).unwrap(),
    )
    .unwrap();
    let (code_re, _) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "claude"],
    );
    assert_eq!(code_re, 0);
    assert_eq!(
        fs::read_to_string(&backup_path).unwrap(),
        orig_settings,
        "one-time backup must never be overwritten"
    );

    // Invalid JSON target returns exit 2 (`ERR_INVALID_INPUT`) and leaves file untouched.
    let bad_raw = "{ invalid json ";
    fs::write(&settings_path, bad_raw).unwrap();
    let (bad_code, bad_io) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "claude"],
    );
    assert_eq!(bad_code, 2);
    assert_eq!(parse_stdout_json(&bad_io)["code"], "ERR_INVALID_INPUT");
    assert_eq!(fs::read_to_string(&settings_path).unwrap(), bad_raw);

    // Non-object JSON target (`[]`) returns exit 2 (`ERR_INVALID_INPUT`) and leaves earlier target untouched.
    fs::write(&settings_path, "{}\n").unwrap();
    let array_raw = "[]\n";
    fs::write(&claude_json_path, array_raw).unwrap();
    let (arr_code, arr_io) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "claude"],
    );
    assert_eq!(arr_code, 2);
    assert_eq!(parse_stdout_json(&arr_io)["code"], "ERR_INVALID_INPUT");
    assert_eq!(fs::read_to_string(&claude_json_path).unwrap(), array_raw);
    assert_eq!(
        fs::read_to_string(&settings_path).unwrap(),
        "{}\n",
        "earlier target must remain untouched when a later target has invalid JSON"
    );
}

#[test]
fn codex_init_appends_toml_merges_hooks_writes_rules_and_is_idempotent() {
    let env = TestEnv::new(4020);
    let codex_dir = env.home_dir.join(".codex");
    fs::create_dir_all(&codex_dir).unwrap();

    // Existing config.toml with custom comments, a similar-prefix table, a commented header,
    // and intentionally NO trailing newline.
    let config_toml_path = codex_dir.join("config.toml");
    let orig_toml = "# User Codex config\nmodel = \"gpt-5\"\n# [mcp_servers.mem]\n\n[mcp_servers.mem_other]\ncommand = \"other\"";
    fs::write(&config_toml_path, orig_toml).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&config_toml_path, fs::Permissions::from_mode(0o644)).unwrap();
    }

    // Existing hooks.json with a foreign Stop hook and an unknown key.
    let hooks_path = codex_dir.join("hooks.json");
    let orig_hooks = r#"{
  "version": 1,
  "hooks": {
    "Stop": [
      { "hooks": [{ "type": "command", "command": "echo existing-stop" }] }
    ]
  }
}
"#;
    fs::write(&hooks_path, orig_hooks).unwrap();

    let launch = env.launch_with_env(&env.repo_dir, &[]);
    let (code, io) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "codex"],
    );
    assert_eq!(
        code,
        0,
        "stdout={} stderr={}",
        io.stdout_str(),
        io.stderr_str()
    );
    let report = parse_stdout_json(&io);
    assert_eq!(report["harness"], "codex");
    assert_eq!(report["mode"], "write");

    let files = report["files"].as_array().unwrap();
    assert_eq!(files.len(), 3);
    assert_eq!(files[0]["path"], config_toml_path.to_str().unwrap());
    assert_eq!(files[0]["action"], "updated");
    assert_eq!(files[1]["path"], hooks_path.to_str().unwrap());
    assert_eq!(files[1]["action"], "updated");
    let rules_path = codex_dir.join("rules/cozilla-mem.rules");
    assert_eq!(files[2]["path"], rules_path.to_str().unwrap());
    assert_eq!(files[2]["action"], "created");

    // Trust notice is always present for Codex.
    let notices: Vec<&str> = report["notices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        notices.contains(
            &"Run /hooks inside Codex to trust the new hooks (Codex keeps new hooks Untrusted until approved)."
        ),
        "missing Codex trust notice: {notices:?}"
    );

    // `config.toml` preserves exact original bytes as prefix and appends one `[mcp_servers.mem]` block.
    let bin = env.mem_bin.to_str().unwrap();
    let new_toml = fs::read_to_string(&config_toml_path).unwrap();
    assert!(
        new_toml.starts_with(orig_toml),
        "config.toml must preserve original bytes as exact prefix:\n{new_toml}"
    );
    assert_eq!(new_toml.matches("\n[mcp_servers.mem]\n").count(), 1);
    assert!(new_toml.contains(&format!("command = \"{bin}\"")));
    assert!(new_toml.contains("args = [\"mcp\"]"));
    assert!(new_toml.contains("startup_timeout_sec = 10"));
    assert!(new_toml.contains("tool_timeout_sec = 30"));
    assert!(new_toml.contains("[mcp_servers.mem.env]\nMEM_AUTHOR = \"codex:agent\""));
    assert!(new_toml.ends_with('\n'));

    // Backup created with original bytes and preserved mode 0644.
    let toml_bak = codex_dir.join("config.toml.mem-init.bak");
    assert_eq!(fs::read_to_string(&toml_bak).unwrap(), orig_toml);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::symlink_metadata(&config_toml_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert_eq!(
            fs::symlink_metadata(&toml_bak)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert_eq!(
            fs::symlink_metadata(&rules_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    // `hooks.json` preserved unknown key + foreign Stop hook and appended all 3 Codex hook groups (no `args`).
    let hooks_raw = fs::read_to_string(&hooks_path).unwrap();
    let hooks_json: Value = serde_json::from_str(&hooks_raw).unwrap();
    assert_eq!(hooks_json["version"], 1);
    assert_eq!(
        hooks_json["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"],
        format!("MEM_AUTHOR=codex:agent '{bin}' hook user-prompt-submit")
    );
    assert_eq!(hooks_json["hooks"]["PostToolUse"][0]["matcher"], "*");
    assert_eq!(
        hooks_json["hooks"]["PostToolUse"][0]["hooks"][0]["command"],
        format!("MEM_AUTHOR=codex:agent '{bin}' hook post-tool-use")
    );
    let stop_groups = hooks_json["hooks"]["Stop"].as_array().unwrap();
    assert_eq!(stop_groups.len(), 2);
    assert_eq!(stop_groups[0]["hooks"][0]["command"], "echo existing-stop");
    assert_eq!(
        stop_groups[1]["hooks"][0]["command"],
        format!("MEM_AUTHOR=codex:agent '{bin}' hook stop")
    );
    assert!(stop_groups[1]["hooks"][0].get("args").is_none());

    // `rules/cozilla-mem.rules` forbids bare `mem` and abs-path variants for approve|forget, session prune, inbox|save.
    let rules_raw = fs::read_to_string(&rules_path).unwrap();
    assert_eq!(rules_raw.matches("prefix_rule(").count(), 6);
    assert!(rules_raw.contains("pattern = [\"mem\", [\"approve\", \"forget\"]]"));
    assert!(rules_raw.contains(&format!("pattern = [\"{bin}\", [\"approve\", \"forget\"]]")));
    assert!(rules_raw.contains("pattern = [\"mem\", \"session\", \"prune\"]"));
    assert!(rules_raw.contains(&format!("pattern = [\"{bin}\", \"session\", \"prune\"]")));
    assert!(rules_raw.contains("pattern = [\"mem\", [\"inbox\", \"save\"]]"));
    assert!(rules_raw.contains(&format!("pattern = [\"{bin}\", [\"inbox\", \"save\"]]")));
    assert_eq!(rules_raw.matches("decision = \"forbidden\"").count(), 6);

    // Repeated run: all 3 files `unchanged`, byte-identical, still exactly one `[mcp_servers.mem]` block.
    let (code2, io2) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "codex"],
    );
    assert_eq!(code2, 0, "stderr={}", io2.stderr_str());
    let report2 = parse_stdout_json(&io2);
    for entry in report2["files"].as_array().unwrap() {
        assert_eq!(entry["action"], "unchanged", "entry={entry}");
    }
    assert_eq!(fs::read_to_string(&config_toml_path).unwrap(), new_toml);
    assert_eq!(fs::read_to_string(&hooks_path).unwrap(), hooks_raw);
    assert_eq!(fs::read_to_string(&rules_path).unwrap(), rules_raw);

    // `CODEX_HOME` env override installs into custom directory instead of `$HOME/.codex`.
    let custom_codex = env.scratch_dir.join("custom-codex");
    let custom_launch = env.launch_with_env(
        &env.repo_dir,
        &[("CODEX_HOME", custom_codex.to_str().unwrap())],
    );
    let (code3, io3) = run_cli(
        &env.dummy_kernel,
        &custom_launch,
        &["mem", "--json", "init", "--harness", "codex"],
    );
    assert_eq!(code3, 0, "stderr={}", io3.stderr_str());
    assert!(custom_codex.join("config.toml").is_file());
    assert!(custom_codex.join("hooks.json").is_file());
    assert!(custom_codex.join("rules/cozilla-mem.rules").is_file());
}

#[test]
fn t3_init_writes_t3_mcp_conditional_provider_hooks_and_warns_on_duplicate_mcp() {
    let env = TestEnv::new(4030);
    let launch = env.launch_with_env(&env.repo_dir, &[]);
    let bin = env.mem_bin.to_str().unwrap();

    // 1. Empty HOME (no Claude or Codex dirs): only `$HOME/.t3/userdata/settings.json` is written.
    let (code1, io1) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "t3"],
    );
    assert_eq!(
        code1,
        0,
        "stdout={} stderr={}",
        io1.stdout_str(),
        io1.stderr_str()
    );
    let report1 = parse_stdout_json(&io1);
    assert_eq!(report1["harness"], "t3");
    let files1 = report1["files"].as_array().unwrap();
    assert_eq!(files1.len(), 1);
    let t3_settings_path = env.home_dir.join(".t3/userdata/settings.json");
    assert_eq!(files1[0]["path"], t3_settings_path.to_str().unwrap());
    assert_eq!(files1[0]["action"], "created");

    let t3_json: Value =
        serde_json::from_str(&fs::read_to_string(&t3_settings_path).unwrap()).unwrap();
    assert_eq!(
        t3_json["mcpServers"]["mem"],
        serde_json::json!({
            "command": bin,
            "args": ["mcp"],
            "env": { "MEM_AUTHOR": "t3:agent" }
        })
    );
    assert!(!env.home_dir.join(".claude").exists());
    assert!(!env.home_dir.join(".claude.json").exists());
    assert!(!env.home_dir.join(".codex").exists());

    // 2. Only Claude dir exists: writes Claude hooks + deny, NOT `.claude.json` and NOT `.codex`.
    fs::create_dir_all(env.home_dir.join(".claude")).unwrap();
    let (code2, io2) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "t3"],
    );
    assert_eq!(code2, 0, "stderr={}", io2.stderr_str());
    let report2 = parse_stdout_json(&io2);
    let files2 = report2["files"].as_array().unwrap();
    assert_eq!(files2.len(), 2);
    assert_eq!(files2[0]["action"], "unchanged");
    assert_eq!(
        files2[1]["path"],
        env.home_dir.join(".claude/settings.json").to_str().unwrap()
    );
    assert_eq!(files2[1]["action"], "created");
    assert!(!env.home_dir.join(".claude.json").exists());
    assert!(!env.home_dir.join(".codex").exists());

    // 3. Both Claude and Codex dirs exist AND `mem` MCP already exists in both provider configs:
    //    writes Codex hooks + rules (NOT config.toml), leaves provider MCP files untouched,
    //    and emits double-registration warnings for both providers + Codex trust notice.
    let claude_json_path = env.home_dir.join(".claude.json");
    let orig_claude_json =
        "{\"mcpServers\":{\"mem\":{\"type\":\"stdio\",\"command\":\"mem\",\"args\":[\"mcp\"]}}}\n";
    fs::write(&claude_json_path, orig_claude_json).unwrap();

    let codex_dir = env.home_dir.join(".codex");
    fs::create_dir_all(&codex_dir).unwrap();
    let codex_toml_path = codex_dir.join("config.toml");
    let orig_codex_toml = "[mcp_servers.mem]\ncommand = \"mem\"\nargs = [\"mcp\"]\n";
    fs::write(&codex_toml_path, orig_codex_toml).unwrap();

    let (code3, io3) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "t3"],
    );
    assert_eq!(code3, 0, "stderr={}", io3.stderr_str());
    let report3 = parse_stdout_json(&io3);
    let files3 = report3["files"].as_array().unwrap();
    assert_eq!(files3.len(), 4);
    assert_eq!(files3[0]["action"], "unchanged"); // t3 settings
    assert_eq!(files3[1]["action"], "unchanged"); // claude settings
    assert_eq!(
        files3[2]["path"],
        codex_dir.join("hooks.json").to_str().unwrap()
    );
    assert_eq!(files3[2]["action"], "created");
    assert_eq!(
        files3[3]["path"],
        codex_dir.join("rules/cozilla-mem.rules").to_str().unwrap()
    );
    assert_eq!(files3[3]["action"], "created");

    // Provider MCP configs untouched.
    assert_eq!(
        fs::read_to_string(&claude_json_path).unwrap(),
        orig_claude_json
    );
    assert_eq!(
        fs::read_to_string(&codex_toml_path).unwrap(),
        orig_codex_toml
    );

    let notices: Vec<&str> = report3["notices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        notices
            .iter()
            .any(|n| n.contains(".claude.json") && n.to_ascii_lowercase().contains("duplicate")),
        "expected Claude duplicate-MCP warning in {notices:?}"
    );
    assert!(
        notices
            .iter()
            .any(|n| n.contains("config.toml") && n.to_ascii_lowercase().contains("duplicate")),
        "expected Codex duplicate-MCP warning in {notices:?}"
    );
    assert!(
        notices.contains(
            &"Run /hooks inside Codex to trust the new hooks (Codex keeps new hooks Untrusted until approved)."
        ),
        "expected Codex trust notice in {notices:?}"
    );

    // 4. Re-running T3 init reports every file `unchanged`.
    let (code4, io4) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "t3"],
    );
    assert_eq!(code4, 0, "stderr={}", io4.stderr_str());
    for entry in parse_stdout_json(&io4)["files"].as_array().unwrap() {
        assert_eq!(entry["action"], "unchanged", "entry={entry}");
    }
}

#[test]
fn print_mode_writes_no_harness_files_and_emits_valid_snippets_for_all_harnesses() {
    let env = TestEnv::new(4040);
    let launch = env.launch_with_env(&env.repo_dir, &[]);
    let bin = env.mem_bin.to_str().unwrap();

    // 1. `--harness claude --print`
    let (code_c, io_c) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "claude", "--print"],
    );
    assert_eq!(
        code_c,
        0,
        "stdout={} stderr={}",
        io_c.stdout_str(),
        io_c.stderr_str()
    );
    let rep_c = parse_stdout_json(&io_c);
    assert_eq!(rep_c["harness"], "claude");
    assert_eq!(rep_c["mode"], "print");
    // Step 1 ran: `$MEM_HOME` exists (process `store.db` creation is verified in `cli_process.rs`).
    assert!(launch.mem_home.is_dir());
    // Zero harness files written.
    assert!(!env.home_dir.join(".claude").exists());
    assert!(!env.home_dir.join(".claude.json").exists());

    let files_c = rep_c["files"].as_array().unwrap();
    assert_eq!(files_c.len(), 2);
    for entry in files_c {
        assert_eq!(entry["action"], "printed");
        let snippet = entry["snippet"].as_str().unwrap();
        let parsed: Value =
            serde_json::from_str(snippet).expect("Claude snippet must be valid JSON");
        assert!(parsed.is_object());
    }
    let claude_settings_snip: Value =
        serde_json::from_str(files_c[0]["snippet"].as_str().unwrap()).unwrap();
    assert_eq!(
        claude_settings_snip["permissions"]["deny"]
            .as_array()
            .unwrap()
            .len(),
        12
    );
    let claude_mcp_snip: Value =
        serde_json::from_str(files_c[1]["snippet"].as_str().unwrap()).unwrap();
    assert_eq!(claude_mcp_snip["mcpServers"]["mem"]["command"], bin);

    // 2. `--harness codex --print`
    let (code_x, io_x) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "codex", "--print"],
    );
    assert_eq!(code_x, 0, "stderr={}", io_x.stderr_str());
    let rep_x = parse_stdout_json(&io_x);
    assert_eq!(rep_x["harness"], "codex");
    assert_eq!(rep_x["mode"], "print");
    assert!(!env.home_dir.join(".codex").exists());

    let files_x = rep_x["files"].as_array().unwrap();
    assert_eq!(files_x.len(), 3);
    for entry in files_x {
        assert_eq!(entry["action"], "printed");
        assert!(!entry["snippet"].as_str().unwrap().is_empty());
    }
    assert!(
        files_x[0]["snippet"]
            .as_str()
            .unwrap()
            .contains("[mcp_servers.mem]")
    );
    let codex_hooks_snip: Value = serde_json::from_str(files_x[1]["snippet"].as_str().unwrap())
        .expect("Codex hooks snippet must be valid JSON");
    assert!(codex_hooks_snip["hooks"]["PostToolUse"].is_array());
    assert_eq!(
        files_x[2]["snippet"]
            .as_str()
            .unwrap()
            .matches("prefix_rule(")
            .count(),
        6
    );
    assert!(
        rep_x["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n.as_str().unwrap().contains("/hooks"))
    );

    // 3. `--harness t3 --print` (with no provider dirs, plus human-readable output check)
    let (code_t, io_t) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "t3", "--print"],
    );
    assert_eq!(code_t, 0, "stderr={}", io_t.stderr_str());
    let rep_t = parse_stdout_json(&io_t);
    assert_eq!(rep_t["harness"], "t3");
    assert_eq!(rep_t["mode"], "print");
    assert!(!env.home_dir.join(".t3").exists());
    let files_t = rep_t["files"].as_array().unwrap();
    assert_eq!(files_t.len(), 1);
    assert_eq!(files_t[0]["action"], "printed");
    let t3_snip: Value = serde_json::from_str(files_t[0]["snippet"].as_str().unwrap())
        .expect("T3 snippet must be valid JSON");
    assert_eq!(
        t3_snip["mcpServers"]["mem"]["env"]["MEM_AUTHOR"],
        "t3:agent"
    );

    // Human output (non-`--json`) in print mode prints concise lines, target path, and snippet.
    let (code_h, io_h) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "init", "--harness", "codex", "--print"],
    );
    assert_eq!(code_h, 0, "stderr={}", io_h.stderr_str());
    let human = io_h.stdout_str();
    assert!(human.contains("mem_home: "));
    assert!(human.contains("scope: repo:"));
    assert!(human.contains("target: "));
    assert!(human.contains("[mcp_servers.mem]"));
    assert!(human.contains("notice: Run /hooks inside Codex"));
    assert!(!env.home_dir.join(".codex").exists());
}

#[cfg(unix)]
#[test]
fn symlinked_harness_target_is_refused_in_write_mode_and_allowed_in_print_mode() {
    use std::os::unix::fs::symlink;

    let env = TestEnv::new(4050);
    let dotfiles_dir = env.scratch_dir.join("dotfiles");
    fs::create_dir_all(&dotfiles_dir).unwrap();
    let dotfiles_settings = dotfiles_dir.join("claude-settings.json");
    let orig_dotfiles_bytes = "{\n  \"theme\": \"dotfiles-keep\"\n}\n";
    fs::write(&dotfiles_settings, orig_dotfiles_bytes).unwrap();

    let claude_dir = env.home_dir.join(".claude");
    fs::create_dir_all(&claude_dir).unwrap();
    let settings_link = claude_dir.join("settings.json");
    symlink(&dotfiles_settings, &settings_link).unwrap();

    let launch = env.launch_with_env(&env.repo_dir, &[]);

    // (a) Write mode refuses the whole init before creating any file or `$MEM_HOME`.
    let (code_w, io_w) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "claude"],
    );
    assert_eq!(
        code_w,
        3,
        "stdout={} stderr={}",
        io_w.stdout_str(),
        io_w.stderr_str()
    );
    let err_json = parse_stdout_json(&io_w);
    assert_eq!(err_json["code"], "ERR_PRIVILEGE_VIOLATION");
    let msg = err_json["message"].as_str().unwrap();
    assert!(
        msg.contains(settings_link.to_str().unwrap()),
        "error message must name symlink path: {msg}"
    );
    assert!(
        msg.contains("mem init --harness claude --print"),
        "error message must suggest --print command: {msg}"
    );
    assert!(
        fs::symlink_metadata(&settings_link)
            .unwrap()
            .file_type()
            .is_symlink(),
        "symlink must remain intact"
    );
    assert_eq!(
        fs::read_to_string(&dotfiles_settings).unwrap(),
        orig_dotfiles_bytes,
        "symlink target bytes must remain unchanged"
    );
    assert!(!env.home_dir.join(".claude.json").exists());
    assert!(!claude_dir.join("settings.json.mem-init.bak").exists());
    assert!(!launch.mem_home.exists());

    // (b) Same layout with `--print` succeeds and reports the path without modifying anything.
    let (code_p, io_p) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "claude", "--print"],
    );
    assert_eq!(
        code_p,
        0,
        "stdout={} stderr={}",
        io_p.stdout_str(),
        io_p.stderr_str()
    );
    let rep_p = parse_stdout_json(&io_p);
    assert_eq!(rep_p["mode"], "print");
    let files_p = rep_p["files"].as_array().unwrap();
    assert_eq!(files_p.len(), 2);
    assert_eq!(files_p[0]["path"], settings_link.to_str().unwrap());
    assert_eq!(files_p[0]["action"], "printed");
    assert_eq!(files_p[1]["action"], "printed");
    assert!(
        fs::symlink_metadata(&settings_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        fs::read_to_string(&dotfiles_settings).unwrap(),
        orig_dotfiles_bytes
    );
    assert!(!env.home_dir.join(".claude.json").exists());

    // (c) Dangling symlinked Codex `config.toml` is also refused in write mode before creating hooks/rules.
    let codex_dir = env.home_dir.join(".codex");
    fs::create_dir_all(&codex_dir).unwrap();
    let dangling_toml = codex_dir.join("config.toml");
    symlink(dotfiles_dir.join("does-not-exist.toml"), &dangling_toml).unwrap();
    let (code_x, io_x) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "codex"],
    );
    assert_eq!(code_x, 3);
    let err_x = parse_stdout_json(&io_x);
    assert_eq!(err_x["code"], "ERR_PRIVILEGE_VIOLATION");
    assert!(
        err_x["message"]
            .as_str()
            .unwrap()
            .contains("mem init --harness codex --print")
    );
    assert!(!codex_dir.join("hooks.json").exists());
    assert!(!codex_dir.join("rules").exists());
}

#[test]
fn codex_init_handles_subtable_inline_key_and_top_level_inline_mcp_servers_safely() {
    let env = TestEnv::new(4060);
    let bin = env.mem_bin.to_str().unwrap();

    // Case (a): `[mcp_servers.mem.env]` subtable header -> unchanged + already-defined notice, no append.
    let dir_a = env.scratch_dir.join("codex-case-a");
    fs::create_dir_all(&dir_a).unwrap();
    let toml_a = dir_a.join("config.toml");
    let orig_a = "[mcp_servers.mem.env]\nMEM_AUTHOR = \"custom\"\n";
    fs::write(&toml_a, orig_a).unwrap();
    let launch_a = env.launch_with_env(&env.repo_dir, &[("CODEX_HOME", dir_a.to_str().unwrap())]);
    let (code_a, io_a) = run_cli(
        &env.dummy_kernel,
        &launch_a,
        &["mem", "--json", "init", "--harness", "codex"],
    );
    assert_eq!(code_a, 0, "stderr={}", io_a.stderr_str());
    let rep_a = parse_stdout_json(&io_a);
    assert_eq!(rep_a["files"][0]["action"], "unchanged");
    assert!(rep_a["files"][0].get("snippet").is_none());
    assert_eq!(fs::read_to_string(&toml_a).unwrap(), orig_a);
    let expected_notice_a = format!(
        "mem MCP server already defined in {}; left untouched",
        toml_a.display()
    );
    assert!(
        rep_a["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some(expected_notice_a.as_str())),
        "missing case (a) notice in {}",
        rep_a["notices"]
    );

    // Case (b): `[mcp_servers]` table with `mem = ...` (and `mem.command = ...`) -> unchanged + already-defined notice.
    for (idx, orig_b) in [
        "[mcp_servers]\nmem = { command = \"mem\", args = [\"mcp\"] }\n",
        "[mcp_servers]\nmem.command = \"mem\"\n",
    ]
    .into_iter()
    .enumerate()
    {
        let dir_b = env.scratch_dir.join(format!("codex-case-b-{idx}"));
        fs::create_dir_all(&dir_b).unwrap();
        let toml_b = dir_b.join("config.toml");
        fs::write(&toml_b, orig_b).unwrap();
        let launch_b =
            env.launch_with_env(&env.repo_dir, &[("CODEX_HOME", dir_b.to_str().unwrap())]);
        let (code_b, io_b) = run_cli(
            &env.dummy_kernel,
            &launch_b,
            &["mem", "--json", "init", "--harness", "codex"],
        );
        assert_eq!(code_b, 0, "stderr={}", io_b.stderr_str());
        let rep_b = parse_stdout_json(&io_b);
        assert_eq!(rep_b["files"][0]["action"], "unchanged");
        assert!(rep_b["files"][0].get("snippet").is_none());
        assert_eq!(fs::read_to_string(&toml_b).unwrap(), orig_b);
        let expected_notice_b = format!(
            "mem MCP server already defined in {}; left untouched",
            toml_b.display()
        );
        assert!(
            rep_b["notices"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str() == Some(expected_notice_b.as_str())),
            "missing case (b-{idx}) notice in {}",
            rep_b["notices"]
        );
    }

    // Case (c): top-level inline/dotted `mcp_servers` -> unchanged + inline notice + snippet included, file untouched.
    for (idx, orig_c) in [
        "mcp_servers = { other = { command = \"other\" } }\n",
        "mcp_servers.other.command = \"other\"\n",
    ]
    .into_iter()
    .enumerate()
    {
        let dir_c = env.scratch_dir.join(format!("codex-case-c-{idx}"));
        fs::create_dir_all(&dir_c).unwrap();
        let toml_c = dir_c.join("config.toml");
        fs::write(&toml_c, orig_c).unwrap();
        let launch_c =
            env.launch_with_env(&env.repo_dir, &[("CODEX_HOME", dir_c.to_str().unwrap())]);
        let (code_c, io_c) = run_cli(
            &env.dummy_kernel,
            &launch_c,
            &["mem", "--json", "init", "--harness", "codex"],
        );
        assert_eq!(code_c, 0, "stderr={}", io_c.stderr_str());
        let rep_c = parse_stdout_json(&io_c);
        assert_eq!(rep_c["files"][0]["action"], "unchanged");
        assert_eq!(fs::read_to_string(&toml_c).unwrap(), orig_c);
        let snippet = rep_c["files"][0]["snippet"]
            .as_str()
            .expect("case (c) must include the TOML block as report snippet");
        assert!(snippet.contains("[mcp_servers.mem]"));
        assert!(snippet.contains(&format!("command = \"{bin}\"")));
        let expected_notice_c = format!(
            "cannot safely append [mcp_servers.mem] to {}: mcp_servers is defined inline; add the printed block manually",
            toml_c.display()
        );
        assert!(
            rep_c["notices"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str() == Some(expected_notice_c.as_str())),
            "missing case (c-{idx}) notice in {}",
            rep_c["notices"]
        );
    }

    // Normal file with `[mcp_servers]` (defining only `other`) and `[[profiles]]` (defining `mem`)
    // still appends exactly one `[mcp_servers.mem]` block.
    let dir_n = env.scratch_dir.join("codex-case-normal");
    fs::create_dir_all(&dir_n).unwrap();
    let toml_n = dir_n.join("config.toml");
    let orig_n =
        "[mcp_servers]\nother = { command = \"other\" }\n\n[[profiles]]\nmem = \"unrelated\"\n";
    fs::write(&toml_n, orig_n).unwrap();
    let launch_n = env.launch_with_env(&env.repo_dir, &[("CODEX_HOME", dir_n.to_str().unwrap())]);
    let (code_n, io_n) = run_cli(
        &env.dummy_kernel,
        &launch_n,
        &["mem", "--json", "init", "--harness", "codex"],
    );
    assert_eq!(code_n, 0, "stderr={}", io_n.stderr_str());
    let rep_n = parse_stdout_json(&io_n);
    assert_eq!(rep_n["files"][0]["action"], "updated");
    let updated_n = fs::read_to_string(&toml_n).unwrap();
    assert!(updated_n.starts_with(orig_n));
    assert_eq!(updated_n.matches("\n[mcp_servers.mem]\n").count(), 1);

    // Multiline string example 1: `[example]` inside a triple-quoted string followed by top-level
    // inline `mcp_servers = { other = { command = "abc" } }` MUST NOT append (would corrupt TOML);
    // returns unchanged + cannot-safely-append notice + snippet, bytes untouched.
    let dir_ml1 = env.scratch_dir.join("codex-multiline-inline");
    fs::create_dir_all(&dir_ml1).unwrap();
    let toml_ml1 = dir_ml1.join("config.toml");
    let orig_ml1 = "developer_instructions = \"\"\"\n[example]\n\"\"\"\nmcp_servers = { other = { command = \"abc\" } }\n";
    fs::write(&toml_ml1, orig_ml1).unwrap();
    let launch_ml1 =
        env.launch_with_env(&env.repo_dir, &[("CODEX_HOME", dir_ml1.to_str().unwrap())]);
    let (code_ml1, io_ml1) = run_cli(
        &env.dummy_kernel,
        &launch_ml1,
        &["mem", "--json", "init", "--harness", "codex"],
    );
    assert_eq!(code_ml1, 0, "stderr={}", io_ml1.stderr_str());
    let rep_ml1 = parse_stdout_json(&io_ml1);
    assert_eq!(rep_ml1["files"][0]["action"], "unchanged");
    assert_eq!(fs::read_to_string(&toml_ml1).unwrap(), orig_ml1);
    let snip_ml1 = rep_ml1["files"][0]["snippet"]
        .as_str()
        .expect("multiline inline mcp_servers must include snippet");
    assert!(snip_ml1.contains("[mcp_servers.mem]"));
    assert!(
        rep_ml1["notices"].as_array().unwrap().iter().any(|v| v
            .as_str()
            .is_some_and(|s| s.contains("cannot safely append [mcp_servers.mem]"))),
        "missing cannot-safely-append notice: {}",
        rep_ml1["notices"]
    );

    // Multiline string example 2: literal `[mcp_servers.mem]` inside a triple-quoted string value
    // is NOT a table header; init MUST append `[mcp_servers.mem]` and preserve original bytes.
    let dir_ml2 = env.scratch_dir.join("codex-multiline-literal");
    fs::create_dir_all(&dir_ml2).unwrap();
    let toml_ml2 = dir_ml2.join("config.toml");
    let orig_ml2 =
        "developer_instructions = \"\"\"\n[mcp_servers.mem]\ncommand = \"fake\"\n\"\"\"\n";
    fs::write(&toml_ml2, orig_ml2).unwrap();
    let launch_ml2 =
        env.launch_with_env(&env.repo_dir, &[("CODEX_HOME", dir_ml2.to_str().unwrap())]);
    let (code_ml2, io_ml2) = run_cli(
        &env.dummy_kernel,
        &launch_ml2,
        &["mem", "--json", "init", "--harness", "codex"],
    );
    assert_eq!(code_ml2, 0, "stderr={}", io_ml2.stderr_str());
    let rep_ml2 = parse_stdout_json(&io_ml2);
    assert_eq!(rep_ml2["files"][0]["action"], "updated");
    let updated_ml2 = fs::read_to_string(&toml_ml2).unwrap();
    assert!(updated_ml2.starts_with(orig_ml2));
    assert!(updated_ml2.contains(&format!("command = \"{bin}\"")));

    // Invalid existing TOML fails with exit 2 (`ERR_INVALID_INPUT`) and leaves file untouched.
    let dir_bad = env.scratch_dir.join("codex-invalid-toml");
    fs::create_dir_all(&dir_bad).unwrap();
    let toml_bad = dir_bad.join("config.toml");
    let orig_bad = "model = \"unterminated\n";
    fs::write(&toml_bad, orig_bad).unwrap();
    let launch_bad =
        env.launch_with_env(&env.repo_dir, &[("CODEX_HOME", dir_bad.to_str().unwrap())]);
    let (code_bad, io_bad) = run_cli(
        &env.dummy_kernel,
        &launch_bad,
        &["mem", "--json", "init", "--harness", "codex"],
    );
    assert_eq!(code_bad, 2, "stderr={}", io_bad.stderr_str());
    assert_eq!(parse_stdout_json(&io_bad)["code"], "ERR_INVALID_INPUT");
    assert_eq!(fs::read_to_string(&toml_bad).unwrap(), orig_bad);
}

#[test]
fn explicit_mem_scope_still_enforces_inv03_guard_inside_git_worktree() {
    let env = TestEnv::new(4070);
    let nested_ws = env.repo_dir.join("crates/app");
    fs::create_dir_all(&nested_ws).unwrap();
    let home_in_repo = env.repo_dir.join("explicit-home");
    fs::create_dir_all(&home_in_repo).unwrap();
    let outside_mem_home = env.scratch_dir.join("outside-mem-home-explicit");

    // Case 1: MEM_SCOPE set + HOME inside the Git worktree + `--harness claude`.
    let launch_claude = env.launch_with_env(
        &nested_ws,
        &[
            ("MEM_SCOPE", "repo:explicit-override"),
            ("HOME", home_in_repo.to_str().unwrap()),
            ("MEM_HOME", outside_mem_home.to_str().unwrap()),
        ],
    );
    let (code, io) = run_cli(
        &env.dummy_kernel,
        &launch_claude,
        &["mem", "--json", "init", "--harness", "claude"],
    );
    assert_eq!(
        code,
        3,
        "stdout={} stderr={}",
        io.stdout_str(),
        io.stderr_str()
    );
    assert_eq!(parse_stdout_json(&io)["code"], "ERR_PRIVILEGE_VIOLATION");
    assert!(!home_in_repo.join(".claude").exists());
    assert!(!home_in_repo.join(".claude.json").exists());
    assert!(!outside_mem_home.exists());

    // Case 2: MEM_SCOPE set + HOME (and therefore default MEM_HOME/store.db) inside the Git worktree.
    let launch_bare = env.launch_with_env(
        &nested_ws,
        &[
            ("MEM_SCOPE", "repo:explicit-override"),
            ("HOME", home_in_repo.to_str().unwrap()),
        ],
    );
    let (code2, io2) = run_cli(&env.dummy_kernel, &launch_bare, &["mem", "--json", "init"]);
    assert_eq!(
        code2,
        3,
        "stdout={} stderr={}",
        io2.stdout_str(),
        io2.stderr_str()
    );
    assert_eq!(parse_stdout_json(&io2)["code"], "ERR_PRIVILEGE_VIOLATION");
    assert!(!launch_bare.mem_home.exists());
    assert!(!launch_bare.db_path.exists());
}

#[cfg(unix)]
#[test]
fn symlinked_store_db_is_refused_before_kernel_open_and_preserves_target_bytes() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let env = TestEnv::new(4071);

    // Case A: `$MEM_HOME/store.db` symlinked into a tracked file inside the Git worktree.
    let tracked_file = env.repo_dir.join("README.md");
    let orig_tracked_bytes = fs::read(&tracked_file).unwrap();
    let mem_home_a = env.scratch_dir.join("mem-home-symlink-db-a");
    fs::create_dir_all(&mem_home_a).unwrap();
    fs::set_permissions(&mem_home_a, fs::Permissions::from_mode(0o700)).unwrap();
    let db_link_a = mem_home_a.join("store.db");
    symlink(&tracked_file, &db_link_a).unwrap();

    let launch_a =
        env.launch_with_env(&env.repo_dir, &[("MEM_HOME", mem_home_a.to_str().unwrap())]);
    let (code_a, io_a) = run_cli(
        &env.dummy_kernel,
        &launch_a,
        &["mem", "--json", "init", "--harness", "claude"],
    );
    assert_eq!(
        code_a,
        3,
        "stdout={} stderr={}",
        io_a.stdout_str(),
        io_a.stderr_str()
    );
    assert_eq!(parse_stdout_json(&io_a)["code"], "ERR_PRIVILEGE_VIOLATION");
    assert_eq!(
        fs::read(&tracked_file).unwrap(),
        orig_tracked_bytes,
        "worktree target bytes must remain unchanged"
    );
    assert!(!env.home_dir.join(".claude").exists());
    assert!(!env.home_dir.join(".claude.json").exists());

    // Case B: `$MEM_HOME/store.db` symlinked outside any Git worktree (even with `--print`).
    let outside_target = env.scratch_dir.join("outside-file.txt");
    let orig_outside_bytes = b"sentinel outside bytes\n".to_vec();
    fs::write(&outside_target, &orig_outside_bytes).unwrap();
    let mem_home_b = env.scratch_dir.join("mem-home-symlink-db-b");
    fs::create_dir_all(&mem_home_b).unwrap();
    fs::set_permissions(&mem_home_b, fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&outside_target, mem_home_b.join("store.db")).unwrap();

    let launch_b = env.launch_with_env(
        &env.scratch_dir,
        &[("MEM_HOME", mem_home_b.to_str().unwrap())],
    );
    let (code_b, io_b) = run_cli(
        &env.dummy_kernel,
        &launch_b,
        &["mem", "--json", "init", "--harness", "claude", "--print"],
    );
    assert_eq!(
        code_b,
        3,
        "stdout={} stderr={}",
        io_b.stdout_str(),
        io_b.stderr_str()
    );
    assert_eq!(parse_stdout_json(&io_b)["code"], "ERR_PRIVILEGE_VIOLATION");
    assert_eq!(fs::read(&outside_target).unwrap(), orig_outside_bytes);

    // Case C: Dangling `$MEM_HOME/store.db` symlink pointing to a non-existent file inside the worktree.
    let nonexistent_in_repo = env.repo_dir.join("would-be-created.db");
    let mem_home_c = env.scratch_dir.join("mem-home-symlink-db-c");
    fs::create_dir_all(&mem_home_c).unwrap();
    fs::set_permissions(&mem_home_c, fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&nonexistent_in_repo, mem_home_c.join("store.db")).unwrap();

    let launch_c =
        env.launch_with_env(&env.repo_dir, &[("MEM_HOME", mem_home_c.to_str().unwrap())]);
    let (code_c, io_c) = run_cli(&env.dummy_kernel, &launch_c, &["mem", "--json", "init"]);
    assert_eq!(
        code_c,
        3,
        "stdout={} stderr={}",
        io_c.stdout_str(),
        io_c.stderr_str()
    );
    assert_eq!(parse_stdout_json(&io_c)["code"], "ERR_PRIVILEGE_VIOLATION");
    assert!(!nonexistent_in_repo.exists());
}

#[test]
fn codex_init_handles_escaped_mcp_servers_keys_without_appending() {
    let env = TestEnv::new(4072);
    let bin = env.mem_bin.to_str().unwrap();

    // Escaped keys that decode to `mcp_servers.mem` are recognized as already defined
    // by `toml_edit` -> unchanged + already-defined notice, bytes untouched.
    for (idx, orig) in [
        "[mcp_servers.\"m\\u0065m\"]\ncommand = \"mem\"\n",
        "[mcp_servers.\"\\u006dem\"]\ncommand = \"mem\"\n",
        "[mcp_servers.\"m\\U00000065m\"]\ncommand = \"mem\"\n",
        "[mcp_servers.\"m\\u0065m\".env]\nMEM_AUTHOR = \"codex:agent\"\n",
        "[mcp_servers]\n\"m\\u0065m\" = { command = \"mem\" }\n",
        "[mcp_servers]\n\"m\\U00000065m\".command = \"mem\"\n",
        "[\"mcp\\u005fservers\".mem]\ncommand = \"mem\"\n",
    ]
    .into_iter()
    .enumerate()
    {
        let dir = env.scratch_dir.join(format!("codex-escaped-{idx}"));
        fs::create_dir_all(&dir).unwrap();
        let toml_path = dir.join("config.toml");
        fs::write(&toml_path, orig).unwrap();

        let launch = env.launch_with_env(&env.repo_dir, &[("CODEX_HOME", dir.to_str().unwrap())]);
        let (code, io) = run_cli(
            &env.dummy_kernel,
            &launch,
            &["mem", "--json", "init", "--harness", "codex"],
        );
        assert_eq!(
            code,
            0,
            "case {idx}: stdout={} stderr={}",
            io.stdout_str(),
            io.stderr_str()
        );
        let rep = parse_stdout_json(&io);
        assert_eq!(
            rep["files"][0]["action"], "unchanged",
            "case {idx} must not append to escaped-key config.toml: {rep}"
        );
        assert_eq!(
            fs::read_to_string(&toml_path).unwrap(),
            orig,
            "case {idx} must leave config.toml bytes untouched"
        );
        assert!(
            rep["files"][0].get("snippet").is_none(),
            "already-defined escaped key case {idx} should not emit snippet"
        );
        assert!(
            rep["notices"].as_array().unwrap().iter().any(|v| v
                .as_str()
                .is_some_and(|s| s.contains("mem MCP server already defined"))),
            "case {idx} must emit already-defined notice: {}",
            rep["notices"]
        );
    }

    // Escaped inline `mcp_servers` without `mem` -> unchanged + cannot-safely-append + snippet.
    let dir_inline = env.scratch_dir.join("codex-escaped-inline");
    fs::create_dir_all(&dir_inline).unwrap();
    let toml_inline = dir_inline.join("config.toml");
    let orig_inline = "\"mcp\\u005fservers\" = { other = { command = \"x\" } }\n";
    fs::write(&toml_inline, orig_inline).unwrap();
    let launch_inline = env.launch_with_env(
        &env.repo_dir,
        &[("CODEX_HOME", dir_inline.to_str().unwrap())],
    );
    let (code_i, io_i) = run_cli(
        &env.dummy_kernel,
        &launch_inline,
        &["mem", "--json", "init", "--harness", "codex"],
    );
    assert_eq!(code_i, 0, "stderr={}", io_i.stderr_str());
    let rep_i = parse_stdout_json(&io_i);
    assert_eq!(rep_i["files"][0]["action"], "unchanged");
    assert_eq!(fs::read_to_string(&toml_inline).unwrap(), orig_inline);
    let snippet_i = rep_i["files"][0]["snippet"]
        .as_str()
        .expect("escaped inline mcp_servers must include snippet");
    assert!(snippet_i.contains("[mcp_servers.mem]"));
    assert!(snippet_i.contains(&format!("command = \"{bin}\"")));
    assert!(
        rep_i["notices"].as_array().unwrap().iter().any(|v| v
            .as_str()
            .is_some_and(|s| s.contains("cannot safely append [mcp_servers.mem]"))),
        "missing cannot-safely-append notice: {}",
        rep_i["notices"]
    );
}

#[test]
fn relative_db_and_harness_paths_resolve_against_launch_cwd_not_workspace_root() {
    let env = TestEnv::new(4073);
    let nested_cwd = env.repo_dir.join("a/b");
    fs::create_dir_all(&nested_cwd).unwrap();

    // Case 1: cwd is `repo/a/b`, `--workspace-root` is `repo`, `--db ../oops.db` resolves to
    // `repo/a/oops.db` (inside the worktree) and MUST be refused with `ERR_PRIVILEGE_VIOLATION`
    // (previously resolved against `repo` -> `repo/../oops.db`, bypassing INV-03).
    let outside_mem_home = env.scratch_dir.join("mem-home-rel-db");
    let launch_db = env.launch_with_env(
        &nested_cwd,
        &[("MEM_HOME", outside_mem_home.to_str().unwrap())],
    );
    let (code_db, io_db) = run_cli(
        &env.dummy_kernel,
        &launch_db,
        &[
            "mem",
            "--json",
            "--workspace-root",
            env.repo_dir.to_str().unwrap(),
            "--db",
            "../oops.db",
            "init",
        ],
    );
    assert_eq!(
        code_db,
        3,
        "stdout={} stderr={}",
        io_db.stdout_str(),
        io_db.stderr_str()
    );
    assert_eq!(parse_stdout_json(&io_db)["code"], "ERR_PRIVILEGE_VIOLATION");
    assert!(!env.repo_dir.join("a/oops.db").exists());
    assert!(!outside_mem_home.exists());

    // Case 2: cwd is `repo/a/b`, `--workspace-root` is `repo`, relative `CODEX_HOME=../inside-codex`
    // resolves to `repo/a/inside-codex` (inside the worktree) and MUST be refused.
    let launch_codex_in = env.launch_with_env(
        &nested_cwd,
        &[
            ("MEM_HOME", outside_mem_home.to_str().unwrap()),
            ("CODEX_HOME", "../inside-codex"),
        ],
    );
    let (code_in, io_in) = run_cli(
        &env.dummy_kernel,
        &launch_codex_in,
        &[
            "mem",
            "--json",
            "--workspace-root",
            env.repo_dir.to_str().unwrap(),
            "init",
            "--harness",
            "codex",
        ],
    );
    assert_eq!(
        code_in,
        3,
        "stdout={} stderr={}",
        io_in.stdout_str(),
        io_in.stderr_str()
    );
    assert_eq!(parse_stdout_json(&io_in)["code"], "ERR_PRIVILEGE_VIOLATION");
    assert!(!env.repo_dir.join("a/inside-codex").exists());
    assert!(!outside_mem_home.exists());

    // Case 3: cwd is OUTSIDE the repo (`scratch/launch-dir`), `--workspace-root` is `repo`,
    // relative `CODEX_HOME=rel-codex` and `MEM_HOME=rel-mem` resolve against `launch-dir` (outside
    // the repo), succeed, and write into `launch-dir`, NOT inside `repo`.
    let outside_cwd = env.scratch_dir.join("launch-dir");
    fs::create_dir_all(&outside_cwd).unwrap();
    let launch_out = env.launch_with_env(
        &outside_cwd,
        &[("MEM_HOME", "rel-mem"), ("CODEX_HOME", "rel-codex")],
    );
    let (code_out, io_out) = run_cli(
        &env.dummy_kernel,
        &launch_out,
        &[
            "mem",
            "--json",
            "--workspace-root",
            env.repo_dir.to_str().unwrap(),
            "--db",
            "rel-mem/custom.db",
            "init",
            "--harness",
            "codex",
        ],
    );
    assert_eq!(
        code_out,
        0,
        "stdout={} stderr={}",
        io_out.stdout_str(),
        io_out.stderr_str()
    );
    let rep_out = parse_stdout_json(&io_out);
    assert_eq!(
        rep_out["mem_home"],
        outside_cwd.join("rel-mem").to_str().unwrap()
    );
    assert_eq!(
        rep_out["db_path"],
        outside_cwd.join("rel-mem/custom.db").to_str().unwrap()
    );
    assert!(outside_cwd.join("rel-mem").is_dir());
    assert!(outside_cwd.join("rel-codex/config.toml").is_file());
    assert!(!env.repo_dir.join("rel-mem").exists());
    assert!(!env.repo_dir.join("rel-codex").exists());
}

#[test]
fn missing_dir_with_parent_or_cur_dir_traversal_is_rejected_without_creating_anything() {
    let env = TestEnv::new(4074);
    let outside_mem_home = env.scratch_dir.join("mem-home-traversal");

    // Case 1 (symlink alias after missing/..): `alias -> repo`, `missing` absent,
    // `CODEX_HOME="$tmp/missing/../alias"` MUST fail with exit 2 (`ERR_INVALID_INPUT`)
    // and create neither `missing` nor `repo/config.toml`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let alias = env.scratch_dir.join("alias-to-repo");
        symlink(&env.repo_dir, &alias).unwrap();
        let sneaky_codex = format!("{}/missing/../alias-to-repo", env.scratch_dir.display());
        let launch_alias = env.launch_with_env(
            &env.repo_dir,
            &[
                ("MEM_HOME", outside_mem_home.to_str().unwrap()),
                ("CODEX_HOME", &sneaky_codex),
            ],
        );
        let (code, io) = run_cli(
            &env.dummy_kernel,
            &launch_alias,
            &["mem", "--json", "init", "--harness", "codex"],
        );
        assert_eq!(
            code,
            2,
            "stdout={} stderr={}",
            io.stdout_str(),
            io.stderr_str()
        );
        assert_eq!(parse_stdout_json(&io)["code"], "ERR_INVALID_INPUT");
        assert!(!env.scratch_dir.join("missing").exists());
        assert!(!env.repo_dir.join("config.toml").exists());
        assert!(!outside_mem_home.exists());
    }

    // Case 2 (no symlinks): `CLAUDE_CONFIG_DIR="$repo/extra/../../outside"` MUST fail with exit 2
    // without creating the intermediate `repo/extra` directory or `outside/settings.json`.
    let outside_escape = env.scratch_dir.join("escaped-outside");
    let sneaky_claude = format!(
        "{}/extra/../../scratch/escaped-outside",
        env.repo_dir.display()
    );
    let launch_escape = env.launch_with_env(
        &env.repo_dir,
        &[
            ("MEM_HOME", outside_mem_home.to_str().unwrap()),
            ("CLAUDE_CONFIG_DIR", &sneaky_claude),
        ],
    );
    let (code2, io2) = run_cli(
        &env.dummy_kernel,
        &launch_escape,
        &["mem", "--json", "init", "--harness", "claude"],
    );
    assert_eq!(
        code2,
        2,
        "stdout={} stderr={}",
        io2.stdout_str(),
        io2.stderr_str()
    );
    assert_eq!(parse_stdout_json(&io2)["code"], "ERR_INVALID_INPUT");
    assert!(
        !env.repo_dir.join("extra").exists(),
        "intermediate directory inside worktree must not be created"
    );
    assert!(!outside_escape.exists());
    assert!(!outside_mem_home.exists());

    // Case 3 (`.` in non-existing suffix, even outside Git): `MEM_HOME="$scratch/absent/./home"`
    // MUST fail with exit 2 without creating `absent`.
    let dot_in_missing = format!("{}/absent/./home", env.scratch_dir.display());
    let launch_dot = env.launch_with_env(&env.scratch_dir, &[("MEM_HOME", &dot_in_missing)]);
    let (code3, io3) = run_cli(&env.dummy_kernel, &launch_dot, &["mem", "--json", "init"]);
    assert_eq!(
        code3,
        2,
        "stdout={} stderr={}",
        io3.stdout_str(),
        io3.stderr_str()
    );
    assert_eq!(parse_stdout_json(&io3)["code"], "ERR_INVALID_INPUT");
    assert!(!env.scratch_dir.join("absent").exists());
}

#[test]
fn unrepresentable_cwd_still_enforces_inv03_and_missing_start_path_fails_closed() {
    let env = TestEnv::new(4075);

    // Case 1 (Unix): cwd contains a newline (`WorkspaceRoot::parse` rejects it, leaving
    // `workspace_root = None`), `MEM_SCOPE` binds explicitly, and `MEM_HOME` lies inside the repo.
    // The INV-03 guard MUST discover the repo from raw `launch_cwd` and refuse with exit 3.
    #[cfg(unix)]
    {
        let newline_dir_in_repo = env.repo_dir.join("line\nbreak");
        fs::create_dir_all(&newline_dir_in_repo).unwrap();
        let bad_mem_home = env.repo_dir.join("bad-place");
        let launch_in = env.launch_with_env(
            &newline_dir_in_repo,
            &[
                ("MEM_SCOPE", "repo:demo"),
                ("MEM_HOME", bad_mem_home.to_str().unwrap()),
            ],
        );
        assert!(
            launch_in.workspace_root.is_none(),
            "newline cwd must not parse as WorkspaceRoot"
        );
        assert!(launch_in.launch_cwd.is_some());

        let (code_in, io_in) = run_cli(&env.dummy_kernel, &launch_in, &["mem", "--json", "init"]);
        assert_eq!(
            code_in,
            3,
            "stdout={} stderr={}",
            io_in.stdout_str(),
            io_in.stderr_str()
        );
        assert_eq!(parse_stdout_json(&io_in)["code"], "ERR_PRIVILEGE_VIOLATION");
        assert!(!bad_mem_home.exists());

        // Case 2: newline cwd OUTSIDE any Git repo + explicit `MEM_SCOPE` + outside `MEM_HOME`
        // succeeds because the walk completed cleanly and found no `.git`.
        let newline_dir_outside = env.scratch_dir.join("outside\nbreak");
        fs::create_dir_all(&newline_dir_outside).unwrap();
        let ok_mem_home = env.scratch_dir.join("ok-mem-home-newline");
        let launch_out = env.launch_with_env(
            &newline_dir_outside,
            &[
                ("MEM_SCOPE", "repo:demo"),
                ("MEM_HOME", ok_mem_home.to_str().unwrap()),
            ],
        );
        let (code_out, io_out) =
            run_cli(&env.dummy_kernel, &launch_out, &["mem", "--json", "init"]);
        assert_eq!(
            code_out,
            0,
            "stdout={} stderr={}",
            io_out.stdout_str(),
            io_out.stderr_str()
        );
        assert!(ok_mem_home.is_dir());
    }

    // Case 3: No starting path at all (`workspace_root = None`, `launch_cwd = None`) MUST fail
    // closed with exit 2 (`ERR_INVALID_INPUT`) without creating `$MEM_HOME`.
    let no_start_mem_home = env.scratch_dir.join("no-start-mem-home");
    let mut launch_none = LaunchConfig::for_test(
        no_start_mem_home.clone(),
        no_start_mem_home.join("store.db"),
    );
    launch_none.env_scope = Some(ScopeId::parse("repo:demo").unwrap());
    launch_none.mem_binary = Some(env.mem_bin.clone());
    assert!(launch_none.workspace_root.is_none());
    assert!(launch_none.launch_cwd.is_none());

    let (code_none, io_none) = run_cli(&env.dummy_kernel, &launch_none, &["mem", "--json", "init"]);
    assert_eq!(
        code_none,
        2,
        "stdout={} stderr={}",
        io_none.stdout_str(),
        io_none.stderr_str()
    );
    assert_eq!(parse_stdout_json(&io_none)["code"], "ERR_INVALID_INPUT");
    assert!(!no_start_mem_home.exists());
}

#[cfg(unix)]
#[test]
fn mem_home_symlink_with_trailing_slash_or_dot_is_refused_without_modifying_target() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let env = TestEnv::new(4076);
    let real_dir = env.scratch_dir.join("real-0755-dir");
    fs::create_dir_all(&real_dir).unwrap();
    fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let sentinel_file = real_dir.join("keep.txt");
    fs::write(&sentinel_file, "unchanged\n").unwrap();

    let sym_link = env.scratch_dir.join("sym-mem-home");
    symlink(&real_dir, &sym_link).unwrap();

    for (label, raw_mem_home) in [
        ("trailing_slash", format!("{}/", sym_link.display())),
        ("trailing_dot", format!("{}/.", sym_link.display())),
        ("trailing_dot_slash", format!("{}/./", sym_link.display())),
    ] {
        let launch = env.launch_with_env(&env.scratch_dir, &[("MEM_HOME", &raw_mem_home)]);
        let (code, io) = run_cli(&env.dummy_kernel, &launch, &["mem", "--json", "init"]);
        assert_eq!(
            code,
            3,
            "{label}: stdout={} stderr={}",
            io.stdout_str(),
            io.stderr_str()
        );
        assert_eq!(
            parse_stdout_json(&io)["code"],
            "ERR_PRIVILEGE_VIOLATION",
            "{label}"
        );

        let mode = fs::symlink_metadata(&real_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o755,
            "{label}: destination directory mode must remain 0755"
        );
        assert_eq!(fs::read_to_string(&sentinel_file).unwrap(), "unchanged\n");
        assert!(!real_dir.join("store.db").exists());
    }
}

#[cfg(unix)]
#[test]
fn hard_linked_store_db_is_refused_with_privilege_violation_and_bytes_unchanged() {
    use std::os::unix::fs::PermissionsExt;

    let env = TestEnv::new(4077);
    let in_tree_file = env.repo_dir.join("tracked-target.txt");
    let orig_bytes = b"tracked worktree sentinel\n";
    fs::write(&in_tree_file, orig_bytes).unwrap();

    let mem_home = env.scratch_dir.join("mem-home-hardlink");
    fs::create_dir_all(&mem_home).unwrap();
    fs::set_permissions(&mem_home, fs::Permissions::from_mode(0o700)).unwrap();
    let db_path = mem_home.join("store.db");
    fs::hard_link(&in_tree_file, &db_path).unwrap();

    let launch = env.launch_with_env(&env.repo_dir, &[("MEM_HOME", mem_home.to_str().unwrap())]);
    let (code, io) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "claude"],
    );
    assert_eq!(
        code,
        3,
        "stdout={} stderr={}",
        io.stdout_str(),
        io.stderr_str()
    );
    let err = parse_stdout_json(&io);
    assert_eq!(err["code"], "ERR_PRIVILEGE_VIOLATION");
    assert!(
        err["message"]
            .as_str()
            .unwrap()
            .to_ascii_lowercase()
            .contains("hard-link"),
        "error message must explain hard-link restriction: {err}"
    );
    assert_eq!(fs::read(&in_tree_file).unwrap(), orig_bytes);
    assert!(!env.home_dir.join(".claude").exists());
}

#[test]
fn invalid_backup_destination_is_rejected_during_planning_without_mutating_target() {
    let env = TestEnv::new(4078);
    let claude_dir = env.home_dir.join(".claude");
    fs::create_dir_all(&claude_dir).unwrap();
    let settings_path = claude_dir.join("settings.json");
    let orig_settings = "{\n  \"theme\": \"keep-me\"\n}\n";
    fs::write(&settings_path, orig_settings).unwrap();
    let bak_path = claude_dir.join("settings.json.mem-init.bak");

    // Case 1: Directory at the backup path -> fails with exit 2 (`ERR_INVALID_INPUT`),
    // leaving `settings.json`, `.claude.json`, and `$MEM_HOME` completely untouched.
    fs::create_dir_all(&bak_path).unwrap();
    let launch = env.launch_with_env(&env.repo_dir, &[]);
    let (code_dir, io_dir) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "claude"],
    );
    assert_eq!(
        code_dir,
        2,
        "stdout={} stderr={}",
        io_dir.stdout_str(),
        io_dir.stderr_str()
    );
    assert_eq!(parse_stdout_json(&io_dir)["code"], "ERR_INVALID_INPUT");
    assert_eq!(fs::read_to_string(&settings_path).unwrap(), orig_settings);
    assert!(!env.home_dir.join(".claude.json").exists());
    assert!(!launch.mem_home.exists());
    fs::remove_dir(&bak_path).unwrap();

    // Case 2 (Unix): Dangling symlink at the backup path -> fails with exit 3
    // (`ERR_PRIVILEGE_VIOLATION`), leaving `settings.json` and `$MEM_HOME` untouched.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dangling_target = env.scratch_dir.join("nonexistent-backup-target");
        symlink(&dangling_target, &bak_path).unwrap();
        let (code_sym, io_sym) = run_cli(
            &env.dummy_kernel,
            &launch,
            &["mem", "--json", "init", "--harness", "claude"],
        );
        assert_eq!(
            code_sym,
            3,
            "stdout={} stderr={}",
            io_sym.stdout_str(),
            io_sym.stderr_str()
        );
        assert_eq!(
            parse_stdout_json(&io_sym)["code"],
            "ERR_PRIVILEGE_VIOLATION"
        );
        assert_eq!(fs::read_to_string(&settings_path).unwrap(), orig_settings);
        assert!(!dangling_target.exists());
        assert!(!env.home_dir.join(".claude.json").exists());
        assert!(!launch.mem_home.exists());
    }
}

#[test]
fn restricted_hook_matcher_does_not_suppress_all_tools_coverage_for_claude_and_codex() {
    let env = TestEnv::new(4079);
    let launch = env.launch_with_env(&env.repo_dir, &[]);

    // 1. Claude: run init, then restrict `PostToolUse[0].matcher` to `"Edit"`, and re-run init.
    let (code_c1, io_c1) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "claude"],
    );
    assert_eq!(code_c1, 0, "stderr={}", io_c1.stderr_str());
    let claude_settings_path = env.home_dir.join(".claude/settings.json");
    let mut claude_settings: Value =
        serde_json::from_str(&fs::read_to_string(&claude_settings_path).unwrap()).unwrap();
    claude_settings["hooks"]["PostToolUse"][0]["matcher"] = Value::String("Edit".to_owned());
    fs::write(
        &claude_settings_path,
        serde_json::to_string_pretty(&claude_settings).unwrap(),
    )
    .unwrap();

    let (code_c2, io_c2) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "claude"],
    );
    assert_eq!(code_c2, 0, "stderr={}", io_c2.stderr_str());
    let rep_c2 = parse_stdout_json(&io_c2);
    assert_eq!(rep_c2["files"][0]["action"], "updated");
    assert!(
        rep_c2["notices"].as_array().unwrap().iter().any(|v| v
            .as_str()
            .is_some_and(|s| s.contains("PostToolUse") && s.contains("restricted matcher"))),
        "expected overlap notice for Claude restricted matcher, got {}",
        rep_c2["notices"]
    );
    let updated_claude: Value =
        serde_json::from_str(&fs::read_to_string(&claude_settings_path).unwrap()).unwrap();
    let claude_ptu = updated_claude["hooks"]["PostToolUse"].as_array().unwrap();
    assert_eq!(
        claude_ptu.len(),
        2,
        "must preserve custom group and append all-tools group"
    );
    assert_eq!(claude_ptu[0]["matcher"], "Edit");
    assert_eq!(claude_ptu[1]["matcher"], "*");

    // Re-running Claude init is now idempotent (`unchanged`).
    let (code_c3, io_c3) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "claude"],
    );
    assert_eq!(code_c3, 0, "stderr={}", io_c3.stderr_str());
    assert_eq!(parse_stdout_json(&io_c3)["files"][0]["action"], "unchanged");

    // 2. Codex: run init, restrict `PostToolUse[0].matcher` to `"Bash"`, and re-run init.
    let (code_x1, io_x1) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "codex"],
    );
    assert_eq!(code_x1, 0, "stderr={}", io_x1.stderr_str());
    let codex_hooks_path = env.home_dir.join(".codex/hooks.json");
    let mut codex_hooks: Value =
        serde_json::from_str(&fs::read_to_string(&codex_hooks_path).unwrap()).unwrap();
    codex_hooks["hooks"]["PostToolUse"][0]["matcher"] = Value::String("Bash".to_owned());
    fs::write(
        &codex_hooks_path,
        serde_json::to_string_pretty(&codex_hooks).unwrap(),
    )
    .unwrap();

    let (code_x2, io_x2) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "codex"],
    );
    assert_eq!(code_x2, 0, "stderr={}", io_x2.stderr_str());
    let rep_x2 = parse_stdout_json(&io_x2);
    assert_eq!(rep_x2["files"][1]["action"], "updated");
    assert!(
        rep_x2["notices"].as_array().unwrap().iter().any(|v| v
            .as_str()
            .is_some_and(|s| s.contains("PostToolUse") && s.contains("restricted matcher"))),
        "expected overlap notice for Codex restricted matcher, got {}",
        rep_x2["notices"]
    );
    let updated_codex: Value =
        serde_json::from_str(&fs::read_to_string(&codex_hooks_path).unwrap()).unwrap();
    let codex_ptu = updated_codex["hooks"]["PostToolUse"].as_array().unwrap();
    assert_eq!(
        codex_ptu.len(),
        2,
        "must preserve custom group and append all-tools group"
    );
    assert_eq!(codex_ptu[0]["matcher"], "Bash");
    assert_eq!(codex_ptu[1]["matcher"], "*");

    // Re-running Codex init is now idempotent (`unchanged`).
    let (code_x3, io_x3) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "codex"],
    );
    assert_eq!(code_x3, 0, "stderr={}", io_x3.stderr_str());
    assert_eq!(parse_stdout_json(&io_x3)["files"][1]["action"], "unchanged");
}

#[test]
fn duplicate_planned_targets_are_rejected_including_parent_symlink_aliases() {
    let env = TestEnv::new(4080);
    let t3_userdata = env.home_dir.join(".t3/userdata");
    fs::create_dir_all(&t3_userdata).unwrap();

    // Case 1: Direct collision — `CLAUDE_CONFIG_DIR` points to `$HOME/.t3/userdata` under `--harness t3`.
    let launch_direct = env.launch_with_env(
        &env.repo_dir,
        &[("CLAUDE_CONFIG_DIR", t3_userdata.to_str().unwrap())],
    );
    let (code_1, io_1) = run_cli(
        &env.dummy_kernel,
        &launch_direct,
        &["mem", "--json", "init", "--harness", "t3"],
    );
    assert_eq!(
        code_1,
        2,
        "stdout={} stderr={}",
        io_1.stdout_str(),
        io_1.stderr_str()
    );
    let err_1 = parse_stdout_json(&io_1);
    assert_eq!(err_1["code"], "ERR_INVALID_INPUT");
    let msg_1 = err_1["message"].as_str().unwrap();
    assert!(
        msg_1.contains("t3_settings") && msg_1.contains("claude_settings"),
        "error message must name both roles: {msg_1}"
    );
    assert!(!t3_userdata.join("settings.json").exists());
    assert!(!launch_direct.mem_home.exists());

    // Case 2 (Unix): Parent symlink alias — `claude-alias -> $HOME/.t3/userdata`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let alias_dir = env.scratch_dir.join("claude-userdata-alias");
        symlink(&t3_userdata, &alias_dir).unwrap();
        let launch_alias = env.launch_with_env(
            &env.repo_dir,
            &[("CLAUDE_CONFIG_DIR", alias_dir.to_str().unwrap())],
        );
        let (code_2, io_2) = run_cli(
            &env.dummy_kernel,
            &launch_alias,
            &["mem", "--json", "init", "--harness", "t3"],
        );
        assert_eq!(
            code_2,
            2,
            "stdout={} stderr={}",
            io_2.stdout_str(),
            io_2.stderr_str()
        );
        let err_2 = parse_stdout_json(&io_2);
        assert_eq!(err_2["code"], "ERR_INVALID_INPUT");
        let msg_2 = err_2["message"].as_str().unwrap();
        assert!(
            msg_2.contains("t3_settings") && msg_2.contains("claude_settings"),
            "error message must name both roles for symlink alias: {msg_2}"
        );
        assert!(!t3_userdata.join("settings.json").exists());
        assert!(!launch_alias.mem_home.exists());
    }
}

#[cfg(unix)]
#[test]
fn non_utf8_mem_binary_path_is_rejected_before_writing() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::PermissionsExt;

    let env = TestEnv::new(4081);
    let non_utf8_name = OsString::from_vec(b"mem-\xff".to_vec());
    let non_utf8_bin = env.scratch_dir.join(non_utf8_name);
    let created_on_fs = if fs::write(&non_utf8_bin, "#!/bin/sh\nexit 0\n").is_ok() {
        fs::set_permissions(&non_utf8_bin, fs::Permissions::from_mode(0o755)).unwrap();
        true
    } else {
        // Filesystems such as macOS APFS disallow non-UTF-8 filenames on disk; the CLI still
        // fails closed with `ERR_INVALID_INPUT` before writing anything.
        false
    };

    let mut launch = env.launch_with_env(&env.repo_dir, &[]);
    launch.mem_binary = Some(non_utf8_bin);
    let (code, io) = run_cli(
        &env.dummy_kernel,
        &launch,
        &["mem", "--json", "init", "--harness", "claude"],
    );
    assert_eq!(
        code,
        2,
        "stdout={} stderr={}",
        io.stdout_str(),
        io.stderr_str()
    );
    let err = parse_stdout_json(&io);
    assert_eq!(err["code"], "ERR_INVALID_INPUT");
    if created_on_fs {
        assert!(
            err["message"].as_str().unwrap().contains("UTF-8"),
            "error must explain UTF-8 requirement: {err}"
        );
    }
    assert!(!launch.mem_home.exists());
    assert!(!env.home_dir.join(".claude").exists());
    assert!(!env.home_dir.join(".claude.json").exists());
}
