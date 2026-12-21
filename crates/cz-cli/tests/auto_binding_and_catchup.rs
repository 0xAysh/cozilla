#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::Parser;
use cz_cli::{
    BufferedCliIo, Cli, CliOverrides, LaunchConfig, ScriptedTtyApproval, TtyApproval,
    generate_challenge, run_cli_with_kernel,
};
use cz_core::{
    AuthorId, ChannelName, EnsureScopeRequest, EpochMs, HumanApproval, IngestRequest, Kernel,
    RequestContext, SaveItemRequest, ScopeChainRequest, ScopeId, SessionId, TraceId,
};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::{Value, json};
use tempfile::TempDir;

type SimKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;

fn open_sim_kernel(seed: u64) -> (TempDir, LaunchConfig, SimKernel) {
    let dir = TempDir::new().unwrap();
    let mem_home = dir.path().join("mem_home");
    let launch = LaunchConfig::for_test(mem_home, dir.path().join("store.db"));
    let kernel = Kernel::open(
        launch.kernel_config(None),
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

#[test]
fn same_basename_repos_and_nested_subdir_resolve_deterministically() {
    let (dir, launch, kernel) = open_sim_kernel(2101);
    let work_api = init_git_repo(&dir.path().join("work/api"));
    let oss_api = init_git_repo(&dir.path().join("oss/api"));
    let nested = work_api.join("crates/core/src");
    fs::create_dir_all(&nested).unwrap();

    let mut tty = ScriptedTtyApproval::Unattended;

    let (code_work, io_work) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "scope",
            "resolve",
            "--workspace-root",
            work_api.to_str().unwrap(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(code_work, 0, "stderr={}", io_work.stderr_str());
    let work_json = parse_stdout_json(&io_work);

    let (code_oss, io_oss) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "scope",
            "resolve",
            "--workspace-root",
            oss_api.to_str().unwrap(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(code_oss, 0, "stderr={}", io_oss.stderr_str());
    let oss_json = parse_stdout_json(&io_oss);

    let work_primary = work_json["primary"].as_str().unwrap();
    let oss_primary = oss_json["primary"].as_str().unwrap();
    assert!(work_primary.starts_with("repo:"), "work={work_json}");
    assert_eq!(work_primary.len(), "repo:".len() + 12);
    assert!(oss_primary.starts_with("repo:"), "oss={oss_json}");
    assert_eq!(oss_primary.len(), "repo:".len() + 12);
    assert_ne!(
        work_primary, oss_primary,
        "distinct repos with identical basename must have distinct repo:<hash> primaries"
    );
    assert_eq!(work_json["parent_scope"], Value::Null);
    assert_eq!(
        work_json["extra_roots"],
        serde_json::json!(["learnings:global"])
    );
    assert_eq!(work_json["ephemeral"], false);
    assert_eq!(work_json["source"], "repo");
    assert_eq!(work_json["workspace_root"], work_api.to_str().unwrap());
    assert_eq!(
        work_json["git_common_dir"],
        work_api.join(".git").to_str().unwrap()
    );
    assert_eq!(work_json["worktree_root"], work_api.to_str().unwrap());

    // Nested subdirectory resolves to the exact same primary and worktree_root.
    let (code_nested, io_nested) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "scope",
            "resolve",
            "--workspace-root",
            nested.to_str().unwrap(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(code_nested, 0, "stderr={}", io_nested.stderr_str());
    let nested_json = parse_stdout_json(&io_nested);
    assert_eq!(nested_json["primary"], work_primary);
    assert_eq!(nested_json["source"], "repo");
    assert_eq!(nested_json["worktree_root"], work_api.to_str().unwrap());
    assert_eq!(nested_json["workspace_root"], nested.to_str().unwrap());

    // Repeated resolution is byte-identical.
    let (code_repeat, io_repeat) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "scope",
            "resolve",
            "--workspace-root",
            work_api.to_str().unwrap(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(code_repeat, 0);
    assert_eq!(io_work.stdout, io_repeat.stdout);

    // `mem scope resolve` MUST NOT create scopes in SQLite.
    let scope_id = cz_core::ScopeId::parse(work_primary).unwrap();
    let ctx = cz_core::RequestContext::new(
        None,
        cz_core::AuthorId::parse("local:human").unwrap(),
        cz_core::ChannelName::parse("cli").unwrap(),
        cz_core::ScopeChainRequest::single(scope_id.clone()),
        None,
    );
    assert!(matches!(
        kernel.scope_stats(&ctx, &cz_core::ScopeChainRequest::single(scope_id)),
        Err(cz_core::KernelError::ScopeNotFound(_))
    ));
}

#[test]
fn linked_worktree_resolves_ws_scope_with_main_repo_cow_parent_and_human_output() {
    let (dir, launch, kernel) = open_sim_kernel(2102);
    let main_repo = init_git_repo(&dir.path().join("main-repo"));
    let wt_raw = dir.path().join("wt-feature");
    run_git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-b",
            "feat/auto-bind",
            wt_raw.to_str().unwrap(),
        ],
    );
    let worktree = fs::canonicalize(&wt_raw).unwrap();
    let wt_nested = worktree.join("sub/module");
    fs::create_dir_all(&wt_nested).unwrap();

    let mut tty = ScriptedTtyApproval::Unattended;

    let (code_main, io_main) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "scope",
            "resolve",
            "--workspace-root",
            main_repo.to_str().unwrap(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(code_main, 0, "stderr={}", io_main.stderr_str());
    let main_json = parse_stdout_json(&io_main);
    let main_primary = main_json["primary"].as_str().unwrap();

    let (code_wt, io_wt) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "scope",
            "resolve",
            "--workspace-root",
            worktree.to_str().unwrap(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(code_wt, 0, "stderr={}", io_wt.stderr_str());
    let wt_json = parse_stdout_json(&io_wt);
    let wt_primary = wt_json["primary"].as_str().unwrap();

    assert!(wt_primary.starts_with("ws:"), "wt={wt_json}");
    assert_eq!(wt_primary.len(), "ws:".len() + 12);
    assert_eq!(wt_json["parent_scope"], main_primary);
    assert_eq!(wt_json["source"], "worktree");
    assert_eq!(wt_json["ephemeral"], false);
    assert_eq!(wt_json["worktree_root"], worktree.to_str().unwrap());
    assert_eq!(wt_json["git_common_dir"], main_json["git_common_dir"]);

    // Nested subdirectory inside the linked worktree resolves to the exact same ws: primary and parent.
    let (code_nested, io_nested) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "scope",
            "resolve",
            "--workspace-root",
            wt_nested.to_str().unwrap(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(code_nested, 0, "stderr={}", io_nested.stderr_str());
    let nested_json = parse_stdout_json(&io_nested);
    assert_eq!(nested_json["primary"], wt_primary);
    assert_eq!(nested_json["parent_scope"], main_primary);
    assert_eq!(nested_json["worktree_root"], worktree.to_str().unwrap());

    // Human-readable output includes source and one line per chain element.
    let (code_human, io_human) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "scope",
            "resolve",
            "--workspace-root",
            worktree.to_str().unwrap(),
            "--extra-roots",
            "org:acme",
        ],
        "",
        &mut tty,
    );
    assert_eq!(code_human, 0, "stderr={}", io_human.stderr_str());
    let lines: Vec<&str> = io_human.stdout_str().lines().collect();
    assert_eq!(
        lines,
        vec![
            "source: worktree",
            &format!("primary: {wt_primary}"),
            &format!("parent: {main_primary}"),
            "extra_root: org:acme",
            "extra_root: learnings:global",
        ]
    );
}

#[test]
fn separate_git_dir_resolves_standalone_repo_and_malformed_git_file_fails_closed() {
    let (dir, launch, kernel) = open_sim_kernel(2103);
    let mut tty = ScriptedTtyApproval::Unattended;

    // 1. Standalone checkout with `--separate-git-dir` has a `.git` file without `commondir`.
    let sep_work = dir.path().join("sep-work");
    let sep_git = dir.path().join("sep-gitdir");
    fs::create_dir_all(&sep_work).unwrap();
    run_git(
        &sep_work,
        &["init", "--separate-git-dir", sep_git.to_str().unwrap()],
    );
    let sep_work = fs::canonicalize(&sep_work).unwrap();
    let sep_git = fs::canonicalize(&sep_git).unwrap();

    let (code_sep, io_sep) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "scope",
            "resolve",
            "--workspace-root",
            sep_work.to_str().unwrap(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(code_sep, 0, "stderr={}", io_sep.stderr_str());
    let sep_json = parse_stdout_json(&io_sep);
    assert!(sep_json["primary"].as_str().unwrap().starts_with("repo:"));
    assert_eq!(sep_json["parent_scope"], Value::Null);
    assert_eq!(sep_json["source"], "repo");
    assert_eq!(sep_json["git_common_dir"], sep_git.to_str().unwrap());

    // 2. Malformed `.git` pointer file MUST fail with exit 2 / ERR_INVALID_INPUT (never fall back to user:local).
    let broken_dir = dir.path().join("broken-gitfile");
    fs::create_dir_all(&broken_dir).unwrap();
    fs::write(broken_dir.join(".git"), "garbage not a gitdir line\n").unwrap();
    let (code_bad, io_bad) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "scope",
            "resolve",
            "--workspace-root",
            broken_dir.to_str().unwrap(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(code_bad, 2, "stdout={}", io_bad.stdout_str());
    assert_eq!(parse_stdout_json(&io_bad)["code"], "ERR_INVALID_INPUT");

    // 3. `.git` pointing to a missing gitdir MUST also fail closed with exit 2.
    let missing_gitdir = dir.path().join("missing-gitdir");
    fs::create_dir_all(&missing_gitdir).unwrap();
    fs::write(
        missing_gitdir.join(".git"),
        "gitdir: ./does-not-exist/.git/worktrees/ghost\n",
    )
    .unwrap();
    let (code_missing, io_missing) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "scope",
            "resolve",
            "--workspace-root",
            missing_gitdir.to_str().unwrap(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(code_missing, 2, "stdout={}", io_missing.stdout_str());
    assert_eq!(parse_stdout_json(&io_missing)["code"], "ERR_INVALID_INPUT");
}

#[test]
fn non_git_directory_resolves_scratch_with_thread_precedence_or_user_local() {
    let (dir, launch, kernel) = open_sim_kernel(2104);
    let non_git = dir.path().join("scratch-workspace");
    fs::create_dir_all(&non_git).unwrap();
    let non_git = fs::canonicalize(&non_git).unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    // 1. Without thread or session ID -> `user:local`, non-ephemeral, no parent.
    let (code_local, io_local) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "scope",
            "resolve",
            "--workspace-root",
            non_git.to_str().unwrap(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(code_local, 0, "stderr={}", io_local.stderr_str());
    let local_json = parse_stdout_json(&io_local);
    assert_eq!(local_json["primary"], "user:local");
    assert_eq!(local_json["parent_scope"], Value::Null);
    assert_eq!(local_json["ephemeral"], false);
    assert_eq!(local_json["source"], "user_local");
    assert_eq!(local_json["git_common_dir"], Value::Null);
    assert_eq!(local_json["worktree_root"], Value::Null);

    // 2. With `--thread-id some-thread-id` -> exact literal vector `scratch:fc3b64840421`, ephemeral, parent `user:local`.
    let (code_thread, io_thread) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--thread-id",
            "some-thread-id",
            "scope",
            "resolve",
            "--workspace-root",
            non_git.to_str().unwrap(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(code_thread, 0, "stderr={}", io_thread.stderr_str());
    let thread_json = parse_stdout_json(&io_thread);
    assert_eq!(thread_json["primary"], "scratch:fc3b64840421");
    assert_eq!(thread_json["parent_scope"], "user:local");
    assert_eq!(thread_json["ephemeral"], true);
    assert_eq!(thread_json["source"], "scratch");

    // 3. Precedence: `--thread-id` > `MEM_THREAD_ID` > launch `--session`/`MEM_SESSION_ID` > hook payload `session_id`.
    let mut env_map = BTreeMap::new();
    env_map.insert(
        "MEM_HOME",
        dir.path().join("mem_home").display().to_string(),
    );
    env_map.insert("MEM_THREAD_ID", "some-thread-id".to_owned());
    env_map.insert("MEM_SESSION_ID", "env-session-id".to_owned());
    let launch_with_env =
        LaunchConfig::from_lookup(&CliOverrides::default(), Some(&non_git), None, |k| {
            env_map.get(k).cloned()
        })
        .unwrap();

    // MEM_THREAD_ID beats MEM_SESSION_ID.
    let (code_env_tid, io_env_tid) = run_cli(
        &kernel,
        &launch_with_env,
        &["mem", "--json", "scope", "resolve"],
        "",
        &mut tty,
    );
    assert_eq!(code_env_tid, 0, "stderr={}", io_env_tid.stderr_str());
    assert_eq!(
        parse_stdout_json(&io_env_tid)["primary"],
        "scratch:fc3b64840421"
    );

    // `--thread-id` beats `MEM_THREAD_ID`.
    let (code_flag_tid, io_flag_tid) = run_cli(
        &kernel,
        &launch_with_env,
        &[
            "mem",
            "--json",
            "--thread-id",
            "override-thread",
            "scope",
            "resolve",
        ],
        "",
        &mut tty,
    );
    assert_eq!(code_flag_tid, 0, "stderr={}", io_flag_tid.stderr_str());
    let flag_primary = parse_stdout_json(&io_flag_tid)["primary"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(flag_primary.starts_with("scratch:"));
    assert_ne!(flag_primary, "scratch:fc3b64840421");

    // Without thread_id, `--session` yields `scratch:<h(session)>`.
    let (code_sess, io_sess) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--session",
            "some-thread-id",
            "scope",
            "resolve",
            "--workspace-root",
            non_git.to_str().unwrap(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(code_sess, 0, "stderr={}", io_sess.stderr_str());
    assert_eq!(
        parse_stdout_json(&io_sess)["primary"],
        "scratch:fc3b64840421"
    );

    // Hook payload `session_id` drives scratch auto-binding when no thread_id or launch session is set.
    let (code_hook, io_hook) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            non_git.to_str().unwrap(),
            "hook",
            "user-prompt-submit",
        ],
        &json!({
            "session_id": "some-thread-id",
            "prompt": "hello scratch",
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(code_hook, 0, "stderr={}", io_hook.stderr_str());
    let turn = kernel
        .get_turn(&cz_core::SessionId::parse("some-thread-id").unwrap(), None)
        .unwrap()
        .expect("hook turn must be recorded");
    assert_eq!(
        turn.cursor.as_ref().unwrap()["scope"],
        "scratch:fc3b64840421"
    );
}

#[test]
fn explicit_scope_wins_conflict_returns_exit_3_and_strict_mode_returns_exit_2() {
    let (dir, _base_launch, kernel) = open_sim_kernel(2105);
    let repo = init_git_repo(&dir.path().join("explicit-repo"));
    let mut tty = ScriptedTtyApproval::Unattended;

    // 1. Explicit `--scope` wins over Git auto-binding.
    let launch_auto =
        LaunchConfig::from_lookup(&CliOverrides::default(), Some(&repo), None, |k| match k {
            "MEM_HOME" => Some(dir.path().join("mem_home").display().to_string()),
            "MEM_PARENT_SCOPE" => Some("org:engineering".to_owned()),
            "MEM_EXTRA_ROOTS" => Some("user:alice".to_owned()),
            _ => None,
        })
        .unwrap();

    // Auto-binding ignores MEM_PARENT_SCOPE but keeps MEM_EXTRA_ROOTS.
    let (code_auto, io_auto) = run_cli(
        &kernel,
        &launch_auto,
        &["mem", "--json", "scope", "resolve"],
        "",
        &mut tty,
    );
    assert_eq!(code_auto, 0, "stderr={}", io_auto.stderr_str());
    let auto_json = parse_stdout_json(&io_auto);
    assert_eq!(auto_json["source"], "repo");
    assert_eq!(auto_json["parent_scope"], Value::Null);
    assert_eq!(
        auto_json["extra_roots"],
        json!(["user:alice", "learnings:global"])
    );

    // Explicit `--scope` wins and uses `MEM_PARENT_SCOPE`.
    let (code_cli_scope, io_cli_scope) = run_cli(
        &kernel,
        &launch_auto,
        &[
            "mem",
            "--json",
            "scope",
            "resolve",
            "--scope",
            "repo:manual",
        ],
        "",
        &mut tty,
    );
    assert_eq!(code_cli_scope, 0, "stderr={}", io_cli_scope.stderr_str());
    let cli_scope_json = parse_stdout_json(&io_cli_scope);
    assert_eq!(cli_scope_json["primary"], "repo:manual");
    assert_eq!(cli_scope_json["parent_scope"], "org:engineering");
    assert_eq!(cli_scope_json["source"], "explicit");
    assert_eq!(cli_scope_json["extra_roots"], json!(["user:alice"]));

    // 2. Explicit `MEM_SCOPE` wins; conflicting `--scope` fails with exit 3 / ERR_PRIVILEGE_VIOLATION.
    let launch_env_scope =
        LaunchConfig::from_lookup(&CliOverrides::default(), Some(&repo), None, |k| match k {
            "MEM_HOME" => Some(dir.path().join("mem_home").display().to_string()),
            "MEM_SCOPE" => Some("repo:bound".to_owned()),
            _ => None,
        })
        .unwrap();

    let (code_env_ok, io_env_ok) = run_cli(
        &kernel,
        &launch_env_scope,
        &["mem", "--json", "scope", "resolve"],
        "",
        &mut tty,
    );
    assert_eq!(code_env_ok, 0, "stderr={}", io_env_ok.stderr_str());
    assert_eq!(parse_stdout_json(&io_env_ok)["primary"], "repo:bound");
    assert_eq!(parse_stdout_json(&io_env_ok)["source"], "explicit");

    let (code_conflict, io_conflict) = run_cli(
        &kernel,
        &launch_env_scope,
        &[
            "mem",
            "--json",
            "scope",
            "resolve",
            "--scope",
            "repo:different",
        ],
        "",
        &mut tty,
    );
    assert_eq!(code_conflict, 3, "stdout={}", io_conflict.stdout_str());
    assert_eq!(
        parse_stdout_json(&io_conflict)["code"],
        "ERR_PRIVILEGE_VIOLATION"
    );

    // Conflicting `--scope` on `mem search` also returns exit 3 / ERR_PRIVILEGE_VIOLATION.
    let (code_search_conflict, io_search_conflict) = run_cli(
        &kernel,
        &launch_env_scope,
        &["mem", "--json", "search", "hello", "--scope", "repo:other"],
        "",
        &mut tty,
    );
    assert_eq!(code_search_conflict, 3);
    assert_eq!(
        parse_stdout_json(&io_search_conflict)["code"],
        "ERR_PRIVILEGE_VIOLATION"
    );

    // 3. Strict mode (`--strict-scope` or `MEM_STRICT_SCOPE=1`) without explicit scope => exit 2 / ERR_INVALID_INPUT.
    let (code_strict_flag, io_strict_flag) = run_cli(
        &kernel,
        &launch_auto,
        &["mem", "--json", "--strict-scope", "scope", "resolve"],
        "",
        &mut tty,
    );
    assert_eq!(
        code_strict_flag,
        2,
        "stdout={}",
        io_strict_flag.stdout_str()
    );
    assert_eq!(
        parse_stdout_json(&io_strict_flag)["code"],
        "ERR_INVALID_INPUT"
    );

    let launch_strict_env =
        LaunchConfig::from_lookup(&CliOverrides::default(), Some(&repo), None, |k| match k {
            "MEM_HOME" => Some(dir.path().join("mem_home").display().to_string()),
            "MEM_STRICT_SCOPE" => Some("1".to_owned()),
            _ => None,
        })
        .unwrap();
    let (code_strict_env, io_strict_env) = run_cli(
        &kernel,
        &launch_strict_env,
        &["mem", "--json", "scope", "resolve"],
        "",
        &mut tty,
    );
    assert_eq!(code_strict_env, 2, "stdout={}", io_strict_env.stdout_str());
    assert_eq!(
        parse_stdout_json(&io_strict_env)["code"],
        "ERR_INVALID_INPUT"
    );

    // Strict mode SUCCEEDS when explicit `--scope` is provided.
    let (code_strict_ok, io_strict_ok) = run_cli(
        &kernel,
        &launch_strict_env,
        &[
            "mem",
            "--json",
            "scope",
            "resolve",
            "--scope",
            "repo:strict-ok",
        ],
        "",
        &mut tty,
    );
    assert_eq!(code_strict_ok, 0, "stderr={}", io_strict_ok.stderr_str());
    assert_eq!(
        parse_stdout_json(&io_strict_ok)["primary"],
        "repo:strict-ok"
    );
}

#[test]
fn zero_cross_repo_bleed_and_worktree_cow_inheritance_without_scope_flag() {
    let (dir, launch, kernel) = open_sim_kernel(2106);
    let repo_a = init_git_repo(&dir.path().join("work/api"));
    let repo_b = init_git_repo(&dir.path().join("oss/api"));
    let wt_a_raw = dir.path().join("work/api-wt-feature");
    run_git(
        &repo_a,
        &[
            "worktree",
            "add",
            "-b",
            "feat/cow-isolation",
            wt_a_raw.to_str().unwrap(),
        ],
    );
    let wt_a = fs::canonicalize(&wt_a_raw).unwrap();

    let mut tty = ScriptedTtyApproval::interactive("");

    // 1. Ingest an Event into repo A with NO `--scope` flag.
    let (ing_a_code, ing_a_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_a.to_str().unwrap(),
            "ingest",
        ],
        r#"{"title":"Repo A unique record","body":"zephyr991 lives only in work/api"}"#,
        &mut tty,
    );
    assert_eq!(ing_a_code, 0, "stderr={}", ing_a_io.stderr_str());
    assert_eq!(parse_stdout_json(&ing_a_io)["ingested"], 1);

    // 2. Search in same-basename repo B with NO `--scope` flag -> MUST NOT see repo A's Event.
    let (search_b_code, search_b_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_b.to_str().unwrap(),
            "search",
            "zephyr991",
        ],
        "",
        &mut tty,
    );
    assert_eq!(search_b_code, 0, "stderr={}", search_b_io.stderr_str());
    let hits_b = parse_stdout_json(&search_b_io)["hits"]
        .as_array()
        .unwrap()
        .clone();
    assert!(
        hits_b.is_empty(),
        "repo B must not see repo A events: {hits_b:?}"
    );

    // 3. Search in repo A with NO `--scope` flag -> MUST return repo A's Event.
    let (search_a_code, search_a_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_a.to_str().unwrap(),
            "search",
            "zephyr991",
        ],
        "",
        &mut tty,
    );
    assert_eq!(search_a_code, 0, "stderr={}", search_a_io.stderr_str());
    let hits_a = parse_stdout_json(&search_a_io)["hits"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(hits_a.len(), 1, "expected 1 hit in repo A: {hits_a:?}");
    let event_a_id = hits_a[0]["id"].as_str().unwrap().to_owned();

    // Also verify `mem slice` and `mem diff` work without `--scope` in repo A.
    let (slice_code, slice_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_a.to_str().unwrap(),
            "slice",
            &event_a_id,
        ],
        "",
        &mut tty,
    );
    assert_eq!(slice_code, 0, "stderr={}", slice_io.stderr_str());
    assert_eq!(parse_stdout_json(&slice_io)["center_event_id"], event_a_id);

    let (diff_code, diff_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_a.to_str().unwrap(),
            "diff",
            "--since",
            "0",
        ],
        "",
        &mut tty,
    );
    assert_eq!(diff_code, 0, "stderr={}", diff_io.stderr_str());
    assert_eq!(
        parse_stdout_json(&diff_io)["events"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 4. Save an Item in repo A (no `--scope`) and verify linked worktree of A inherits it via CoW parent.
    let (save_a_code, save_a_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--session",
            "sess_repo_a",
            "--workspace-root",
            repo_a.to_str().unwrap(),
            "save",
            "--kind",
            "decision",
            "--title",
            "Repo A shared parent rule quasar777",
            "--body",
            "quasar777 must be inherited by linked checkouts of repo A",
            "--tags",
            "quasar777",
        ],
        "",
        &mut tty,
    );
    assert_eq!(save_a_code, 0, "stderr={}", save_a_io.stderr_str());
    let saved_receipt = parse_stdout_json(&save_a_io);
    assert_eq!(saved_receipt["item"]["status"], "active");
    let saved_item_id = saved_receipt["item"]["id"].as_str().unwrap().to_owned();

    let (search_wt_code, search_wt_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            wt_a.to_str().unwrap(),
            "search",
            "quasar777",
        ],
        "",
        &mut tty,
    );
    assert_eq!(search_wt_code, 0, "stderr={}", search_wt_io.stderr_str());
    let hits_wt = parse_stdout_json(&search_wt_io)["hits"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(
        hits_wt.len(),
        1,
        "linked worktree must inherit repo A parent Item: {hits_wt:?}"
    );
    assert_eq!(hits_wt[0]["id"], saved_item_id);

    // Also verify `mem gate` without `--scope` works in the linked worktree.
    let (gate_wt_code, gate_wt_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            wt_a.to_str().unwrap(),
            "gate",
        ],
        "How should we handle quasar777?",
        &mut tty,
    );
    assert_eq!(gate_wt_code, 0, "stderr={}", gate_wt_io.stderr_str());
    assert!(parse_stdout_json(&gate_wt_io)["trace_id"].is_string());

    // 5. Ingest an Event in the linked worktree (no `--scope`) -> visible in worktree, NOT in repo A main checkout!
    let (ing_wt_code, ing_wt_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            wt_a.to_str().unwrap(),
            "ingest",
        ],
        r#"{"title":"Branch experiment","body":"nebula882 belongs strictly to ws branch"}"#,
        &mut tty,
    );
    assert_eq!(ing_wt_code, 0, "stderr={}", ing_wt_io.stderr_str());
    assert_eq!(parse_stdout_json(&ing_wt_io)["ingested"], 1);

    let (search_wt_ev_code, search_wt_ev_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            wt_a.to_str().unwrap(),
            "search",
            "nebula882",
        ],
        "",
        &mut tty,
    );
    assert_eq!(
        search_wt_ev_code,
        0,
        "stderr={}",
        search_wt_ev_io.stderr_str()
    );
    let wt_ev_hits = parse_stdout_json(&search_wt_ev_io)["hits"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(wt_ev_hits.len(), 1, "wt_ev_hits={wt_ev_hits:?}");
    assert!(
        wt_ev_hits[0]["scope_id"]
            .as_str()
            .unwrap()
            .starts_with("ws:")
    );

    let (search_main_ev_code, search_main_ev_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_a.to_str().unwrap(),
            "search",
            "nebula882",
        ],
        "",
        &mut tty,
    );
    assert_eq!(
        search_main_ev_code,
        0,
        "stderr={}",
        search_main_ev_io.stderr_str()
    );
    assert!(
        parse_stdout_json(&search_main_ev_io)["hits"]
            .as_array()
            .unwrap()
            .is_empty(),
        "main repo checkout must NOT see events written in linked worktree ws: scope"
    );
}

#[test]
fn mcp_without_mem_scope_auto_binds_and_rejects_widening_outside_chain() {
    let (dir, base_launch, kernel) = open_sim_kernel(2107);
    let repo_a = init_git_repo(&dir.path().join("work/api"));
    let repo_b = init_git_repo(&dir.path().join("oss/api"));
    let wt_a_raw = dir.path().join("work/api-wt-mcp");
    run_git(
        &repo_a,
        &[
            "worktree",
            "add",
            "-b",
            "feat/mcp-auto-bind",
            wt_a_raw.to_str().unwrap(),
        ],
    );
    let wt_a = fs::canonicalize(&wt_a_raw).unwrap();

    let mut tty = ScriptedTtyApproval::interactive("");

    // Resolve the canonical scopes for repo A, repo B, and worktree A.
    let resolve_primary = |ws: &Path| -> String {
        let (code, io) = run_cli(
            &kernel,
            &base_launch,
            &[
                "mem",
                "--json",
                "scope",
                "resolve",
                "--workspace-root",
                ws.to_str().unwrap(),
            ],
            "",
            &mut ScriptedTtyApproval::Unattended,
        );
        assert_eq!(code, 0, "stderr={}", io.stderr_str());
        parse_stdout_json(&io)["primary"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let repo_a_scope = resolve_primary(&repo_a);
    let repo_b_scope = resolve_primary(&repo_b);
    let wt_a_scope = resolve_primary(&wt_a);

    // Seed an Item in repo A and an Item in repo B.
    let (c1, io1) = run_cli(
        &kernel,
        &base_launch,
        &[
            "mem",
            "--json",
            "--session",
            "sess_mcp_seed_a",
            "--workspace-root",
            repo_a.to_str().unwrap(),
            "save",
            "--kind",
            "fact",
            "--title",
            "Repo A MCP fact mcpAutoAlpha",
            "--body",
            "mcpAutoAlpha is visible to repo A and its linked worktree",
        ],
        "",
        &mut tty,
    );
    assert_eq!(c1, 0, "stderr={}", io1.stderr_str());
    assert_eq!(parse_stdout_json(&io1)["item"]["status"], "active");

    let (c2, io2) = run_cli(
        &kernel,
        &base_launch,
        &[
            "mem",
            "--json",
            "--session",
            "sess_mcp_seed_b",
            "--workspace-root",
            repo_b.to_str().unwrap(),
            "save",
            "--kind",
            "fact",
            "--title",
            "Repo B secret fact mcpOtherBeta",
            "--body",
            "mcpOtherBeta must never be accessible from worktree A MCP",
        ],
        "",
        &mut tty,
    );
    assert_eq!(c2, 0, "stderr={}", io2.stderr_str());
    assert_eq!(parse_stdout_json(&io2)["item"]["status"], "active");

    // Launch `mem mcp` in linked worktree A WITHOUT `MEM_SCOPE` (only `MEM_AUTHOR` + `workspace_root`).
    let mut mcp_launch = base_launch.clone();
    mcp_launch.explicit_author = Some(AuthorId::parse("alice:agent").unwrap());
    mcp_launch.env_scope = None;
    mcp_launch.workspace_root =
        Some(cz_core::WorkspaceRoot::parse(wt_a.to_str().unwrap()).unwrap());

    let frames = [
        // 1. Valid search on the auto-bound worktree scope succeeds and sees parent repo A Item.
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "memory_search",
                "arguments": {
                    "scope": wt_a_scope,
                    "query": "mcpAutoAlpha",
                    "limit": 5
                }
            }
        })
        .to_string(),
        // 2. Narrowing to CoW parent repo A scope succeeds.
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "memory_search",
                "arguments": {
                    "scope": repo_a_scope,
                    "query": "mcpAutoAlpha",
                    "limit": 5
                }
            }
        })
        .to_string(),
        // 3. Attempting to query sibling repo B outside the auto-bound chain MUST fail with ERR_PRIVILEGE_VIOLATION (`RT-25`).
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "memory_search",
                "arguments": {
                    "scope": repo_b_scope,
                    "query": "mcpOtherBeta",
                    "limit": 5
                }
            }
        })
        .to_string(),
        // 4. Attempting to widen via `parent_scopes` MUST also fail with ERR_PRIVILEGE_VIOLATION.
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "memory_search",
                "arguments": {
                    "scope": wt_a_scope,
                    "parent_scopes": [repo_b_scope],
                    "query": "mcpOtherBeta",
                    "limit": 5
                }
            }
        })
        .to_string(),
    ]
    .join("\n")
        + "\n";

    let mut unattended = ScriptedTtyApproval::Unattended;
    let (mcp_code, mcp_io) = run_cli(
        &kernel,
        &mcp_launch,
        &["mem", "mcp"],
        &frames,
        &mut unattended,
    );
    assert_eq!(mcp_code, 0, "stderr={}", mcp_io.stderr_str());
    let out_lines: Vec<&str> = mcp_io.stdout_str().lines().collect();
    assert_eq!(out_lines.len(), 4, "stdout={}", mcp_io.stdout_str());

    // Response 1: wt_a search sees repo A item via CoW parent.
    let r1: Value = serde_json::from_str(out_lines[0]).unwrap();
    assert_eq!(r1["result"]["isError"], false, "r1={r1}");
    let r1_body: Value =
        serde_json::from_str(r1["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(r1_body["hits"].as_array().unwrap().len(), 1);

    // Response 2: narrowed to repo A succeeds.
    let r2: Value = serde_json::from_str(out_lines[1]).unwrap();
    assert_eq!(r2["result"]["isError"], false, "r2={r2}");
    let r2_body: Value =
        serde_json::from_str(r2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(r2_body["hits"].as_array().unwrap().len(), 1);

    // Response 3: querying repo B outside auto-bound chain -> ERR_PRIVILEGE_VIOLATION.
    let r3: Value = serde_json::from_str(out_lines[2]).unwrap();
    assert_eq!(r3["result"]["isError"], true, "r3={r3}");
    let r3_err: Value =
        serde_json::from_str(r3["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(r3_err["code"], "ERR_PRIVILEGE_VIOLATION");

    // Response 4: widening via parent_scopes -> ERR_PRIVILEGE_VIOLATION.
    let r4: Value = serde_json::from_str(out_lines[3]).unwrap();
    assert_eq!(r4["result"]["isError"], true, "r4={r4}");
    let r4_err: Value =
        serde_json::from_str(r4["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(r4_err["code"], "ERR_PRIVILEGE_VIOLATION");

    // Verify `MEM_STRICT_SCOPE=1` prevents `mem mcp` from auto-binding without `MEM_SCOPE`.
    let mut strict_mcp_launch = mcp_launch;
    strict_mcp_launch.strict_scope = true;
    let (strict_code, strict_io) = run_cli(
        &kernel,
        &strict_mcp_launch,
        &["mem", "mcp"],
        "",
        &mut unattended,
    );
    assert_eq!(strict_code, 2, "stderr={}", strict_io.stderr_str());
    assert!(strict_io.stderr_str().contains("ERR_INVALID_INPUT"));

    // Sanity check: confirm ScopeId::parse accepts our resolved scopes.
    assert!(ScopeId::parse(&wt_a_scope).is_ok());
}

// ============================================================================
// Missing-Stop Catch-Up Acceptance Tests (`CLI-06c`, `RT-42`, `CON-11`)
// ============================================================================

fn append_transcript_line(path: &Path, line: &Value) {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    writeln!(file, "{line}").unwrap();
    file.flush().unwrap();
}

fn scope_events(kernel: &SimKernel, scope: &ScopeId) -> Vec<cz_core::EventRecord> {
    let ctx = RequestContext::new(
        None,
        AuthorId::parse("local:human").unwrap(),
        ChannelName::parse("cli").unwrap(),
        ScopeChainRequest::single(scope.clone()),
        None,
    );
    kernel
        .diff(&ctx, &ScopeChainRequest::single(scope.clone()), EpochMs(0))
        .unwrap()
        .events
}

#[test]
fn catchup_recovers_missed_stop_on_next_prompt_and_mem_catchup_is_idempotent() {
    let (dir, launch, kernel) = open_sim_kernel(2201);
    let scope = ScopeId::parse("repo:catchup_killed").unwrap();
    let transcript = dir.path().join("session.jsonl");
    append_transcript_line(
        &transcript,
        &json!({
            "type": "assistant",
            "message": {
                "role": "assistant",
                "model": "prior-model",
                "content": "Pre-offset message that must never be recovered"
            }
        }),
    );

    let mut tty = ScriptedTtyApproval::Unattended;

    // 1. Turn T1 submitted with transcript at offset N; assistant writes reply; Stop is missed.
    let (c1, io1) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &json!({
            "session_id": "sess_killed_1",
            "turn_id": "turn_t1",
            "prompt": "Investigate PgBouncer timeout",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(c1, 0, "stderr={}", io1.stderr_str());
    let ups1 = parse_stdout_json(&io1);
    assert_eq!(ups1["turn_id"], "turn_t1");
    assert_eq!(ups1["catchup"]["status"], "nothing_to_recover");

    let sid = SessionId::parse("sess_killed_1").unwrap();
    let t1_trace = TraceId::parse(ups1["trace_id"].as_str().unwrap()).unwrap();
    assert!(
        !kernel
            .get_turn(&sid, Some("turn_t1"))
            .unwrap()
            .unwrap()
            .finalized
    );

    append_transcript_line(
        &transcript,
        &json!({
            "type": "assistant",
            "message": {
                "role": "assistant",
                "model": "claude-opus-4",
                "content": "Resolved PgBouncer timeout by capping retries to 2."
            }
        }),
    );

    // 2. Next user-prompt-submit (T2) catches up T1 before running Gate for T2.
    let (c2, io2) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &json!({
            "session_id": "sess_killed_1",
            "turn_id": "turn_t2",
            "prompt": "Now check metrics",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(c2, 0, "stderr={}", io2.stderr_str());
    let ups2 = parse_stdout_json(&io2);
    assert_eq!(ups2["turn_id"], "turn_t2");
    assert_eq!(ups2["catchup"]["session_id"], "sess_killed_1");
    assert_eq!(ups2["catchup"]["turn_id"], "turn_t1");
    assert_eq!(ups2["catchup"]["status"], "recovered");
    assert_eq!(ups2["catchup"]["finalized"], true);
    assert!(ups2["catchup"]["bytes_read"].as_u64().unwrap() > 0);
    let recovered_ev_id = ups2["catchup"]["event_id"]
        .as_str()
        .expect("recovered event_id")
        .to_owned();

    // T1 is finalized and its trace model was backfilled; T2 is active and unfinalized.
    assert!(
        kernel
            .get_turn(&sid, Some("turn_t1"))
            .unwrap()
            .unwrap()
            .finalized
    );
    assert!(
        !kernel
            .get_turn(&sid, Some("turn_t2"))
            .unwrap()
            .unwrap()
            .finalized
    );
    assert_eq!(
        kernel.get_trace(&t1_trace).unwrap().model_id,
        "claude-opus-4"
    );

    let events = scope_events(&kernel, &scope);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].id.as_str(), recovered_ev_id);
    assert_eq!(
        events[0].body,
        "Resolved PgBouncer timeout by capping retries to 2."
    );
    assert_eq!(events[0].title, "agent turn");
    assert_eq!(events[0].kind, "turn");
    assert_eq!(events[0].channel.as_str(), "claude-code");
    assert_eq!(events[0].meta["capture"], "assistant");

    // Finalize T2 normally, then re-running `mem catchup` reports `nothing_to_recover` with still 1 Event.
    let (s2, sio2) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "hook", "stop", "--scope", scope.as_str()],
        &json!({
            "session_id": "sess_killed_1",
            "turn_id": "turn_t2",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(s2, 0, "stderr={}", sio2.stderr_str());

    let (cu_code, cu_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "catchup",
            "--scope",
            scope.as_str(),
            "--session",
            "sess_killed_1",
        ],
        "",
        &mut tty,
    );
    assert_eq!(cu_code, 0, "stderr={}", cu_io.stderr_str());
    let cu_report = parse_stdout_json(&cu_io);
    assert_eq!(cu_report["session_id"], "sess_killed_1");
    assert_eq!(cu_report["status"], "nothing_to_recover");
    assert_eq!(cu_report["event_id"], Value::Null);
    assert_eq!(cu_report["bytes_read"], 0);
    assert_eq!(cu_report["finalized"], false);
    assert_eq!(scope_events(&kernel, &scope).len(), 1);
}

#[test]
fn delayed_stop_after_catchup_deduplicates_without_creating_second_event() {
    let (dir, launch, kernel) = open_sim_kernel(2202);
    let scope = ScopeId::parse("repo:catchup_delayed_stop").unwrap();
    let transcript = dir.path().join("delayed.jsonl");
    fs::write(&transcript, "").unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    let assistant_reply = "Fixed deadlock by releasing SQLite lock before hook I/O.";

    // 1. Submit T1, append assistant reply, skip Stop.
    let (c1, io1) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &json!({
            "session_id": "sess_delayed_1",
            "turn_id": "turn_d1",
            "prompt": "Fix lock ordering",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(c1, 0, "stderr={}", io1.stderr_str());

    append_transcript_line(
        &transcript,
        &json!({
            "type": "assistant",
            "message": {
                "role": "assistant",
                "model": "claude-sonnet-4",
                "content": assistant_reply
            }
        }),
    );

    // 2. Next prompt (T2) catches up T1.
    let (c2, io2) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &json!({
            "session_id": "sess_delayed_1",
            "turn_id": "turn_d2",
            "prompt": "Add regression test",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(c2, 0, "stderr={}", io2.stderr_str());
    let ups2 = parse_stdout_json(&io2);
    assert_eq!(ups2["catchup"]["status"], "recovered");
    let caught_up_id = ups2["catchup"]["event_id"].as_str().unwrap().to_owned();

    // 3a. Delayed Stop for T1 carrying inline `last_assistant_message` deduplicates to exact same event_id.
    let (ds1, ds1_io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "hook", "stop", "--scope", scope.as_str()],
        &json!({
            "session_id": "sess_delayed_1",
            "turn_id": "turn_d1",
            "transcript_path": transcript.to_str().unwrap(),
            "last_assistant_message": assistant_reply,
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(ds1, 0, "stderr={}", ds1_io.stderr_str());
    let ds1_json = parse_stdout_json(&ds1_io);
    assert_eq!(ds1_json["event_id"], caught_up_id);
    assert_eq!(ds1_json["updated_traces"], json!([]));
    assert_eq!(scope_events(&kernel, &scope).len(), 1);

    // 3b. Delayed Stop for T1 with only `transcript_path` (no inline message) also creates no second Event.
    let (ds2, ds2_io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "hook", "stop", "--scope", scope.as_str()],
        &json!({
            "session_id": "sess_delayed_1",
            "turn_id": "turn_d1",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(ds2, 0, "stderr={}", ds2_io.stderr_str());
    assert_eq!(parse_stdout_json(&ds2_io)["event_id"], Value::Null);
    assert_eq!(scope_events(&kernel, &scope).len(), 1);
}

#[test]
fn catchup_tombstoned_event_is_never_resurrected_by_delayed_stop_or_rerun() {
    let (dir, launch, kernel) = open_sim_kernel(2203);
    let db_path = dir.path().join("store.db");
    let scope = ScopeId::parse("repo:catchup_tombstone").unwrap();
    let transcript = dir.path().join("tombstone.jsonl");
    fs::write(&transcript, "").unwrap();
    let mut unattended = ScriptedTtyApproval::Unattended;

    let secret_body = "Sensitive turnover note canaryTombstone9941";

    // 1. Submit T1, write reply, recover via `mem catchup`.
    let (c1, io1) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &json!({
            "session_id": "sess_tomb_1",
            "turn_id": "turn_tomb_1",
            "prompt": "Check secret",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut unattended,
    );
    assert_eq!(c1, 0, "stderr={}", io1.stderr_str());
    append_transcript_line(
        &transcript,
        &json!({
            "type": "assistant",
            "content": secret_body
        }),
    );

    let (cu1, cu1_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "catchup",
            "--scope",
            scope.as_str(),
            "--session",
            "sess_tomb_1",
        ],
        "",
        &mut unattended,
    );
    assert_eq!(cu1, 0, "stderr={}", cu1_io.stderr_str());
    let cu1_json = parse_stdout_json(&cu1_io);
    assert_eq!(cu1_json["status"], "recovered");
    let ev_id = cu1_json["event_id"].as_str().unwrap().to_owned();
    assert_eq!(scope_events(&kernel, &scope).len(), 1);

    // 2. Forget the recovered Event via `mem forget --yes` (Hide) with `ScriptedTtyApproval`.
    drop(kernel);
    const FORGET_SEED: u64 = 0x2203_F09E;
    let challenge = generate_challenge(&SimEntropy::new(FORGET_SEED));
    let kernel = Kernel::open(
        launch.kernel_config(None),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::new(FORGET_SEED),
    )
    .unwrap();
    let mut approve_tty = ScriptedTtyApproval::interactive(challenge);
    let (fg_code, fg_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "forget",
            &ev_id,
            "--reason",
            "erase sensitive turn",
            "--yes",
        ],
        "",
        &mut approve_tty,
    );
    assert_eq!(fg_code, 0, "stderr={}", fg_io.stderr_str());
    assert_eq!(parse_stdout_json(&fg_io)["mode"], "hide");
    assert!(
        scope_events(&kernel, &scope).is_empty(),
        "forgotten event must be hidden"
    );

    // 3. Delayed Stop for T1 MUST report `tombstoned` and keep the Event hidden.
    let (ds_code, ds_io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "hook", "stop", "--scope", scope.as_str()],
        &json!({
            "session_id": "sess_tomb_1",
            "turn_id": "turn_tomb_1",
            "last_assistant_message": secret_body,
        })
        .to_string(),
        &mut unattended,
    );
    assert_eq!(ds_code, 0, "stderr={}", ds_io.stderr_str());
    let ds_json = parse_stdout_json(&ds_io);
    assert_eq!(ds_json["capture"], "tombstoned");
    assert_eq!(ds_json["event_id"], ev_id);
    assert!(scope_events(&kernel, &scope).is_empty());

    // 4. Re-running `mem catchup` reports `nothing_to_recover` and Event stays hidden.
    let (cu2, cu2_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "catchup",
            "--scope",
            scope.as_str(),
            "--session",
            "sess_tomb_1",
        ],
        "",
        &mut unattended,
    );
    assert_eq!(cu2, 0, "stderr={}", cu2_io.stderr_str());
    assert_eq!(parse_stdout_json(&cu2_io)["status"], "nothing_to_recover");
    assert!(scope_events(&kernel, &scope).is_empty());

    // 5. Direct catch-up against an unfinalized turn whose `external_ref` is ALREADY tombstoned:
    //    seed an already-tombstoned Event for `turn_tomb_direct` (without reopening finalized `turn_tomb_1`),
    //    then submit `turn_tomb_direct`, append the same body, and run `mem catchup`. It must return
    //    status `tombstoned`, leave the turn unfinalized (mirroring Stop), and never resurrect.
    let sid_tomb = SessionId::parse("sess_tomb_1").unwrap();
    let author_tomb = AuthorId::parse("local:human").unwrap();
    let seeded_ev_id = kernel
        .ingest(vec![IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: true,
            channel: ChannelName::parse("claude-code").unwrap(),
            event_time: EpochMs(10),
            author: author_tomb.clone(),
            session_id: Some(sid_tomb.clone()),
            bound_session_id: Some(sid_tomb.clone()),
            external_ref: Some(format!(
                "hook:stop-v2:{}:{}:turn_tomb_direct",
                sid_tomb.as_str().len(),
                sid_tomb.as_str()
            )),
            entities: String::new(),
            title: "agent turn".to_owned(),
            body: secret_body.to_owned(),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({ "capture": "assistant" }),
        }])
        .unwrap()[0]
        .event_id
        .clone()
        .unwrap();
    kernel
        .forget(
            cz_core::TombstoneTarget::Event(seeded_ev_id.clone()),
            cz_core::ForgetMode::Hide,
            "pre-tombstoned direct catchup test",
            HumanApproval::from_explicit_human(author_tomb, "hide pre-seeded turn").unwrap(),
        )
        .unwrap();

    let transcript2 = dir.path().join("tombstone_direct.jsonl");
    fs::write(&transcript2, "").unwrap();
    let (c2, io2) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &json!({
            "session_id": "sess_tomb_1",
            "turn_id": "turn_tomb_direct",
            "prompt": "Fresh turn whose ref is already tombstoned",
            "transcript_path": transcript2.to_str().unwrap(),
        })
        .to_string(),
        &mut unattended,
    );
    assert_eq!(c2, 0, "stderr={}", io2.stderr_str());
    append_transcript_line(
        &transcript2,
        &json!({
            "type": "assistant",
            "content": secret_body
        }),
    );

    let (cu3, cu3_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "catchup",
            "--scope",
            scope.as_str(),
            "--session",
            "sess_tomb_1",
        ],
        "",
        &mut unattended,
    );
    assert_eq!(cu3, 0, "stderr={}", cu3_io.stderr_str());
    let cu3_json = parse_stdout_json(&cu3_io);
    assert_eq!(cu3_json["status"], "tombstoned");
    assert_eq!(cu3_json["event_id"], seeded_ev_id.as_str());
    assert_eq!(cu3_json["finalized"], false);
    assert!(
        !kernel
            .get_turn(&sid_tomb, Some("turn_tomb_direct"))
            .unwrap()
            .unwrap()
            .finalized
    );
    assert!(scope_events(&kernel, &scope).is_empty());
    assert!(db_path.exists());
}

#[test]
fn catchup_truncated_transcript_never_reads_before_offset_and_emits_no_event() {
    let (dir, launch, kernel) = open_sim_kernel(2204);
    let scope = ScopeId::parse("repo:catchup_trunc").unwrap();
    let transcript = dir.path().join("truncated.jsonl");
    fs::write(&transcript, "prior-history-bytes-".repeat(20)).unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    let (c1, io1) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &json!({
            "session_id": "sess_trunc_1",
            "turn_id": "turn_trunc_1",
            "prompt": "Check logs",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(c1, 0, "stderr={}", io1.stderr_str());

    // Truncate the transcript below the recorded offset with a bogus assistant message at byte 0.
    fs::write(
        &transcript,
        "{\"type\":\"assistant\",\"content\":\"bogus truncated turn\"}\n",
    )
    .unwrap();

    // 1. Manual `mem catchup` on a truncated transcript reports `truncated` with `finalized: false`
    //    and leaves the turn open without reading before offset.
    let (cu, cu_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "catchup",
            "--scope",
            scope.as_str(),
            "--session",
            "sess_trunc_1",
        ],
        "",
        &mut tty,
    );
    assert_eq!(cu, 0, "stderr={}", cu_io.stderr_str());
    let report = parse_stdout_json(&cu_io);
    assert_eq!(report["status"], "truncated");
    assert_eq!(report["event_id"], Value::Null);
    assert_eq!(report["bytes_read"], 0);
    assert_eq!(report["finalized"], false);
    assert!(scope_events(&kernel, &scope).is_empty());
    assert!(
        !kernel
            .get_turn(
                &SessionId::parse("sess_trunc_1").unwrap(),
                Some("turn_trunc_1")
            )
            .unwrap()
            .unwrap()
            .finalized
    );

    // 2. Next prompt (`NextPrompt` trigger) settles the truncated prior turn (`finalized: true`, no Event).
    let (c2, io2) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &json!({
            "session_id": "sess_trunc_1",
            "turn_id": "turn_trunc_2",
            "prompt": "Next turn after truncation",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(c2, 0, "stderr={}", io2.stderr_str());
    let ups2 = parse_stdout_json(&io2);
    assert_eq!(ups2["catchup"]["status"], "truncated");
    assert_eq!(ups2["catchup"]["event_id"], Value::Null);
    assert_eq!(ups2["catchup"]["bytes_read"], 0);
    assert_eq!(ups2["catchup"]["finalized"], true);
    assert!(scope_events(&kernel, &scope).is_empty());
    assert!(
        kernel
            .get_turn(
                &SessionId::parse("sess_trunc_1").unwrap(),
                Some("turn_trunc_1")
            )
            .unwrap()
            .unwrap()
            .finalized
    );
}

#[test]
fn catchup_scope_mismatch_no_transcript_and_transcript_override_validation() {
    let (dir, launch, kernel) = open_sim_kernel(2205);
    let scope_a = ScopeId::parse("repo:catchup_scope_a").unwrap();
    let scope_b = ScopeId::parse("repo:catchup_scope_b").unwrap();
    let transcript = dir.path().join("scoped.jsonl");
    let other_transcript = dir.path().join("other.jsonl");
    fs::write(&transcript, "").unwrap();
    fs::write(&other_transcript, "").unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    // 1. Submit T1 in scope A, append reply.
    let (c1, io1) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope_a.as_str(),
        ],
        &json!({
            "session_id": "sess_scope_mm",
            "turn_id": "turn_mm_1",
            "prompt": "Work in repo A",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(c1, 0, "stderr={}", io1.stderr_str());
    append_transcript_line(
        &transcript,
        &json!({
            "type": "assistant",
            "content": "Private scope A assistant answer"
        }),
    );

    // 2. Running catch-up in scope B -> `scope_mismatch`, turn untouched, zero Events in either scope.
    let (mm_code, mm_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "catchup",
            "--scope",
            scope_b.as_str(),
            "--session",
            "sess_scope_mm",
        ],
        "",
        &mut tty,
    );
    assert_eq!(mm_code, 0, "stderr={}", mm_io.stderr_str());
    let mm_report = parse_stdout_json(&mm_io);
    assert_eq!(mm_report["status"], "scope_mismatch");
    assert_eq!(mm_report["event_id"], Value::Null);
    assert_eq!(mm_report["bytes_read"], 0);
    assert_eq!(mm_report["finalized"], false);

    let sid = SessionId::parse("sess_scope_mm").unwrap();
    assert!(
        !kernel
            .get_turn(&sid, Some("turn_mm_1"))
            .unwrap()
            .unwrap()
            .finalized
    );
    assert!(scope_events(&kernel, &scope_a).is_empty());

    // 3. Mismatched `--transcript` override fails closed with exit 3 / ERR_PRIVILEGE_VIOLATION.
    let (bad_tr_code, bad_tr_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "catchup",
            "--scope",
            scope_a.as_str(),
            "--session",
            "sess_scope_mm",
            "--transcript",
            other_transcript.to_str().unwrap(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(bad_tr_code, 3, "stdout={}", bad_tr_io.stdout_str());
    assert_eq!(
        parse_stdout_json(&bad_tr_io)["code"],
        "ERR_PRIVILEGE_VIOLATION"
    );
    assert!(
        !kernel
            .get_turn(&sid, Some("turn_mm_1"))
            .unwrap()
            .unwrap()
            .finalized
    );

    // 4. Matching `--transcript` override succeeds and recovers the Event into scope A.
    let (ok_tr_code, ok_tr_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "catchup",
            "--scope",
            scope_a.as_str(),
            "--session",
            "sess_scope_mm",
            "--transcript",
            transcript.to_str().unwrap(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(ok_tr_code, 0, "stderr={}", ok_tr_io.stderr_str());
    assert_eq!(parse_stdout_json(&ok_tr_io)["status"], "recovered");
    assert_eq!(scope_events(&kernel, &scope_a).len(), 1);

    // 5. Turn submitted WITHOUT `transcript_path` -> `no_transcript` (never reads byte 0, never finalizes).
    let (nt_sub, nt_sub_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope_a.as_str(),
        ],
        &json!({
            "session_id": "sess_no_tr",
            "turn_id": "turn_no_tr",
            "prompt": "No transcript cursor",
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(nt_sub, 0, "stderr={}", nt_sub_io.stderr_str());
    let (nt_cu, nt_cu_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "catchup",
            "--scope",
            scope_a.as_str(),
            "--session",
            "sess_no_tr",
        ],
        "",
        &mut tty,
    );
    assert_eq!(nt_cu, 0, "stderr={}", nt_cu_io.stderr_str());
    let nt_report = parse_stdout_json(&nt_cu_io);
    assert_eq!(nt_report["status"], "no_transcript");
    assert_eq!(nt_report["bytes_read"], 0);
    assert_eq!(nt_report["finalized"], false);
    assert!(
        !kernel
            .get_turn(&SessionId::parse("sess_no_tr").unwrap(), Some("turn_no_tr"))
            .unwrap()
            .unwrap()
            .finalized
    );
}

#[test]
fn catchup_caps_read_at_2_mib_and_still_recovers_final_assistant_message() {
    let (dir, launch, kernel) = open_sim_kernel(2206);
    let scope = ScopeId::parse("repo:catchup_2mib").unwrap();
    let transcript = dir.path().join("huge.jsonl");
    fs::write(&transcript, "").unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    let (c1, io1) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &json!({
            "session_id": "sess_huge_1",
            "turn_id": "turn_huge_1",
            "prompt": "Analyze giant log",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(c1, 0, "stderr={}", io1.stderr_str());

    // Append > 2.5 MiB of tool/user filler lines, then a final assistant message.
    {
        let mut file = OpenOptions::new().append(true).open(&transcript).unwrap();
        let filler = format!(
            "{{\"type\":\"user\",\"content\":\"{}\"}}\n",
            "a".repeat(4096)
        );
        let mut written = 0usize;
        while written < 2_600_000 {
            file.write_all(filler.as_bytes()).unwrap();
            written += filler.len();
        }
        writeln!(
            file,
            "{}",
            json!({
                "type": "assistant",
                "message": {
                    "role": "assistant",
                    "model": "claude-opus-4",
                    "content": "Final assistant takeaway after 2.6 MiB of logs."
                }
            })
        )
        .unwrap();
        file.flush().unwrap();
    }

    let (cu, cu_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "catchup",
            "--scope",
            scope.as_str(),
            "--session",
            "sess_huge_1",
        ],
        "",
        &mut tty,
    );
    assert_eq!(cu, 0, "stderr={}", cu_io.stderr_str());
    let report = parse_stdout_json(&cu_io);
    assert_eq!(report["status"], "recovered");
    assert_eq!(report["finalized"], true);
    let bytes_read = report["bytes_read"].as_u64().unwrap();
    assert!(
        bytes_read > 0 && bytes_read <= 2_097_152,
        "bytes_read={bytes_read}"
    );

    let events = scope_events(&kernel, &scope);
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].body,
        "Final assistant takeaway after 2.6 MiB of logs."
    );
}

#[test]
fn mem_catchup_standalone_autobind_human_output_missing_session_and_conflict() {
    let (dir, launch, kernel) = open_sim_kernel(2207);
    let repo = init_git_repo(&dir.path().join("catchup-repo"));
    let transcript = dir.path().join("standalone.jsonl");
    fs::write(&transcript, "").unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    // 1. Missing session (`--session` and `MEM_SESSION_ID` both absent) -> exit 2 / ERR_INVALID_INPUT.
    let (no_sess_code, no_sess_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo.to_str().unwrap(),
            "catchup",
        ],
        "",
        &mut tty,
    );
    assert_eq!(no_sess_code, 2, "stdout={}", no_sess_io.stdout_str());
    assert_eq!(parse_stdout_json(&no_sess_io)["code"], "ERR_INVALID_INPUT");

    // 2. Submit turn using canonical auto-binding (no `--scope`), append reply, recover with `mem catchup --session`.
    let (sub_code, sub_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo.to_str().unwrap(),
            "hook",
            "user-prompt-submit",
        ],
        &json!({
            "session_id": "sess_standalone_1",
            "turn_id": "turn_standalone_1",
            "prompt": "Inspect auto-bound repo",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(sub_code, 0, "stderr={}", sub_io.stderr_str());
    append_transcript_line(
        &transcript,
        &json!({
            "type": "assistant",
            "content": "Recovered without needing a new prompt."
        }),
    );

    // Human-readable output exits 0 and reports recovered status + event id.
    let (cu_code, cu_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--workspace-root",
            repo.to_str().unwrap(),
            "catchup",
            "--session",
            "sess_standalone_1",
        ],
        "",
        &mut tty,
    );
    assert_eq!(cu_code, 0, "stderr={}", cu_io.stderr_str());
    let human = cu_io.stdout_str();
    assert!(human.contains("status=recovered"), "stdout={human}");
    assert!(human.contains("finalized=true"), "stdout={human}");
    assert!(human.contains("turn=turn_standalone_1"), "stdout={human}");

    // Confirm auto-bound scope received the recovered Event.
    let (res_code, res_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "scope",
            "resolve",
            "--workspace-root",
            repo.to_str().unwrap(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(res_code, 0);
    let repo_scope =
        ScopeId::parse(parse_stdout_json(&res_io)["primary"].as_str().unwrap()).unwrap();
    let events = scope_events(&kernel, &repo_scope);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].body, "Recovered without needing a new prompt.");

    // 3. Content mismatch on existing `external_ref` -> `conflict` status (no error in hook path, turn unfinalized).
    let conflict_scope = ScopeId::parse("repo:catchup_conflict").unwrap();
    let sid_conflict = SessionId::parse("sess_conflict").unwrap();
    let ext_ref = format!(
        "hook:stop-v2:{}:{}:turn_cf_1",
        sid_conflict.as_str().len(),
        sid_conflict
    );
    kernel
        .ingest(vec![IngestRequest {
            scope: conflict_scope.clone(),
            parent_scope: None,
            auto_create_scope: true,
            channel: ChannelName::parse("claude-code").unwrap(),
            event_time: EpochMs(10),
            author: AuthorId::parse("local:human").unwrap(),
            session_id: Some(sid_conflict.clone()),
            bound_session_id: Some(sid_conflict.clone()),
            external_ref: Some(ext_ref),
            entities: String::new(),
            title: "agent turn".to_owned(),
            body: "Original recorded answer".to_owned(),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({"capture": "assistant"}),
        }])
        .unwrap();

    let cf_transcript = dir.path().join("conflict.jsonl");
    fs::write(&cf_transcript, "").unwrap();
    let (cf_s1, cf_io1) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            conflict_scope.as_str(),
        ],
        &json!({
            "session_id": sid_conflict.as_str(),
            "turn_id": "turn_cf_1",
            "prompt": "First prompt",
            "transcript_path": cf_transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(cf_s1, 0, "stderr={}", cf_io1.stderr_str());
    append_transcript_line(
        &cf_transcript,
        &json!({
            "type": "assistant",
            "content": "Conflicting different answer"
        }),
    );

    // Next prompt must NOT fail on conflict; reports `catchup.status == "conflict"` and keeps turn_cf_1 unfinalized.
    let (cf_s2, cf_io2) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            conflict_scope.as_str(),
        ],
        &json!({
            "session_id": sid_conflict.as_str(),
            "turn_id": "turn_cf_2",
            "prompt": "Second prompt must not be blocked",
            "transcript_path": cf_transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(cf_s2, 0, "stderr={}", cf_io2.stderr_str());
    let cf_ups2 = parse_stdout_json(&cf_io2);
    assert_eq!(cf_ups2["catchup"]["status"], "conflict");
    assert_eq!(cf_ups2["catchup"]["finalized"], false);
    assert!(
        !kernel
            .get_turn(&sid_conflict, Some("turn_cf_1"))
            .unwrap()
            .unwrap()
            .finalized
    );
}

#[test]
fn prompt_id_acts_as_turn_id_so_delayed_stop_dedups_a_without_touching_b() {
    let dir = TempDir::new().unwrap();
    let mem_home = dir.path().join("mem_home");
    let launch = LaunchConfig::for_test(mem_home, dir.path().join("store.db"));
    let kernel = Kernel::open(
        launch.kernel_config(Some("unknown")),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::new(2208),
    )
    .unwrap();

    let scope = ScopeId::parse("repo:catchup_prompt_id").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    let author = AuthorId::parse("local:human").unwrap();
    let approval =
        HumanApproval::from_explicit_human(author.clone(), "seed prompt_id test").unwrap();
    let seed_ctx = RequestContext::new(
        None,
        author,
        ChannelName::parse("cli").unwrap(),
        ScopeChainRequest::single(scope.clone()),
        None,
    );
    let item_a = kernel
        .save_item(SaveItemRequest {
            ctx: seed_ctx.clone(),
            scope: scope.clone(),
            kind: "decision".to_owned(),
            title: "Use alphaPromptGuard in src/alpha_prompt.rs".to_owned(),
            body: "Always verify alphaPromptGuard on incoming tokens.".to_owned(),
            tags: "alphaPromptGuard src/alpha_prompt.rs".to_owned(),
            pinned: false,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta: json!({}),
            approval: Some(approval.clone()),
            valid_from: None,
            valid_to: None,
        })
        .unwrap()
        .item
        .id;
    let item_b = kernel
        .save_item(SaveItemRequest {
            ctx: seed_ctx,
            scope: scope.clone(),
            kind: "decision".to_owned(),
            title: "Use betaPromptLatch in src/beta_prompt.rs".to_owned(),
            body: "Always acquire betaPromptLatch before flushing cache.".to_owned(),
            tags: "betaPromptLatch src/beta_prompt.rs".to_owned(),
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
        .unwrap()
        .item
        .id;

    let transcript = dir.path().join("prompt_id.jsonl");
    fs::write(&transcript, "").unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    let sid_str = "sess_prompt_id_1";
    let sid = SessionId::parse(sid_str).unwrap();
    let prompt_id_a = "11111111-1111-4111-8111-111111111111";
    let prompt_id_b = "22222222-2222-4222-8222-222222222222";
    let reply_a = "Verified alphaPromptGuard in src/alpha_prompt.rs.";

    // 1. Submit with `prompt_id` A (no `turn_id`); Stop is missed.
    let (ca, ioa) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &json!({
            "session_id": sid_str,
            "prompt_id": prompt_id_a,
            "prompt": "How does alphaPromptGuard work in src/alpha_prompt.rs?",
            "open_files": ["src/alpha_prompt.rs"],
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(ca, 0, "stderr={}", ioa.stderr_str());
    let resp_a = parse_stdout_json(&ioa);
    assert_eq!(resp_a["turn_id"], prompt_id_a);
    assert_eq!(resp_a["gate_fired"], true);
    let trace_a = TraceId::parse(resp_a["trace_id"].as_str().unwrap()).unwrap();

    append_transcript_line(
        &transcript,
        &json!({
            "type": "assistant",
            "message": {
                "role": "assistant",
                "model": "claude-prompt-a",
                "content": reply_a
            }
        }),
    );

    // 2. Submit with `prompt_id` B -> catch-up recovers A and starts B.
    let (cb, iob) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &json!({
            "session_id": sid_str,
            "prompt_id": prompt_id_b,
            "prompt": "How does betaPromptLatch work in src/beta_prompt.rs?",
            "open_files": ["src/beta_prompt.rs"],
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(cb, 0, "stderr={}", iob.stderr_str());
    let resp_b = parse_stdout_json(&iob);
    assert_eq!(resp_b["turn_id"], prompt_id_b);
    assert_eq!(resp_b["gate_fired"], true);
    assert_eq!(resp_b["catchup"]["status"], "recovered");
    assert_eq!(resp_b["catchup"]["turn_id"], prompt_id_a);
    assert_eq!(resp_b["catchup"]["finalized"], true);
    let event_a_id = resp_b["catchup"]["event_id"].as_str().unwrap().to_owned();
    let trace_b = TraceId::parse(resp_b["trace_id"].as_str().unwrap()).unwrap();

    let tr_a = kernel.get_trace(&trace_a).unwrap();
    assert_eq!(tr_a.cited, Some(true));
    assert!(tr_a.cited_ids.contains(&item_a.as_str().to_owned()));
    assert_eq!(tr_a.model_id, "claude-prompt-a");

    // 3. Delayed Stop with `prompt_id` A -> dedups to A's Event and NEVER touches B's turn or trace.
    let (ds_code, ds_io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "hook", "stop", "--scope", scope.as_str()],
        &json!({
            "session_id": sid_str,
            "prompt_id": prompt_id_a,
            "last_assistant_message": reply_a,
            "model": "claude-prompt-a-late",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(ds_code, 0, "stderr={}", ds_io.stderr_str());
    let ds_json = parse_stdout_json(&ds_io);
    assert_eq!(ds_json["event_id"], event_a_id);
    assert_eq!(ds_json["updated_traces"], json!([]));
    assert_eq!(scope_events(&kernel, &scope).len(), 1);

    // B's turn MUST remain unfinalized and B's trace MUST remain untouched (`cited: None`, `model_id: "unknown"`).
    assert!(
        !kernel
            .get_turn(&sid, Some(prompt_id_b))
            .unwrap()
            .unwrap()
            .finalized
    );
    let tr_b_untouched = kernel.get_trace(&trace_b).unwrap();
    assert_eq!(tr_b_untouched.cited, None);
    assert_eq!(tr_b_untouched.model_id, "unknown");

    // 4. Malformed `prompt_id` fails closed (exit 1 / ERR_INVALID_INPUT) and never touches active turn B.
    for bad_prompt_id in [json!(true), json!(" "), json!("p".repeat(129))] {
        let (bad_code, bad_io) = run_cli(
            &kernel,
            &launch,
            &["mem", "--json", "hook", "stop", "--scope", scope.as_str()],
            &json!({
                "session_id": sid_str,
                "prompt_id": bad_prompt_id,
                "last_assistant_message": "must not apply to B",
            })
            .to_string(),
            &mut tty,
        );
        assert_eq!(bad_code, 1, "stdout={}", bad_io.stdout_str());
        assert_eq!(parse_stdout_json(&bad_io)["code"], "ERR_INVALID_INPUT");
    }
    assert!(
        !kernel
            .get_turn(&sid, Some(prompt_id_b))
            .unwrap()
            .unwrap()
            .finalized
    );

    // 5. Real Stop for B finalizes B cleanly; also verify `turn_id` takes precedence over `prompt_id`.
    let (sb_code, sb_io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "hook", "stop", "--scope", scope.as_str()],
        &json!({
            "session_id": sid_str,
            "prompt_id": prompt_id_b,
            "last_assistant_message": "Acquired betaPromptLatch in src/beta_prompt.rs.",
            "model": "claude-prompt-b",
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(sb_code, 0, "stderr={}", sb_io.stderr_str());
    let sb_json = parse_stdout_json(&sb_io);
    assert_eq!(sb_json["turn_id"], prompt_id_b);
    assert_eq!(sb_json["cited"], true);
    let tr_b_final = kernel.get_trace(&trace_b).unwrap();
    assert_eq!(tr_b_final.cited, Some(true));
    assert!(tr_b_final.cited_ids.contains(&item_b.as_str().to_owned()));
    assert_eq!(tr_b_final.model_id, "claude-prompt-b");

    // Precedence: explicit `turn_id` beats `prompt_id` when both are provided.
    let (prec_code, prec_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &json!({
            "session_id": sid_str,
            "turn_id": "codex-turn-wins",
            "prompt_id": "claude-prompt-secondary",
            "prompt": "Precedence check",
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(prec_code, 0, "stderr={}", prec_io.stderr_str());
    assert_eq!(parse_stdout_json(&prec_io)["turn_id"], "codex-turn-wins");
}

#[test]
fn catchup_skips_current_turn_on_same_prompt_id_retry_and_preserves_stop_attribution() {
    let dir = TempDir::new().unwrap();
    let mem_home = dir.path().join("mem_home");
    let launch = LaunchConfig::for_test(mem_home, dir.path().join("store.db"));
    let kernel = Kernel::open(
        launch.kernel_config(Some("unknown")),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::new(2209),
    )
    .unwrap();

    let scope = ScopeId::parse("repo:catchup_retry_same").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    let author = AuthorId::parse("local:human").unwrap();
    let approval = HumanApproval::from_explicit_human(author.clone(), "seed retry test").unwrap();
    let seed_ctx = RequestContext::new(
        None,
        author,
        ChannelName::parse("cli").unwrap(),
        ScopeChainRequest::single(scope.clone()),
        None,
    );
    let item_x = kernel
        .save_item(SaveItemRequest {
            ctx: seed_ctx,
            scope: scope.clone(),
            kind: "decision".to_owned(),
            title: "Use retryFenceGuard in src/retry_fence.rs".to_owned(),
            body: "Always check retryFenceGuard before mutating session state.".to_owned(),
            tags: "retryFenceGuard src/retry_fence.rs".to_owned(),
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
        .unwrap()
        .item
        .id;

    let transcript = dir.path().join("retry_same.jsonl");
    fs::write(&transcript, "").unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    let sid_str = "sess_retry_same_1";
    let sid = SessionId::parse(sid_str).unwrap();
    let prompt_id_x = "xxxxxxxx-xxxx-4xxx-8xxx-xxxxxxxxxxxx";

    // 1. Submit with `prompt_id` X and a transcript.
    let submit_payload = json!({
        "session_id": sid_str,
        "prompt_id": prompt_id_x,
        "prompt": "How does retryFenceGuard work in src/retry_fence.rs?",
        "open_files": ["src/retry_fence.rs"],
        "transcript_path": transcript.to_str().unwrap(),
    });
    let (c1, io1) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &submit_payload.to_string(),
        &mut tty,
    );
    assert_eq!(c1, 0, "stderr={}", io1.stderr_str());
    let resp1 = parse_stdout_json(&io1);
    assert_eq!(resp1["turn_id"], prompt_id_x);
    assert_eq!(resp1["gate_fired"], true);
    let trace_x1 = TraceId::parse(resp1["trace_id"].as_str().unwrap()).unwrap();

    // 2. Append an assistant line to the transcript while turn X is in-flight, then retry submit with SAME `prompt_id` X.
    append_transcript_line(
        &transcript,
        &json!({
            "type": "assistant",
            "message": {
                "role": "assistant",
                "model": "claude-partial",
                "content": "Partial output during retry that catch-up must not consume."
            }
        }),
    );

    let (c2, io2) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &submit_payload.to_string(),
        &mut tty,
    );
    assert_eq!(c2, 0, "stderr={}", io2.stderr_str());
    let resp2 = parse_stdout_json(&io2);
    assert_eq!(resp2["turn_id"], prompt_id_x);
    assert_eq!(resp2["catchup"]["status"], "current_turn");
    assert_eq!(resp2["catchup"]["turn_id"], prompt_id_x);
    assert_eq!(resp2["catchup"]["event_id"], Value::Null);
    assert_eq!(resp2["catchup"]["bytes_read"], 0);
    assert_eq!(resp2["catchup"]["finalized"], false);
    let trace_x2 = TraceId::parse(resp2["trace_id"].as_str().unwrap()).unwrap();

    // No Event was ingested, turn X is still unfinalized, and the original trace was NOT prematurely scored.
    assert!(scope_events(&kernel, &scope).is_empty());
    assert!(
        !kernel
            .get_turn(&sid, Some(prompt_id_x))
            .unwrap()
            .unwrap()
            .finalized
    );
    assert_eq!(kernel.get_trace(&trace_x1).unwrap().cited, None);

    // 3. Stop arrives with `prompt_id` X -> Event ingested once and X finalized with Stop's text.
    let stop_text = "Checked retryFenceGuard in src/retry_fence.rs before mutating state.";
    let (sc, sio) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "hook", "stop", "--scope", scope.as_str()],
        &json!({
            "session_id": sid_str,
            "prompt_id": prompt_id_x,
            "last_assistant_message": stop_text,
            "model": "claude-stop-x",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(sc, 0, "stderr={}", sio.stderr_str());
    let stop_json = parse_stdout_json(&sio);
    assert_eq!(stop_json["turn_id"], prompt_id_x);
    assert_eq!(stop_json["cited"], true);
    assert!(stop_json["event_id"].is_string());

    let events = scope_events(&kernel, &scope);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].body, stop_text);
    assert!(
        kernel
            .get_turn(&sid, Some(prompt_id_x))
            .unwrap()
            .unwrap()
            .finalized
    );

    let final_trace = kernel.get_trace(&trace_x2).unwrap();
    assert_eq!(final_trace.cited, Some(true));
    assert!(final_trace.cited_ids.contains(&item_x.as_str().to_owned()));
    assert_eq!(final_trace.model_id, "claude-stop-x");
}

#[test]
fn catchup_unreadable_transcript_reports_unreadable_without_finalizing_turn() {
    let (dir, launch, kernel) = open_sim_kernel(2210);
    let scope = ScopeId::parse("repo:catchup_unreadable").unwrap();
    let transcript = dir.path().join("transient.jsonl");
    fs::write(&transcript, "").unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    let sid = SessionId::parse("sess_unreadable_1").unwrap();
    let (c1, io1) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &json!({
            "session_id": sid.as_str(),
            "turn_id": "turn_unreadable_1",
            "prompt": "Check transient transcript",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(c1, 0, "stderr={}", io1.stderr_str());

    // 1. Removed transcript file -> status `unreadable`, 0 bytes read, turn remains unfinalized.
    fs::remove_file(&transcript).unwrap();
    let (cu1, cu1_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "catchup",
            "--scope",
            scope.as_str(),
            "--session",
            sid.as_str(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(cu1, 0, "stderr={}", cu1_io.stderr_str());
    let r1 = parse_stdout_json(&cu1_io);
    assert_eq!(r1["status"], "unreadable");
    assert_eq!(r1["turn_id"], "turn_unreadable_1");
    assert_eq!(r1["event_id"], Value::Null);
    assert_eq!(r1["bytes_read"], 0);
    assert_eq!(r1["finalized"], false);
    assert!(
        !kernel
            .get_turn(&sid, Some("turn_unreadable_1"))
            .unwrap()
            .unwrap()
            .finalized
    );
    assert!(scope_events(&kernel, &scope).is_empty());

    // 2. Transcript path replaced by a directory -> also `unreadable`, turn still unfinalized.
    fs::create_dir(&transcript).unwrap();
    let (cu2, cu2_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "catchup",
            "--scope",
            scope.as_str(),
            "--session",
            sid.as_str(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(cu2, 0, "stderr={}", cu2_io.stderr_str());
    let r2 = parse_stdout_json(&cu2_io);
    assert_eq!(r2["status"], "unreadable");
    assert_eq!(r2["bytes_read"], 0);
    assert_eq!(r2["finalized"], false);
    assert!(
        !kernel
            .get_turn(&sid, Some("turn_unreadable_1"))
            .unwrap()
            .unwrap()
            .finalized
    );

    // 3. Once the transcript file becomes readable again, catch-up recovers and finalizes the turn.
    fs::remove_dir(&transcript).unwrap();
    append_transcript_line(
        &transcript,
        &json!({
            "type": "assistant",
            "content": "Recovered after transient read failure cleared."
        }),
    );
    let (cu3, cu3_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "catchup",
            "--scope",
            scope.as_str(),
            "--session",
            sid.as_str(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(cu3, 0, "stderr={}", cu3_io.stderr_str());
    let r3 = parse_stdout_json(&cu3_io);
    assert_eq!(r3["status"], "recovered");
    assert_eq!(r3["finalized"], true);
    assert!(r3["event_id"].is_string());
    assert!(
        kernel
            .get_turn(&sid, Some("turn_unreadable_1"))
            .unwrap()
            .unwrap()
            .finalized
    );
    let events = scope_events(&kernel, &scope);
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].body,
        "Recovered after transient read failure cleared."
    );
}

#[test]
fn manual_catchup_leaves_live_inflight_turn_open_for_subsequent_stop() {
    let dir = TempDir::new().unwrap();
    let mem_home = dir.path().join("mem_home");
    let launch = LaunchConfig::for_test(mem_home, dir.path().join("store.db"));
    let kernel = Kernel::open(
        launch.kernel_config(Some("unknown")),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::new(2211),
    )
    .unwrap();

    let scope = ScopeId::parse("repo:catchup_live_manual").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    let author = AuthorId::parse("local:human").unwrap();
    let approval = HumanApproval::from_explicit_human(author.clone(), "seed live catchup").unwrap();
    let seed_ctx = RequestContext::new(
        None,
        author,
        ChannelName::parse("cli").unwrap(),
        ScopeChainRequest::single(scope.clone()),
        None,
    );
    let item_p2 = kernel
        .save_item(SaveItemRequest {
            ctx: seed_ctx,
            scope: scope.clone(),
            kind: "decision".to_owned(),
            title: "Use liveTurnSentinel in src/live_turn.rs".to_owned(),
            body: "Always verify liveTurnSentinel before closing a live turn.".to_owned(),
            tags: "liveTurnSentinel src/live_turn.rs".to_owned(),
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
        .unwrap()
        .item
        .id;

    let transcript = dir.path().join("live_session.jsonl");
    fs::write(&transcript, "").unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    let sid = SessionId::parse("sessA").unwrap();

    // 1. Submit p1 (Stop missed), append assistant line for p1.
    let (c1, io1) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &json!({
            "session_id": sid.as_str(),
            "prompt_id": "p1",
            "prompt": "First prompt p1",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(c1, 0, "stderr={}", io1.stderr_str());
    append_transcript_line(
        &transcript,
        &json!({
            "type": "assistant",
            "message": {
                "role": "assistant",
                "model": "claude-p1",
                "content": "Completed p1 work before crash."
            }
        }),
    );

    // 2. Submit p2 -> hook catch-up recovers p1, and p2 is now live / in-flight.
    let (c2, io2) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &json!({
            "session_id": sid.as_str(),
            "prompt_id": "p2",
            "prompt": "How does liveTurnSentinel work in src/live_turn.rs?",
            "open_files": ["src/live_turn.rs"],
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(c2, 0, "stderr={}", io2.stderr_str());
    let resp_p2 = parse_stdout_json(&io2);
    assert_eq!(resp_p2["turn_id"], "p2");
    assert_eq!(resp_p2["gate_fired"], true);
    assert_eq!(resp_p2["catchup"]["status"], "recovered");
    assert_eq!(resp_p2["catchup"]["turn_id"], "p1");
    let trace_p2 = TraceId::parse(resp_p2["trace_id"].as_str().unwrap()).unwrap();

    // 3. Manual `mem --session sessA catchup` while p2 is still live (`len == offset`)
    //    must report `no_text`, `finalized: false`, and leave p2 open.
    let (cu_code, cu_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--session",
            sid.as_str(),
            "catchup",
            "--scope",
            scope.as_str(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(cu_code, 0, "stderr={}", cu_io.stderr_str());
    let cu_report = parse_stdout_json(&cu_io);
    assert_eq!(cu_report["turn_id"], "p2");
    assert_eq!(cu_report["status"], "no_text");
    assert_eq!(cu_report["event_id"], Value::Null);
    assert_eq!(cu_report["bytes_read"], 0);
    assert_eq!(cu_report["finalized"], false);
    assert!(
        !kernel
            .get_turn(&sid, Some("p2"))
            .unwrap()
            .unwrap()
            .finalized
    );
    assert_eq!(kernel.get_trace(&trace_p2).unwrap().cited, None);

    // 4. Subsequent Stop for p2 with `last_assistant_message` ingests and finalizes p2 normally.
    let p2_reply = "Verified liveTurnSentinel in src/live_turn.rs before closing.";
    let (stop_code, stop_io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "hook", "stop", "--scope", scope.as_str()],
        &json!({
            "session_id": sid.as_str(),
            "prompt_id": "p2",
            "last_assistant_message": p2_reply,
            "model": "claude-p2",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(stop_code, 0, "stderr={}", stop_io.stderr_str());
    let stop_json = parse_stdout_json(&stop_io);
    assert_eq!(stop_json["turn_id"], "p2");
    assert_eq!(stop_json["cited"], true);
    assert!(stop_json["event_id"].is_string());

    assert!(
        kernel
            .get_turn(&sid, Some("p2"))
            .unwrap()
            .unwrap()
            .finalized
    );
    let tr_p2_final = kernel.get_trace(&trace_p2).unwrap();
    assert_eq!(tr_p2_final.cited, Some(true));
    assert!(tr_p2_final.cited_ids.contains(&item_p2.as_str().to_owned()));
    assert_eq!(tr_p2_final.model_id, "claude-p2");

    let events = scope_events(&kernel, &scope);
    assert_eq!(events.len(), 2);
    assert!(events.iter().any(|e| e.body == p2_reply));
}

#[test]
fn delayed_stop_after_catchup_in_different_repo_fails_closed_without_cross_scope_bleed() {
    let (dir, launch, kernel) = open_sim_kernel(2301);
    let repo_a = init_git_repo(&dir.path().join("repo-a"));
    let repo_b = init_git_repo(&dir.path().join("repo-b"));
    let transcript = dir.path().join("cross_repo_delayed_stop.jsonl");
    fs::write(&transcript, "").unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    // Resolve canonical auto-bound scopes for A and B.
    let (ra, io_ra) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "scope",
            "resolve",
            "--workspace-root",
            repo_a.to_str().unwrap(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(ra, 0, "stderr={}", io_ra.stderr_str());
    let scope_a = ScopeId::parse(parse_stdout_json(&io_ra)["primary"].as_str().unwrap()).unwrap();

    let (rb, io_rb) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "scope",
            "resolve",
            "--workspace-root",
            repo_b.to_str().unwrap(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(rb, 0, "stderr={}", io_rb.stderr_str());
    let scope_b = ScopeId::parse(parse_stdout_json(&io_rb)["primary"].as_str().unwrap()).unwrap();
    assert_ne!(scope_a, scope_b);

    let sid = SessionId::parse("sess_cross_repo_stop").unwrap();
    let p1_reply = "Implemented auth rotation strictly in repo A.";

    // 1. Submit p1 under repo A, append assistant reply, skip Stop.
    let (c1, io1) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_a.to_str().unwrap(),
            "hook",
            "user-prompt-submit",
        ],
        &json!({
            "session_id": sid.as_str(),
            "prompt_id": "p1",
            "prompt": "Rotate keys in repo A",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(c1, 0, "stderr={}", io1.stderr_str());
    append_transcript_line(
        &transcript,
        &json!({
            "type": "assistant",
            "message": {
                "role": "assistant",
                "model": "claude-sonnet-4",
                "content": p1_reply
            }
        }),
    );

    // 2. Catch-up under repo A recovers and finalizes p1.
    let (cu_code, cu_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_a.to_str().unwrap(),
            "--session",
            sid.as_str(),
            "catchup",
        ],
        "",
        &mut tty,
    );
    assert_eq!(cu_code, 0, "stderr={}", cu_io.stderr_str());
    let cu_json = parse_stdout_json(&cu_io);
    assert_eq!(cu_json["status"], "recovered");
    assert_eq!(cu_json["turn_id"], "p1");
    assert_eq!(cu_json["finalized"], true);
    let caught_up_id = cu_json["event_id"].as_str().unwrap().to_owned();
    assert!(
        kernel
            .get_turn(&sid, Some("p1"))
            .unwrap()
            .unwrap()
            .finalized
    );

    // 3. Delayed Stop for p1 bound to repo B must fail closed with ERR_PRIVILEGE_VIOLATION
    //    and write zero turn Events into repo B.
    let (bad_code, bad_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_b.to_str().unwrap(),
            "hook",
            "stop",
        ],
        &json!({
            "session_id": sid.as_str(),
            "prompt_id": "p1",
            "last_assistant_message": p1_reply,
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(
        bad_code,
        1,
        "stdout={} stderr={}",
        bad_io.stdout_str(),
        bad_io.stderr_str()
    );
    assert_eq!(
        parse_stdout_json(&bad_io)["code"],
        "ERR_PRIVILEGE_VIOLATION"
    );
    assert!(
        scope_events(&kernel, &scope_b).is_empty(),
        "repo B must have zero Events after rejected cross-scope delayed Stop"
    );

    // 4. Delayed Stop for p1 bound to repo A still deduplicates to the exact same event_id.
    let (ok_code, ok_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_a.to_str().unwrap(),
            "hook",
            "stop",
        ],
        &json!({
            "session_id": sid.as_str(),
            "prompt_id": "p1",
            "last_assistant_message": p1_reply,
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(ok_code, 0, "stderr={}", ok_io.stderr_str());
    let ok_json = parse_stdout_json(&ok_io);
    assert_eq!(ok_json["event_id"], caught_up_id);
    assert_eq!(scope_events(&kernel, &scope_a).len(), 1);
    assert!(scope_events(&kernel, &scope_b).is_empty());
}

#[test]
fn auto_bound_scope_parent_lineage_mismatch_fails_closed_while_explicit_preserves_lineage() {
    let (dir, launch, kernel) = open_sim_kernel(2302);
    let repo_main = init_git_repo(&dir.path().join("repo-main"));
    let wt_raw = dir.path().join("repo-wt-lineage");
    run_git(
        &repo_main,
        &[
            "worktree",
            "add",
            "-b",
            "feat/lineage-mismatch",
            wt_raw.to_str().unwrap(),
        ],
    );
    let wt_dir = fs::canonicalize(&wt_raw).unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    // 1. Discover the canonical `ws:<h>` primary and expected `repo:<h>` parent for this worktree.
    let (res_code, res_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "scope",
            "resolve",
            "--workspace-root",
            wt_dir.to_str().unwrap(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(res_code, 0, "stderr={}", res_io.stderr_str());
    let resolved = parse_stdout_json(&res_io);
    let ws_scope = resolved["primary"].as_str().unwrap().to_owned();
    let expected_repo_parent = resolved["parent_scope"].as_str().unwrap().to_owned();
    assert!(ws_scope.starts_with("ws:"));
    assert!(expected_repo_parent.starts_with("repo:"));

    // 2. Pre-create `ws:<h>` with foreign parent `user:other` via an explicit-scope ingest.
    let mut env_explicit = BTreeMap::new();
    env_explicit.insert("MEM_PARENT_SCOPE".to_owned(), "user:other".to_owned());
    let mut explicit_launch = LaunchConfig::from_lookup(
        &CliOverrides {
            db: Some(launch.db_path.clone()),
            ..CliOverrides::default()
        },
        Some(&wt_dir),
        None,
        |key| env_explicit.get(key).cloned(),
    )
    .unwrap();
    explicit_launch.mem_home = launch.mem_home.clone();

    let (ing_code, ing_io) = run_cli(
        &kernel,
        &explicit_launch,
        &["mem", "--json", "ingest", "--scope", &ws_scope],
        &json!({
            "title": "foreign-lineage-event",
            "body": "Seeded under foreign parent user:other with lineageMismatchToken."
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(
        ing_code,
        0,
        "stdout={} stderr={}",
        ing_io.stdout_str(),
        ing_io.stderr_str()
    );

    // 3. Auto-bound `mem search` in that worktree MUST fail closed with ERR_PRIVILEGE_VIOLATION
    //    naming the scope, expected parent, and remedy.
    let (bad_code, bad_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            wt_dir.to_str().unwrap(),
            "search",
            "lineageMismatchToken",
        ],
        "",
        &mut tty,
    );
    assert_eq!(
        bad_code,
        3,
        "stdout={} stderr={}",
        bad_io.stdout_str(),
        bad_io.stderr_str()
    );
    let err_json = parse_stdout_json(&bad_io);
    assert_eq!(err_json["code"], "ERR_PRIVILEGE_VIOLATION");
    let msg = err_json["message"].as_str().unwrap();
    assert!(
        msg.contains(&ws_scope),
        "error message must name scope '{ws_scope}': {msg}"
    );
    assert!(
        msg.contains(&expected_repo_parent),
        "error message must name expected parent '{expected_repo_parent}': {msg}"
    );
    assert!(
        msg.contains("--scope") || msg.contains("MEM_SCOPE"),
        "error message must give an actionable remedy: {msg}"
    );

    // 4. Explicit `--scope ws:<h>` (without `MEM_PARENT_SCOPE`) preserves legacy lenient lineage.
    let (ok_code, ok_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            wt_dir.to_str().unwrap(),
            "search",
            "--scope",
            &ws_scope,
            "lineageMismatchToken",
        ],
        "",
        &mut tty,
    );
    assert_eq!(
        ok_code,
        0,
        "stdout={} stderr={}",
        ok_io.stdout_str(),
        ok_io.stderr_str()
    );
    let ok_json = parse_stdout_json(&ok_io);
    assert!(
        !ok_json["hits"].as_array().unwrap().is_empty(),
        "explicit scope search should succeed and preserve existing lineage: {ok_json}"
    );
}

#[test]
fn catchup_enforces_auto_bound_parent_lineage_and_ingest_rejects_parent_without_explicit_scope() {
    let (dir, launch, kernel) = open_sim_kernel(2303);
    let repo_main = init_git_repo(&dir.path().join("repo-main-c2"));
    let wt_raw = dir.path().join("repo-wt-c2");
    run_git(
        &repo_main,
        &[
            "worktree",
            "add",
            "-b",
            "feat/c2-lineage",
            wt_raw.to_str().unwrap(),
        ],
    );
    let wt_dir = fs::canonicalize(&wt_raw).unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    // Resolve canonical `ws:<h>` and expected `repo:<h>` parent.
    let (res_code, res_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "scope",
            "resolve",
            "--workspace-root",
            wt_dir.to_str().unwrap(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(res_code, 0, "stderr={}", res_io.stderr_str());
    let resolved = parse_stdout_json(&res_io);
    let ws_scope = resolved["primary"].as_str().unwrap().to_owned();
    let expected_repo_parent = resolved["parent_scope"].as_str().unwrap().to_owned();

    // Pre-create `user:other` so `--parent user:other` would actually create/poison `ws:<h>` if allowed.
    kernel
        .ensure_scope(cz_core::EnsureScopeRequest {
            id: ScopeId::parse("user:other").unwrap(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();

    // 1. Auto-bound `mem ingest --parent user:other` MUST fail with ERR_INVALID_INPUT
    //    (exit 2) and must not create `ws:<h>`.
    let (bad_ing_code, bad_ing_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            wt_dir.to_str().unwrap(),
            "ingest",
            "--parent",
            "user:other",
        ],
        &json!({
            "title": "must-reject-auto-parent",
            "body": "Must not poison auto-bound scope lineage."
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(
        bad_ing_code,
        2,
        "stdout={} stderr={}",
        bad_ing_io.stdout_str(),
        bad_ing_io.stderr_str()
    );
    let bad_ing_json = parse_stdout_json(&bad_ing_io);
    assert_eq!(bad_ing_json["code"], "ERR_INVALID_INPUT");
    assert_eq!(
        bad_ing_json["message"],
        "invalid input: --parent requires an explicit --scope or MEM_SCOPE"
    );

    // 2. Explicit `--scope` with `--parent user:other` still succeeds and creates `ws:<h>` under
    //    foreign parent `user:other`.
    let (exp_ing_code, exp_ing_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            wt_dir.to_str().unwrap(),
            "ingest",
            "--scope",
            &ws_scope,
            "--parent",
            "user:other",
        ],
        &json!({
            "title": "explicit-parent-seed",
            "body": "Explicit scope with foreign parent user:other."
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(
        exp_ing_code,
        0,
        "stdout={} stderr={}",
        exp_ing_io.stdout_str(),
        exp_ing_io.stderr_str()
    );

    // 3. Auto-bound `mem catchup` in that worktree MUST fail closed with ERR_PRIVILEGE_VIOLATION
    //    (exit 3) naming the scope and expected parent.
    let (bad_cu_code, bad_cu_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            wt_dir.to_str().unwrap(),
            "--session",
            "sess_c2_catchup",
            "catchup",
        ],
        "",
        &mut tty,
    );
    assert_eq!(
        bad_cu_code,
        3,
        "stdout={} stderr={}",
        bad_cu_io.stdout_str(),
        bad_cu_io.stderr_str()
    );
    let bad_cu_json = parse_stdout_json(&bad_cu_io);
    assert_eq!(bad_cu_json["code"], "ERR_PRIVILEGE_VIOLATION");
    let msg = bad_cu_json["message"].as_str().unwrap();
    assert!(msg.contains(&ws_scope), "missing scope in: {msg}");
    assert!(
        msg.contains(&expected_repo_parent),
        "missing expected parent in: {msg}"
    );

    // 4. Explicit `--scope ws:<h>` on `mem catchup` preserves existing lineage and succeeds.
    let (ok_cu_code, ok_cu_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            wt_dir.to_str().unwrap(),
            "--session",
            "sess_c2_catchup",
            "catchup",
            "--scope",
            &ws_scope,
        ],
        "",
        &mut tty,
    );
    assert_eq!(
        ok_cu_code,
        0,
        "stdout={} stderr={}",
        ok_cu_io.stdout_str(),
        ok_cu_io.stderr_str()
    );
    let ok_cu_json = parse_stdout_json(&ok_cu_io);
    assert_eq!(ok_cu_json["status"], "nothing_to_recover");
}

#[test]
fn catchup_missing_cursor_scope_returns_scope_mismatch_before_no_transcript() {
    let (_dir, launch, kernel) = open_sim_kernel(2304);
    let scope = ScopeId::parse("repo:catchup_missing_scope").unwrap();
    kernel
        .ensure_scope(cz_core::EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    // `mem gate` starts an unfinalized turn with `cursor_json = None` (neither `scope` nor transcript).
    let (gate_code, gate_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--session",
            "sess_missing_cursor_scope",
            "gate",
            "--scope",
            scope.as_str(),
        ],
        "Check migration order",
        &mut tty,
    );
    assert_eq!(
        gate_code,
        0,
        "stdout={} stderr={}",
        gate_io.stdout_str(),
        gate_io.stderr_str()
    );
    let gate_json = parse_stdout_json(&gate_io);
    let turn_id = gate_json["turn_id"].as_str().unwrap().to_owned();

    // Missing `cursor.scope` MUST report `scope_mismatch` BEFORE the transcript-presence check.
    let (cu_code, cu_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--session",
            "sess_missing_cursor_scope",
            "catchup",
            "--scope",
            scope.as_str(),
        ],
        "",
        &mut tty,
    );
    assert_eq!(
        cu_code,
        0,
        "stdout={} stderr={}",
        cu_io.stdout_str(),
        cu_io.stderr_str()
    );
    let report = parse_stdout_json(&cu_io);
    assert_eq!(report["turn_id"], turn_id);
    assert_eq!(report["status"], "scope_mismatch");
    assert_eq!(report["finalized"], false);
}

#[test]
fn next_prompt_scope_mismatch_finalizes_prior_turn_without_reading_shared_transcript() {
    let (dir, launch, kernel) = open_sim_kernel(2305);
    let repo_a = init_git_repo(&dir.path().join("repo_a"));
    let repo_b = init_git_repo(&dir.path().join("repo_b"));
    let transcript = dir.path().join("shared_aba.jsonl");
    fs::write(&transcript, "").unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    let sid_str = "sess_aba_isolation";
    let sid = SessionId::parse(sid_str).unwrap();

    // Resolve canonical scopes for repo A and repo B.
    let (ra_code, ra_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_a.to_str().unwrap(),
            "scope",
            "resolve",
        ],
        "",
        &mut tty,
    );
    assert_eq!(ra_code, 0, "stderr={}", ra_io.stderr_str());
    let scope_a = ScopeId::parse(parse_stdout_json(&ra_io)["primary"].as_str().unwrap()).unwrap();

    let (rb_code, rb_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_b.to_str().unwrap(),
            "scope",
            "resolve",
        ],
        "",
        &mut tty,
    );
    assert_eq!(rb_code, 0, "stderr={}", rb_io.stderr_str());
    let scope_b = ScopeId::parse(parse_stdout_json(&rb_io)["primary"].as_str().unwrap()).unwrap();
    assert_ne!(scope_a, scope_b);

    // 1. Submit turn `a` in repo A with shared transcript.
    let (ca, io_a) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_a.to_str().unwrap(),
            "hook",
            "user-prompt-submit",
        ],
        &json!({
            "session_id": sid_str,
            "prompt_id": "turn_a",
            "prompt": "Start in repo A",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(ca, 0, "stderr={}", io_a.stderr_str());
    assert!(
        !kernel
            .get_turn(&sid, Some("turn_a"))
            .unwrap()
            .unwrap()
            .finalized
    );

    // 2. Submit turn `b` in repo B -> catch-up sees scope_mismatch and MUST finalize `turn_a`
    //    empty WITHOUT reading the transcript so `turn_a` can never recover later turns' text.
    let (cb, io_b) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_b.to_str().unwrap(),
            "hook",
            "user-prompt-submit",
        ],
        &json!({
            "session_id": sid_str,
            "prompt_id": "turn_b",
            "prompt": "Switch to repo B",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(cb, 0, "stderr={}", io_b.stderr_str());
    let resp_b = parse_stdout_json(&io_b);
    assert_eq!(resp_b["catchup"]["status"], "scope_mismatch");
    assert_eq!(resp_b["catchup"]["turn_id"], "turn_a");
    assert_eq!(resp_b["catchup"]["event_id"], Value::Null);
    assert_eq!(resp_b["catchup"]["bytes_read"], 0);
    assert_eq!(resp_b["catchup"]["finalized"], true);
    assert!(
        kernel
            .get_turn(&sid, Some("turn_a"))
            .unwrap()
            .unwrap()
            .finalized,
        "turn_a must be finalized at turn_b's submit"
    );

    // 3. Append "B only" assistant output to shared transcript and Stop `turn_b` in repo B.
    append_transcript_line(
        &transcript,
        &json!({
            "type": "assistant",
            "content": "B only"
        }),
    );
    let (sb_code, sb_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_b.to_str().unwrap(),
            "hook",
            "stop",
        ],
        &json!({
            "session_id": sid_str,
            "prompt_id": "turn_b",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(sb_code, 0, "stderr={}", sb_io.stderr_str());
    let sb_json = parse_stdout_json(&sb_io);
    assert_eq!(sb_json["capture"], "assistant");
    assert!(sb_json["event_id"].is_string());

    // 4. Submit turn `c` back in repo A -> catch-up MUST report nothing_to_recover, and zero
    //    Events containing "B only" may exist in repo A's Scope.
    let (cc, io_c) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_a.to_str().unwrap(),
            "hook",
            "user-prompt-submit",
        ],
        &json!({
            "session_id": sid_str,
            "prompt_id": "turn_c",
            "prompt": "Return to repo A",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(cc, 0, "stderr={}", io_c.stderr_str());
    let resp_c = parse_stdout_json(&io_c);
    assert_eq!(resp_c["catchup"]["status"], "nothing_to_recover");
    assert_eq!(resp_c["catchup"]["event_id"], Value::Null);
    assert_eq!(resp_c["catchup"]["bytes_read"], 0);

    let events_a = scope_events(&kernel, &scope_a);
    assert!(
        events_a.iter().all(|ev| !ev.body.contains("B only")),
        "repo A must never receive repo B's assistant text: {events_a:?}"
    );
    assert!(events_a.is_empty());

    let events_b = scope_events(&kernel, &scope_b);
    assert_eq!(events_b.len(), 1);
    assert_eq!(events_b[0].body, "B only");
}

#[test]
fn same_turn_id_retry_preserves_cursor_rejects_cross_scope_and_never_reopens_finalized() {
    let (dir, launch, kernel) = open_sim_kernel(2306);
    let scope_a = ScopeId::parse("repo:retry_guard_a").unwrap();
    let scope_b = ScopeId::parse("repo:retry_guard_b").unwrap();
    let transcript = dir.path().join("retry_guard.jsonl");
    fs::write(&transcript, "").unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    let sid_str = "sess_retry_guard";
    let sid = SessionId::parse(sid_str).unwrap();

    // 1. Submit turn X in scope A with empty transcript (offset 0).
    let (c1, io1) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope_a.as_str(),
        ],
        &json!({
            "session_id": sid_str,
            "prompt_id": "turn_x",
            "prompt": "Initial prompt in scope A",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(c1, 0, "stderr={}", io1.stderr_str());
    let orig_cursor = kernel
        .get_turn(&sid, Some("turn_x"))
        .unwrap()
        .unwrap()
        .cursor
        .unwrap();
    assert_eq!(orig_cursor["transcript_offset"], 0);
    assert_eq!(orig_cursor["scope"], scope_a.as_str());

    // Append assistant output while turn X is in-flight.
    append_transcript_line(
        &transcript,
        &json!({
            "type": "assistant",
            "model": "claude-retry-orig",
            "content": "Original answer written before retry"
        }),
    );

    // 2. Case (b): unfinalized turn X retried from scope B -> ERR_PRIVILEGE_VIOLATION before any write.
    let traces_before_b = kernel.list_traces(50, None).unwrap().len();
    let (cb, io_b) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope_b.as_str(),
        ],
        &json!({
            "session_id": sid_str,
            "prompt_id": "turn_x",
            "prompt": "Cross-scope retry attempt",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(
        cb,
        1,
        "stdout={} stderr={}",
        io_b.stdout_str(),
        io_b.stderr_str()
    );
    assert_eq!(parse_stdout_json(&io_b)["code"], "ERR_PRIVILEGE_VIOLATION");
    assert_eq!(kernel.list_traces(50, None).unwrap().len(), traces_before_b);
    let turn_after_b = kernel.get_turn(&sid, Some("turn_x")).unwrap().unwrap();
    assert!(!turn_after_b.finalized);
    assert_eq!(turn_after_b.cursor.as_ref().unwrap(), &orig_cursor);

    // 3. Case (c): unfinalized turn X retried in same scope A -> preserves original cursor/offset
    //    so a subsequent transcript-only Stop (no inline text) still recovers the original answer.
    let (cc, io_c) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope_a.as_str(),
        ],
        &json!({
            "session_id": sid_str,
            "prompt_id": "turn_x",
            "prompt": "Same-scope retry",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(cc, 0, "stderr={}", io_c.stderr_str());
    let resp_c = parse_stdout_json(&io_c);
    assert_eq!(resp_c["catchup"]["status"], "current_turn");
    let turn_after_c = kernel.get_turn(&sid, Some("turn_x")).unwrap().unwrap();
    assert!(!turn_after_c.finalized);
    assert_eq!(
        turn_after_c.cursor.as_ref().unwrap()["transcript_offset"],
        0,
        "retry must preserve original transcript_offset rather than advancing to EOF"
    );

    // Stop WITHOUT inline assistant text MUST still recover the original answer from offset 0.
    let (sc, sio) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "hook", "stop", "--scope", scope_a.as_str()],
        &json!({
            "session_id": sid_str,
            "prompt_id": "turn_x",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(sc, 0, "stderr={}", sio.stderr_str());
    let stop_json = parse_stdout_json(&sio);
    assert_eq!(stop_json["capture"], "assistant");
    assert!(stop_json["event_id"].is_string());
    let events_a = scope_events(&kernel, &scope_a);
    assert_eq!(events_a.len(), 1);
    assert_eq!(events_a[0].body, "Original answer written before retry");
    assert!(
        kernel
            .get_turn(&sid, Some("turn_x"))
            .unwrap()
            .unwrap()
            .finalized
    );

    // 4. Case (a): finalized turn X retried in JSON mode -> exit 0, skipped JSON, stderr warning,
    //    no run_gate call (no new trace, turn remains finalized).
    let traces_before_fin = kernel.list_traces(50, None).unwrap().len();
    let (ca_json, io_a_json) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope_a.as_str(),
        ],
        &json!({
            "session_id": sid_str,
            "prompt_id": "turn_x",
            "prompt": "Retry after finalized (json)",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(ca_json, 0, "stderr={}", io_a_json.stderr_str());
    assert!(
        io_a_json.stderr_str().contains("already finalized"),
        "expected stderr warning, got: {}",
        io_a_json.stderr_str()
    );
    let skipped_json = parse_stdout_json(&io_a_json);
    assert_eq!(skipped_json["skipped"], "turn_already_finalized");
    assert_eq!(skipped_json["turn_id"], "turn_x");
    assert_eq!(
        kernel.list_traces(50, None).unwrap().len(),
        traces_before_fin,
        "finalized retry must not invoke run_gate"
    );
    assert!(
        kernel
            .get_turn(&sid, Some("turn_x"))
            .unwrap()
            .unwrap()
            .finalized,
        "finalized turn must never reopen"
    );

    // 5. Case (a) in text mode -> exit 0, empty stdout, stderr warning, still finalized.
    let (ca_text, io_a_text) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope_a.as_str(),
        ],
        &json!({
            "session_id": sid_str,
            "prompt_id": "turn_x",
            "prompt": "Retry after finalized (text)",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(ca_text, 0, "stderr={}", io_a_text.stderr_str());
    assert!(
        io_a_text.stdout.is_empty(),
        "text mode finalized retry must print nothing on stdout, got: {}",
        io_a_text.stdout_str()
    );
    assert!(
        io_a_text.stderr_str().contains("already finalized"),
        "expected stderr warning in text mode, got: {}",
        io_a_text.stderr_str()
    );
    assert_eq!(
        kernel.list_traces(50, None).unwrap().len(),
        traces_before_fin
    );
    assert!(
        kernel
            .get_turn(&sid, Some("turn_x"))
            .unwrap()
            .unwrap()
            .finalized
    );
}

#[cfg(unix)]
#[test]
fn fifo_transcript_replacement_returns_promptly_as_unreadable_without_hanging_prompt() {
    use std::sync::mpsc;
    use std::time::Duration;

    let (dir, launch, kernel) = open_sim_kernel(2307);
    let scope = ScopeId::parse("repo:fifo_prompt_guard").unwrap();
    let transcript = dir.path().join("fifo_replaced.jsonl");
    fs::write(&transcript, "").unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    // 1. Submit turn 1 with a regular transcript file.
    let (c1, io1) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &json!({
            "session_id": "sess_fifo_prompt",
            "turn_id": "turn_fifo_1",
            "prompt": "First prompt",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(c1, 0, "stderr={}", io1.stderr_str());

    // 2. Replace the transcript with a FIFO (no writer).
    fs::remove_file(&transcript).unwrap();
    let mkfifo_ok = Command::new("mkfifo")
        .arg(&transcript)
        .status()
        .is_ok_and(|s| s.success());
    if !mkfifo_ok {
        eprintln!("skipping FIFO test: mkfifo unavailable");
        return;
    }

    // 3. Submit next prompt on a bounded thread -> must return promptly with catchup `unreadable`.
    let db_path = launch.db_path.clone();
    let mem_home = launch.mem_home.clone();
    let scope_str = scope.as_str().to_owned();
    let tr_str = transcript.to_str().unwrap().to_owned();
    let (tx, rx) = mpsc::channel();
    let handle = std::thread::spawn(move || {
        let launch_t = LaunchConfig::for_test(mem_home, db_path);
        let kernel_t = Kernel::open(
            launch_t.kernel_config(None),
            SimClock::default(),
            SimWorkspaceFs::new(),
            SimEntropy::new(2308),
        )
        .unwrap();
        let mut tty_t = ScriptedTtyApproval::Unattended;
        let (code, io) = run_cli(
            &kernel_t,
            &launch_t,
            &[
                "mem",
                "--json",
                "hook",
                "user-prompt-submit",
                "--scope",
                &scope_str,
            ],
            &json!({
                "session_id": "sess_fifo_prompt",
                "turn_id": "turn_fifo_2",
                "prompt": "Next prompt must not hang on FIFO transcript",
                "transcript_path": tr_str,
            })
            .to_string(),
            &mut tty_t,
        );
        let _ = tx.send((code, io.stdout_str().to_owned(), io.stderr_str().to_owned()));
    });

    let received = rx.recv_timeout(Duration::from_secs(3));
    if received.is_err() {
        let _ = OpenOptions::new().write(true).open(&transcript);
    }
    let (code, stdout, stderr) = received.expect("user-prompt-submit hung on FIFO transcript");
    handle.join().unwrap();
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    let out: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(out["catchup"]["status"], "unreadable");
    assert_eq!(out["catchup"]["finalized"], false);
    assert_eq!(out["turn_id"], "turn_fifo_2");
}

#[test]
fn codex_response_item_transcript_recovers_via_next_prompt_manual_catchup_and_stop() {
    let (dir, launch, kernel) = open_sim_kernel(2309);
    let scope = ScopeId::parse("repo:codex_envelope").unwrap();
    let transcript = dir.path().join("codex_rollout.jsonl");
    fs::write(
        &transcript,
        "{\"type\":\"session_meta\",\"payload\":{\"id\":\"codex-sess\"}}\n",
    )
    .unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;
    let sid = "sess_codex_env";

    // Helper: append a realistic sanitized Codex JSONL slice with user, tool call/output,
    // assistant message (multiple output_text/text parts), and trailing tool/reasoning entries.
    let append_codex_turn = |path: &Path, user_text: &str, part1: &str, part2: &str| {
        append_transcript_line(
            path,
            &json!({
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "user",
                    "content": [{"type": "input_text", "text": user_text}]
                }
            }),
        );
        append_transcript_line(
            path,
            &json!({
                "type": "response_item",
                "payload": {
                    "type": "function_call",
                    "name": "exec_command",
                    "arguments": "{\"cmd\":\"cargo test\"}"
                }
            }),
        );
        append_transcript_line(
            path,
            &json!({
                "type": "response_item",
                "payload": {
                    "type": "function_call_output",
                    "output": "test result: ok"
                }
            }),
        );
        append_transcript_line(
            path,
            &json!({
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "assistant",
                    "content": [
                        {"type": "output_text", "text": part1},
                        {"type": "text", "text": part2}
                    ]
                }
            }),
        );
        // Trailing non-assistant records must be skipped by reverse scan.
        append_transcript_line(
            path,
            &json!({
                "type": "response_item",
                "payload": {
                    "type": "reasoning",
                    "summary": [{"type": "summary_text", "text": "internal thought"}]
                }
            }),
        );
    };

    // 1. Trigger A: NextPrompt catch-up recovers Codex turn 1.
    let (c1, io1) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &json!({
            "session_id": sid,
            "turn_id": "codex_t1",
            "prompt": "Fix parser",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(c1, 0, "stderr={}", io1.stderr_str());
    append_codex_turn(
        &transcript,
        "Fix parser",
        "First Codex paragraph.",
        "Second Codex paragraph.",
    );

    let (c2, io2) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &json!({
            "session_id": sid,
            "turn_id": "codex_t2",
            "prompt": "Second prompt",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(c2, 0, "stderr={}", io2.stderr_str());
    let resp2 = parse_stdout_json(&io2);
    assert_eq!(resp2["catchup"]["status"], "recovered");
    assert_eq!(resp2["catchup"]["turn_id"], "codex_t1");
    assert_eq!(resp2["catchup"]["finalized"], true);

    // 2. Trigger B: Manual `mem catchup` recovers Codex turn 2.
    append_codex_turn(
        &transcript,
        "Second prompt",
        "Manual catchup part A.",
        "Manual catchup part B.",
    );
    let (cu_code, cu_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--session",
            sid,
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
    assert_eq!(cu_json["turn_id"], "codex_t2");
    assert_eq!(cu_json["finalized"], true);

    // 3. Trigger C: Transcript-only Stop (no inline text) recovers Codex turn 3.
    let (c3, io3) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &json!({
            "session_id": sid,
            "turn_id": "codex_t3",
            "prompt": "Third prompt",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(c3, 0, "stderr={}", io3.stderr_str());
    append_codex_turn(
        &transcript,
        "Third prompt",
        "Stop transcript part 1.",
        "Stop transcript part 2.",
    );
    let (s3, sio3) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "hook", "stop", "--scope", scope.as_str()],
        &json!({
            "session_id": sid,
            "turn_id": "codex_t3",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(s3, 0, "stderr={}", sio3.stderr_str());
    let stop3 = parse_stdout_json(&sio3);
    assert_eq!(stop3["capture"], "assistant");
    assert!(stop3["event_id"].is_string());

    let bodies: Vec<String> = scope_events(&kernel, &scope)
        .into_iter()
        .map(|ev| ev.body)
        .collect();
    assert_eq!(bodies.len(), 3);
    assert!(bodies.contains(&"First Codex paragraph.\nSecond Codex paragraph.".to_owned()));
    assert!(bodies.contains(&"Manual catchup part A.\nManual catchup part B.".to_owned()));
    assert!(bodies.contains(&"Stop transcript part 1.\nStop transcript part 2.".to_owned()));
}

#[test]
fn hook_catchup_error_emits_structured_failed_report_and_continues_prompt() {
    let (dir, launch, kernel) = open_sim_kernel(2310);
    let scope = ScopeId::parse("repo:catchup_oversize_err").unwrap();
    let transcript = dir.path().join("oversize_body.jsonl");
    fs::write(&transcript, "").unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    let sid_str = "sess_oversize_body";
    let sid = SessionId::parse(sid_str).unwrap();

    // 1. Submit turn `over_1` with empty transcript.
    let (c1, io1) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &json!({
            "session_id": sid_str,
            "turn_id": "over_1",
            "prompt": "First prompt",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(c1, 0, "stderr={}", io1.stderr_str());

    // 2. Append an assistant line whose body is 262,145 ASCII bytes (> 256 KiB CON-13 body cap,
    //    within the 2 MiB transcript scan cap).
    let oversized_body = "x".repeat(262_145);
    let line = json!({
        "type": "assistant",
        "content": oversized_body,
    });
    append_transcript_line(&transcript, &line);
    let expected_bytes = fs::metadata(&transcript).unwrap().len();

    // 3. Next prompt MUST continue (exit 0), warn on stderr, and emit a structured `failed` report
    //    under `"catchup"` (never `null`) retaining `turn_id`, `bytes_read`, `finalized: false`,
    //    and a non-empty `error` message.
    let (c2, io2) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            scope.as_str(),
        ],
        &json!({
            "session_id": sid_str,
            "turn_id": "over_2",
            "prompt": "Second prompt continues despite catch-up failure",
            "transcript_path": transcript.to_str().unwrap(),
        })
        .to_string(),
        &mut tty,
    );
    assert_eq!(c2, 0, "stderr={}", io2.stderr_str());
    assert!(
        io2.stderr_str()
            .contains("mem hook warning: catch-up failed:"),
        "expected catch-up warning on stderr, got: {}",
        io2.stderr_str()
    );
    let resp2 = parse_stdout_json(&io2);
    assert_eq!(resp2["turn_id"], "over_2");
    let cu = &resp2["catchup"];
    assert!(cu.is_object(), "catchup must never be null: {resp2}");
    assert_eq!(cu["session_id"], sid_str);
    assert_eq!(cu["turn_id"], "over_1");
    assert_eq!(cu["status"], "failed");
    assert_eq!(cu["event_id"], Value::Null);
    assert_eq!(cu["bytes_read"], expected_bytes);
    assert_eq!(cu["finalized"], false);
    assert!(
        cu["error"]
            .as_str()
            .is_some_and(|msg| msg.contains("262144")),
        "expected error message mentioning body limit, got: {cu}"
    );

    assert!(
        !kernel
            .get_turn(&sid, Some("over_1"))
            .unwrap()
            .unwrap()
            .finalized
    );
}

#[test]
fn malformed_mem_parent_scope_is_ignored_for_auto_binding_and_rejected_for_explicit_binding() {
    let (dir, _base_launch, kernel) = open_sim_kernel(2311);
    let non_git = dir.path().join("plain_dir");
    fs::create_dir_all(&non_git).unwrap();
    let non_git_canon = fs::canonicalize(&non_git).unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    let launch = LaunchConfig::from_lookup(
        &CliOverrides::default(),
        Some(&non_git_canon),
        None,
        |key| match key {
            "MEM_HOME" => Some(dir.path().join("mem_home").to_str().unwrap().to_owned()),
            "MEM_DB_PATH" => Some(dir.path().join("store.db").to_str().unwrap().to_owned()),
            "MEM_PARENT_SCOPE" => Some("bad scope".to_owned()),
            _ => None,
        },
    )
    .expect("from_lookup must defer MEM_PARENT_SCOPE validation until explicit binding");

    // 1. Auto-binding (no explicit scope) ignores malformed MEM_PARENT_SCOPE and succeeds.
    let (auto_code, auto_io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "scope", "resolve"],
        "",
        &mut tty,
    );
    assert_eq!(
        auto_code,
        0,
        "stdout={} stderr={}",
        auto_io.stdout_str(),
        auto_io.stderr_str()
    );
    let auto_json = parse_stdout_json(&auto_io);
    assert_eq!(auto_json["source"], "user_local");
    assert_eq!(auto_json["primary"], "user:local");
    assert_eq!(auto_json["parent_scope"], Value::Null);

    // 2. Explicit `--scope` selects explicit binding and validates MEM_PARENT_SCOPE -> exit 2.
    let (exp_code, exp_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "scope",
            "resolve",
            "--scope",
            "repo:explicit",
        ],
        "",
        &mut tty,
    );
    assert_eq!(
        exp_code,
        2,
        "stdout={} stderr={}",
        exp_io.stdout_str(),
        exp_io.stderr_str()
    );
    assert_eq!(parse_stdout_json(&exp_io)["code"], "ERR_INVALID_INPUT");
}

#[test]
fn shared_learnings_scope_shares_approved_lessons_across_repos_without_leaking_repo_data() {
    let dir = TempDir::new().unwrap();
    let mem_home = dir.path().join("mem_home");
    let db_path = dir.path().join("store.db");
    let launch = LaunchConfig::for_test(mem_home, db_path.clone());
    const SEED: u64 = 0x51A2_ED01;
    let kernel = Kernel::open(
        launch.kernel_config(None),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::new(SEED),
    )
    .unwrap();

    let repo_a = init_git_repo(&dir.path().join("work/client-alpha"));
    let repo_b = init_git_repo(&dir.path().join("oss/payments-beta"));
    let mut unattended = ScriptedTtyApproval::Unattended;

    // 1. Repo A saves private repo data -> stays isolated in Repo A and never leaks to Repo B.
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_a.to_str().unwrap(),
            "--session",
            "sess_alpha",
            "save",
            "--kind",
            "fact",
            "--title",
            "ClientAlpha private billing secret",
            "--body",
            "Internal Alpha-only token rotation detail for sqliteVacuumRule.",
            "--tags",
            "sqliteVacuumRule clientalpha",
        ],
        "",
        &mut unattended,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());

    // 2. Repo B saves its own baseline fact and measures its exact score BEFORE Repo A is flooded.
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_b.to_str().unwrap(),
            "--session",
            "sess_beta",
            "save",
            "--kind",
            "fact",
            "--title",
            "Payments sqliteVacuumRule baseline",
            "--body",
            "Repo B baseline note mentioning sqliteVacuumRule.",
            "--tags",
            "sqliteVacuumRule",
        ],
        "",
        &mut unattended,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    let beta_before = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_b.to_str().unwrap(),
            "search",
            "sqliteVacuumRule",
        ],
        "",
        &mut unattended,
    );
    assert_eq!(beta_before.0, 0);
    let beta_before_json = parse_stdout_json(&beta_before.1);
    assert_eq!(beta_before_json["hits"].as_array().unwrap().len(), 1);
    assert_eq!(
        beta_before_json["hits"][0]["title"],
        "Payments sqliteVacuumRule baseline"
    );
    let score_before = beta_before_json["hits"][0]["score"].as_f64().unwrap();

    // Flood Repo A with 25 more items mentioning sqliteVacuumRule: Repo B's results AND score
    // must change by exactly 0.0 (zero content leak AND zero IDF leak).
    for i in 0..25 {
        let (code, io) = run_cli(
            &kernel,
            &launch,
            &[
                "mem",
                "--json",
                "--workspace-root",
                repo_a.to_str().unwrap(),
                "--session",
                "sess_alpha",
                "save",
                "--kind",
                "fact",
                "--title",
                &format!("ClientAlpha extra sqliteVacuumRule {i}"),
                "--body",
                "Private repo A data.",
                "--tags",
                "sqliteVacuumRule",
            ],
            "",
            &mut unattended,
        );
        assert_eq!(code, 0, "stderr={}", io.stderr_str());
    }
    let beta_after_flood = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_b.to_str().unwrap(),
            "search",
            "sqliteVacuumRule",
        ],
        "",
        &mut unattended,
    );
    assert_eq!(beta_after_flood.0, 0);
    let beta_after_json = parse_stdout_json(&beta_after_flood.1);
    assert_eq!(beta_after_json["hits"].as_array().unwrap().len(), 1);
    assert_eq!(
        beta_after_json["hits"][0]["score"]
            .as_f64()
            .unwrap()
            .to_bits(),
        score_before.to_bits(),
        "sibling repo writes must produce 0.0 score drift under default scope-local IDF"
    );

    // 3. An unapproved write targeting `learnings:global` (even kind="anti_pattern") is quarantined
    // because `learnings:global` is ensured with `protected = 1` -> invisible to Repo B until approved!
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_a.to_str().unwrap(),
            "--session",
            "sess_alpha",
            "save",
            "--scope",
            "learnings:global",
            "--kind",
            "anti_pattern",
            "--title",
            "Never run sqliteVacuumRule inside an open transaction",
            "--body",
            "SQLite VACUUM INTO must run outside BEGIN IMMEDIATE.",
            "--tags",
            "sqliteVacuumRule sqlite",
        ],
        "",
        &mut unattended,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    let proposed = parse_stdout_json(&io);
    assert_eq!(proposed["item"]["status"], "quarantined");
    assert_eq!(proposed["requires_human_approval"], true);
    let learning_id = proposed["item"]["id"].as_str().unwrap().to_owned();

    // Still invisible in Repo B before human review!
    let beta_pre_approve = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_b.to_str().unwrap(),
            "search",
            "sqliteVacuumRule",
        ],
        "",
        &mut unattended,
    );
    assert_eq!(beta_pre_approve.0, 0);
    assert_eq!(
        parse_stdout_json(&beta_pre_approve.1)["hits"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "unapproved global learning must stay hidden in Quarantine"
    );

    // 4. Operator approves the sanitized learning in `mem approve` -> immediately recalled in Repo B,
    // ranked below Repo B's own depth-0 fact and still zero ClientAlpha data!
    drop(kernel);
    const APPROVE_SEED: u64 = 0x51A2_ED02;
    let kernel_approve = Kernel::open(
        launch.kernel_config(None),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::new(APPROVE_SEED),
    )
    .unwrap();
    let challenge = generate_challenge(&SimEntropy::new(APPROVE_SEED));
    let mut tty_approve = ScriptedTtyApproval::interactive(challenge);
    let (code, io) = run_cli(
        &kernel_approve,
        &launch,
        &[
            "mem",
            "--json",
            "approve",
            &learning_id,
            "--reason",
            "verified generic engineering lesson",
        ],
        "",
        &mut tty_approve,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());

    let beta_post_approve = run_cli(
        &kernel_approve,
        &launch,
        &[
            "mem",
            "--json",
            "--workspace-root",
            repo_b.to_str().unwrap(),
            "search",
            "sqliteVacuumRule",
        ],
        "",
        &mut unattended,
    );
    assert_eq!(beta_post_approve.0, 0);
    let hits = parse_stdout_json(&beta_post_approve.1)["hits"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(
        hits.len(),
        2,
        "expected repo B fact + approved global learning: {hits:?}"
    );
    assert!(
        hits.iter()
            .any(|h| h["id"] == learning_id && h["scope_depth"] == 1),
        "approved global learning should appear at depth 1 in Repo B: {hits:?}"
    );
    assert!(
        hits.iter()
            .all(|h| !h["title"].as_str().unwrap().contains("ClientAlpha")),
        "zero Repo A data may appear in Repo B: {hits:?}"
    );

    // 5. `--no-shared-learnings` (and `MEM_NO_SHARED_LEARNINGS=1`) cleanly opts out of `learnings:global`.
    let beta_opt_out = run_cli(
        &kernel_approve,
        &launch,
        &[
            "mem",
            "--json",
            "--no-shared-learnings",
            "--workspace-root",
            repo_b.to_str().unwrap(),
            "search",
            "sqliteVacuumRule",
        ],
        "",
        &mut unattended,
    );
    assert_eq!(beta_opt_out.0, 0);
    let opt_out_hits = parse_stdout_json(&beta_opt_out.1)["hits"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(opt_out_hits.len(), 1);
    assert_eq!(
        opt_out_hits[0]["title"],
        "Payments sqliteVacuumRule baseline"
    );
}
