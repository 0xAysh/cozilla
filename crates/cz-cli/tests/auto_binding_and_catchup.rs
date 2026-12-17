#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::Parser;
use cz_cli::{
    BufferedCliIo, Cli, CliOverrides, LaunchConfig, ScriptedTtyApproval, TtyApproval,
    run_cli_with_kernel,
};
use cz_core::{AuthorId, Kernel, ScopeId};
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
    assert_eq!(work_json["extra_roots"], serde_json::json!([]));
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
    assert_eq!(auto_json["extra_roots"], json!(["user:alice"]));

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
