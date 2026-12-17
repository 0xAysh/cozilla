#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::Parser;
use cz_cli::{
    BufferedCliIo, Cli, LaunchConfig, ScriptedTtyApproval, TtyApproval, run_cli_with_kernel,
};
use cz_core::Kernel;
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::Value;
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
