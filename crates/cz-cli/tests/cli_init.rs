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

    // `$MEM_HOME` exists with mode 0700 and `store.db` exists as a valid Kernel store.
    assert!(launch.mem_home.is_dir());
    assert!(launch.db_path.is_file());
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

    // `mem init` MUST NOT create scopes inside `store.db`.
    let opened = Kernel::open(
        launch.kernel_config(None),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::new(4002),
    )
    .unwrap();
    let primary = ScopeId::parse(resolve_json["primary"].as_str().unwrap()).unwrap();
    let ctx = RequestContext::new(
        None,
        AuthorId::parse("local:human").unwrap(),
        ChannelName::parse("cli").unwrap(),
        ScopeChainRequest::single(primary.clone()),
        None,
    );
    assert!(matches!(
        opened.scope_stats(&ctx, &ScopeChainRequest::single(primary)),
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
