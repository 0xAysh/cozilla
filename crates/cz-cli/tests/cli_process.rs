#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;

fn run_mem_process(
    cwd: &Path,
    home_dir: &Path,
    mem_home: &Path,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mem"));
    cmd.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    cmd.env("HOME", home_dir);
    cmd.env("MEM_HOME", mem_home);
    for &(key, val) in extra_env {
        cmd.env(key, val);
    }
    cmd.current_dir(cwd);
    cmd.args(args);
    cmd.output().expect("mem binary must execute")
}

fn run_git(dir: &Path, home_dir: &Path, args: &[&str]) {
    let mut cmd = Command::new("git");
    cmd.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    cmd.env("HOME", home_dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Cozilla Test")
        .env("GIT_AUTHOR_EMAIL", "test@cozilla.local")
        .env("GIT_COMMITTER_NAME", "Cozilla Test")
        .env("GIT_COMMITTER_EMAIL", "test@cozilla.local")
        .current_dir(dir)
        .args(args);
    let out = cmd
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

fn init_git_repo(path: &Path, home_dir: &Path) -> PathBuf {
    fs::create_dir_all(path).unwrap();
    run_git(path, home_dir, &["init"]);
    fs::write(path.join("README.md"), "# test\n").unwrap();
    run_git(path, home_dir, &["add", "README.md"]);
    run_git(path, home_dir, &["commit", "-m", "init"]);
    fs::canonicalize(path).unwrap()
}

fn parse_stdout_json(output: &Output) -> Value {
    let text = String::from_utf8(output.stdout.clone()).expect("UTF-8 stdout");
    serde_json::from_str(text.trim()).expect("valid JSON on stdout")
}

#[test]
fn scope_resolve_process_does_not_create_mem_home_or_store_db() {
    let root = TempDir::new().unwrap();
    let root_canon = fs::canonicalize(root.path()).unwrap();
    let home_dir = root_canon.join("home");
    let mem_home = root_canon.join("mem_home");
    fs::create_dir_all(&home_dir).unwrap();
    let repo_dir = init_git_repo(&root_canon.join("repo"), &home_dir);

    assert!(!mem_home.exists());

    let out = run_mem_process(
        &repo_dir,
        &home_dir,
        &mem_home,
        &[],
        &["--json", "scope", "resolve"],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let binding = parse_stdout_json(&out);
    assert_eq!(binding["source"], "repo");
    assert!(
        binding["primary"]
            .as_str()
            .is_some_and(|s| s.starts_with("repo:") && s.len() == "repo:".len() + 12),
        "unexpected primary scope: {binding}"
    );
    assert_eq!(binding["workspace_root"], repo_dir.to_str().unwrap());
    assert_eq!(binding["worktree_root"], repo_dir.to_str().unwrap());
    assert_eq!(
        binding["git_common_dir"],
        repo_dir.join(".git").to_str().unwrap()
    );

    assert!(
        !mem_home.exists(),
        "mem scope resolve must not create $MEM_HOME ({})",
        mem_home.display()
    );
    assert!(
        !mem_home.join("store.db").exists(),
        "mem scope resolve must not create store.db"
    );
}

#[test]
fn init_process_invalid_harness_json_creates_neither_mem_home_nor_store_db() {
    let root = TempDir::new().unwrap();
    let root_canon = fs::canonicalize(root.path()).unwrap();
    let home_dir = root_canon.join("home");
    let mem_home = root_canon.join("mem_home");
    let claude_dir = home_dir.join(".claude");
    fs::create_dir_all(&claude_dir).unwrap();
    let repo_dir = init_git_repo(&root_canon.join("repo"), &home_dir);

    let settings_path = claude_dir.join("settings.json");
    let bad_json = "{ not valid json";
    fs::write(&settings_path, bad_json).unwrap();

    let out = run_mem_process(
        &repo_dir,
        &home_dir,
        &mem_home,
        &[],
        &["--json", "init", "--harness", "claude"],
    );
    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let err = parse_stdout_json(&out);
    assert_eq!(err["code"], "ERR_INVALID_INPUT");

    assert!(
        !mem_home.exists(),
        "invalid harness JSON must fail before creating $MEM_HOME"
    );
    assert!(
        !mem_home.join("store.db").exists(),
        "invalid harness JSON must fail before creating store.db"
    );
    assert_eq!(fs::read_to_string(&settings_path).unwrap(), bad_json);
    assert!(!home_dir.join(".claude.json").exists());
    assert!(!claude_dir.join("settings.json.mem-init.bak").exists());
}

#[test]
fn init_process_claude_creates_mem_home_0700_store_db_and_uses_current_exe_in_hooks() {
    let root = TempDir::new().unwrap();
    let root_canon = fs::canonicalize(root.path()).unwrap();
    let home_dir = root_canon.join("home");
    let mem_home = root_canon.join("mem_home");
    fs::create_dir_all(&home_dir).unwrap();
    let repo_dir = init_git_repo(&root_canon.join("repo"), &home_dir);

    let expected_bin = fs::canonicalize(env!("CARGO_BIN_EXE_mem"))
        .unwrap()
        .to_string_lossy()
        .into_owned();

    let out = run_mem_process(
        &repo_dir,
        &home_dir,
        &mem_home,
        &[],
        &["init", "--harness", "claude", "--json"],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let report = parse_stdout_json(&out);
    assert_eq!(report["mem_home"], mem_home.to_str().unwrap());
    assert_eq!(
        report["db_path"],
        mem_home.join("store.db").to_str().unwrap()
    );
    assert_eq!(report["mem_binary"], expected_bin);
    assert_eq!(report["harness"], "claude");
    assert_eq!(report["mode"], "write");

    assert!(mem_home.is_dir());
    let db_path = mem_home.join("store.db");
    assert!(db_path.is_file(), "mem init must create store.db");
    assert!(
        fs::metadata(&db_path).unwrap().len() > 0,
        "store.db must be initialized by Kernel::open"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&mem_home)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700, "$MEM_HOME must be created with mode 0700");
    }

    let settings: Value = serde_json::from_str(
        &fs::read_to_string(home_dir.join(".claude").join("settings.json")).unwrap(),
    )
    .unwrap();
    for (event_key, hook_subcmd) in [
        ("UserPromptSubmit", "user-prompt-submit"),
        ("PostToolUse", "post-tool-use"),
        ("Stop", "stop"),
    ] {
        let cmd = settings["hooks"][event_key][0]["hooks"][0]["command"]
            .as_str()
            .expect("hook command string");
        assert!(
            cmd.contains(&expected_bin),
            "{event_key} command must reference current_exe '{expected_bin}': {cmd}"
        );
        assert!(
            cmd.ends_with(&format!("hook {hook_subcmd}")),
            "{event_key} command must invoke hook {hook_subcmd}: {cmd}"
        );
    }
    assert_eq!(
        settings["permissions"]["deny"].as_array().unwrap().len(),
        12
    );

    let claude_json: Value =
        serde_json::from_str(&fs::read_to_string(home_dir.join(".claude.json")).unwrap()).unwrap();
    assert_eq!(claude_json["mcpServers"]["mem"]["command"], expected_bin);
    assert_eq!(
        claude_json["mcpServers"]["mem"]["env"]["MEM_AUTHOR"],
        "claude-code:agent"
    );
}

#[cfg(unix)]
#[test]
fn init_process_refuses_symlinked_store_db_before_any_write() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let root = TempDir::new().unwrap();
    let root_canon = fs::canonicalize(root.path()).unwrap();
    let home_dir = root_canon.join("home");
    let mem_home = root_canon.join("mem_home");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&mem_home).unwrap();
    fs::set_permissions(&mem_home, fs::Permissions::from_mode(0o700)).unwrap();
    let repo_dir = init_git_repo(&root_canon.join("repo"), &home_dir);

    let target = root_canon.join("protected-target.txt");
    let sentinel = "protected-bytes-must-not-be-overwritten";
    fs::write(&target, sentinel).unwrap();
    let db_link = mem_home.join("store.db");
    symlink(&target, &db_link).unwrap();

    let out = run_mem_process(
        &repo_dir,
        &home_dir,
        &mem_home,
        &[],
        &["--json", "init", "--harness", "claude"],
    );
    assert_eq!(
        out.status.code(),
        Some(3),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let err = parse_stdout_json(&out);
    assert_eq!(err["code"], "ERR_PRIVILEGE_VIOLATION");

    assert!(
        fs::symlink_metadata(&db_link)
            .unwrap()
            .file_type()
            .is_symlink(),
        "symlink must remain intact"
    );
    assert_eq!(
        fs::read_to_string(&target).unwrap(),
        sentinel,
        "symlink target must remain untouched"
    );
    assert!(!home_dir.join(".claude").exists());
    assert!(!home_dir.join(".claude.json").exists());
}

#[test]
fn init_process_resolves_relative_db_and_harness_against_launch_cwd_not_workspace_root() {
    let root = TempDir::new().unwrap();
    let root_canon = fs::canonicalize(root.path()).unwrap();
    let home_dir = root_canon.join("home");
    let mem_home = root_canon.join("mem_home");
    fs::create_dir_all(&home_dir).unwrap();
    let repo_dir = init_git_repo(&root_canon.join("repo"), &home_dir);
    let nested_cwd = repo_dir.join("a/b");
    fs::create_dir_all(&nested_cwd).unwrap();

    // From `repo/a/b`, `--workspace-root $repo --db ../oops.db init` resolves to `repo/a/oops.db`
    // and MUST fail with exit 3 (`ERR_PRIVILEGE_VIOLATION`) without creating `repo/a/oops.db`.
    let out = run_mem_process(
        &nested_cwd,
        &home_dir,
        &mem_home,
        &[],
        &[
            "--json",
            "--workspace-root",
            repo_dir.to_str().unwrap(),
            "--db",
            "../oops.db",
            "init",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(3),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_eq!(parse_stdout_json(&out)["code"], "ERR_PRIVILEGE_VIOLATION");
    assert!(
        !repo_dir.join("a/oops.db").exists(),
        "relative --db inside worktree must not be created"
    );
    assert!(!mem_home.exists());

    // From an outside cwd with `--workspace-root $repo`, relative `--db` and `CLAUDE_CONFIG_DIR`
    // resolve against the launch cwd and create `store.db` and harness files there.
    let outside_cwd = root_canon.join("outside-cwd");
    fs::create_dir_all(&outside_cwd).unwrap();
    let out_ok = run_mem_process(
        &outside_cwd,
        &home_dir,
        &mem_home,
        &[("CLAUDE_CONFIG_DIR", "rel-claude")],
        &[
            "--json",
            "--workspace-root",
            repo_dir.to_str().unwrap(),
            "--db",
            "rel.db",
            "init",
            "--harness",
            "claude",
        ],
    );
    assert_eq!(
        out_ok.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out_ok.stdout),
        String::from_utf8_lossy(&out_ok.stderr),
    );
    let rep = parse_stdout_json(&out_ok);
    assert_eq!(rep["db_path"], outside_cwd.join("rel.db").to_str().unwrap());
    assert!(outside_cwd.join("rel.db").is_file());
    assert!(outside_cwd.join("rel-claude/settings.json").is_file());
    assert!(!repo_dir.join("rel.db").exists());
    assert!(!repo_dir.join("rel-claude").exists());
}

#[cfg(unix)]
#[test]
fn init_process_refuses_hard_linked_store_db_before_opening_sqlite() {
    use std::os::unix::fs::PermissionsExt;

    let root = TempDir::new().unwrap();
    let root_canon = fs::canonicalize(root.path()).unwrap();
    let home_dir = root_canon.join("home");
    let mem_home = root_canon.join("mem_home");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&mem_home).unwrap();
    fs::set_permissions(&mem_home, fs::Permissions::from_mode(0o700)).unwrap();
    let repo_dir = init_git_repo(&root_canon.join("repo"), &home_dir);

    let in_tree_file = repo_dir.join("empty-worktree-file");
    fs::write(&in_tree_file, b"").unwrap();
    let db_path = mem_home.join("store.db");
    fs::hard_link(&in_tree_file, &db_path).unwrap();

    let out = run_mem_process(&repo_dir, &home_dir, &mem_home, &[], &["--json", "init"]);
    assert_eq!(
        out.status.code(),
        Some(3),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_eq!(parse_stdout_json(&out)["code"], "ERR_PRIVILEGE_VIOLATION");
    assert_eq!(
        fs::read(&in_tree_file).unwrap(),
        b"",
        "hard-linked worktree file must stay completely unchanged"
    );
}
