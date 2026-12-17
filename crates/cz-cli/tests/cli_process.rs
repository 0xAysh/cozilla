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
