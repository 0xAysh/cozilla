//! CON-11 over the installed command surface, a linked Git worktree and a real store.
#![allow(clippy::unwrap_used, clippy::disallowed_methods)]

use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};
use tempfile::TempDir;

const SPAN: &str =
    r#"{"verifier":"code_span","ref_json":{"path":"app.ts","start_line":1,"end_line":1}}"#;
const SECTION: &str =
    r###"{"verifier":"markdown_section","ref_json":{"path":"notes.md","heading":"## Timeout"}}"###;

fn worktree() -> TempDir {
    let dir = TempDir::new().unwrap();
    for args in [
        &["init", "repo"][..],
        &[
            "-C",
            "repo",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.org",
            "commit",
            "--allow-empty",
            "-m",
            "init",
        ],
        &["-C", "repo", "worktree", "add", "-b", "topic", "../topic"],
    ] {
        let output = Command::new("git")
            .current_dir(dir.path())
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }
    dir
}

fn mem(dir: &Path, args: &[&str], code: i32) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_mem"))
        .env_clear()
        .env("MEM_HOME", dir)
        .env("MEM_SESSION_ID", "sess_cli")
        .env("MEM_AUTHOR", "alice:agent")
        .current_dir(dir.join("topic"))
        .args(args)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(code), "{args:?} {output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn linked_worktree_save_resume_and_verify_follow_edits_and_relocation() {
    let tmp = worktree();
    let dir = tmp.path();
    let app = dir.join("topic/app.ts");
    let notes = dir.join("topic/notes.md");
    fs::write(&app, "const timeout = 5;\n").unwrap();
    fs::write(&notes, "## Timeout\nFive seconds\n").unwrap();
    let saved: Value = serde_json::from_str(&mem(
        dir,
        &[
            "save",
            "--json",
            "--kind",
            "checkpoint",
            "--title",
            "Timeout",
            "--body",
            "Test the timeout",
            "--anchor",
            SPAN,
            "--anchor",
            SECTION,
        ],
        0,
    ))
    .unwrap();
    let id = saved["item"]["id"].as_str().unwrap();
    let scope = saved["item"]["scope_id"].as_str().unwrap();
    assert!(scope.starts_with("ws:"));
    let xml = mem(dir, &["resume", "--session", "sess_other"], 0);
    assert!(xml.starts_with("<mem-recall op=\"resume\""));
    assert!(xml.contains(id));
    let packet: Value = serde_json::from_str(&mem(dir, &["resume", scope, "--json"], 0)).unwrap();
    assert_eq!(packet["checkpoint"]["author_id"], "alice:agent");
    assert_eq!(packet["workspace_source"], "live");
    assert_eq!(packet["workspace"]["branch"], "topic");
    assert!(packet["trace_id"].is_string());
    let verified: Value =
        serde_json::from_str(&mem(dir, &["verify", id, "--scope", scope, "--json"], 0)).unwrap();
    assert!(verified["elapsed_ms"].is_number() && verified["trace_id"].is_string());
    let result = &verified["results"][0];
    assert_eq!(result["status"], "current");
    assert_eq!(result["anchors"].as_array().unwrap().len(), 2);
    assert_eq!(mem(dir, &["verify", id], 0), format!("{id} current\n"));

    fs::write(&app, "// shifted\nconst timeout = 5;\n").unwrap();
    let shifted = mem(dir, &["verify", id], 0);
    let (prefix, reference) = shifted.trim_end().split_once(" shifted_to=").unwrap();
    assert_eq!(prefix, format!("{id} current"));
    assert_eq!(
        serde_json::from_str::<Value>(reference).unwrap(),
        json!({"path":"app.ts","start_line":2,"end_line":2})
    );
    fs::write(&app, "const timeout = 15;\n").unwrap();
    assert_eq!(mem(dir, &["verify", id], 0), format!("{id} drifted\n"));
    fs::remove_file(&notes).unwrap();
    assert_eq!(mem(dir, &["verify", id], 0), format!("{id} missing\n"));
}

#[test]
fn verify_lists_unanchored_items_once_and_honors_strict_scope() {
    let tmp = worktree();
    let dir = tmp.path();
    let save = |title| {
        let saved: Value = serde_json::from_str(&mem(
            dir,
            &[
                "save",
                "--json",
                "--kind",
                "fact",
                "--title",
                title,
                "--body",
                "No Anchors",
            ],
            0,
        ))
        .unwrap();
        saved["item"]["id"].as_str().unwrap().to_owned()
    };
    let a = save("One");
    let b = save("Two");
    assert_eq!(
        mem(dir, &["verify", &b, &a, &b], 0),
        format!("{b} unanchored\n{a} unanchored\n")
    );
    let mut batch = vec!["verify"];
    batch.extend([a.as_str(); 50]);
    assert_eq!(mem(dir, &batch, 0), format!("{a} unanchored\n"));
    batch.push(&b);
    mem(dir, &batch, 2);
    mem(dir, &["verify"], 2);
    mem(dir, &["verify", &a, "--strict-scope"], 2);
    mem(dir, &["resume", "--strict-scope"], 2);
}

#[test]
fn malformed_and_excess_anchors_return_invalid_input() {
    let tmp = worktree();
    let dir = tmp.path();
    for specs in [
        vec!["not-json"],
        vec![r#"{"verifier":"file_exists","ref_json":{},"extra":1}"#],
        vec![r#"["file_exists",{"path":"app.ts"},null]"#],
        vec![SPAN; 17],
    ] {
        let mut args = vec![
            "save", "--json", "--kind", "fact", "--title", "Timeout", "--body", "Test",
        ];
        for spec in specs {
            args.extend(["--anchor", spec]);
        }
        let error: Value = serde_json::from_str(&mem(dir, &args, 2)).unwrap();
        assert_eq!(error["code"], "ERR_INVALID_INPUT");
    }
}

#[test]
fn relative_workspace_roots_are_canonicalized_per_checkout() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let past = std::time::SystemTime::now() - std::time::Duration::from_secs(3_600);
    for (name, body) in [("a", "const a = 1;\n"), ("b", "const b = 2;\n")] {
        let checkout = home.join(name);
        fs::create_dir(&checkout).unwrap();
        fs::write(checkout.join("app.ts"), body).unwrap();
        fs::File::options()
            .write(true)
            .open(checkout.join("app.ts"))
            .unwrap()
            .set_modified(past)
            .unwrap();
    }
    let run_in = |cwd: &str, root: &str, args: &[&str], code: i32| {
        let output = Command::new(env!("CARGO_BIN_EXE_mem"))
            .env_clear()
            .env("MEM_HOME", home)
            .env("MEM_SESSION_ID", "sess_cli")
            .env("MEM_AUTHOR", "alice:agent")
            .env("MEM_SCOPE", "ws:shared")
            .current_dir(home.join(cwd))
            .args(["--workspace-root", root])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{args:?} {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let run = |cwd: &str, args: &[&str], code: i32| run_in(cwd, ".", args, code);
    let saved: Value = serde_json::from_str(&run(
        "a",
        &[
            "save", "--json", "--kind", "fact", "--title", "Span", "--body", "A only", "--anchor",
            SPAN,
        ],
        0,
    ))
    .unwrap();
    let id = saved["item"]["id"].as_str().unwrap();

    assert_eq!(run("a", &["verify", id], 0), format!("{id} current\n"));
    // Same size and mtime, different bytes: checkout `b` must not reuse `a`'s racy-clean cache.
    assert_eq!(run("b", &["verify", id], 0), format!("{id} drifted\n"));

    let error: Value =
        serde_json::from_str(&run_in("a", "./missing", &["verify", id, "--json"], 2)).unwrap();
    assert_eq!(error["code"], "ERR_INVALID_INPUT");
}
