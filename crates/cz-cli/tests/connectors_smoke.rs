#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tempfile::TempDir;

fn connector_path(filename: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/connectors")
        .join(filename);
    fs::canonicalize(&path).expect("connector script must exist")
}

fn tool_available(name: &str) -> bool {
    Command::new(name)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn run_mem_json(home_dir: &Path, mem_home: &Path, db_path: &Path, args: &[&str]) -> Value {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mem"));
    cmd.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    cmd.env("HOME", home_dir);
    cmd.env("MEM_HOME", mem_home);
    cmd.arg("--json");
    cmd.arg("--db").arg(db_path);
    cmd.args(args);
    let out = cmd.output().expect("mem binary must execute");
    assert_eq!(
        out.status.code(),
        Some(0),
        "mem {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    parse_stdout_json(&out)
}

fn parse_stdout_json(output: &Output) -> Value {
    let text = String::from_utf8(output.stdout.clone()).expect("UTF-8 stdout");
    serde_json::from_str(text.trim()).unwrap_or_else(|e| {
        unreachable!(
            "expected valid JSON on stdout ({e}):\nstdout: {text}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[test]
fn jsonl_import_smoke_idempotent_and_rejects_unknown_fields() {
    if !tool_available("bash") {
        eprintln!(
            "skipping jsonl_import_smoke_idempotent_and_rejects_unknown_fields: bash unavailable"
        );
        return;
    }
    if !tool_available("python3") {
        eprintln!(
            "skipping jsonl_import_smoke_idempotent_and_rejects_unknown_fields: python3 unavailable"
        );
        return;
    }

    let tmp = TempDir::new().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    let home_dir = root.join("home");
    let mem_home = root.join("mem_home");
    let db_path = mem_home.join("store.db");
    fs::create_dir_all(&home_dir).unwrap();

    let jsonl_path = root.join("records.jsonl");
    let sample = [
        r#"{"title":"JWT retry cap","body":"Never enable >2 auto-retries on JWT refresh."}"#,
        r#"{"title":"Explicit ref note","body":"Keep WAL mode enabled.","external_ref":"notes:manual:1"}"#,
        r#"{"title":"Meta passthrough","body":"Meta stays untouched.","meta":{"source":"archive","priority":2}}"#,
        // Misspelled / non-CON-07 fields MUST reach `mem ingest` untouched and fail (CON-07).
        r#"{"text":"Loose record body text","subject":"Loose record title","source":"archive"}"#,
        r#"{"title":"Shadowed meta","body":"Never merged.","meta":{"source":"a"},"source":"b"}"#,
    ]
    .join("\n")
        + "\n";
    fs::write(&jsonl_path, sample).unwrap();

    let script = connector_path("jsonl-import.sh");
    let mem_bin = env!("CARGO_BIN_EXE_mem");
    let scope = "repo:smoke-jsonl";

    let run_script = |custom_path: Option<&std::ffi::OsStr>| -> Output {
        let mut cmd = Command::new("bash");
        cmd.env_clear();
        if let Some(p) = custom_path {
            cmd.env("PATH", p);
        } else if let Some(p) = std::env::var_os("PATH") {
            cmd.env("PATH", p);
        }
        cmd.env("HOME", &home_dir);
        cmd.env("MEM_HOME", &mem_home);
        cmd.arg(&script)
            .arg("--mem")
            .arg(mem_bin)
            .arg("--db")
            .arg(&db_path)
            .arg("--scope")
            .arg(scope)
            .arg("--channel")
            .arg("notes")
            .arg("--json")
            .arg(&jsonl_path);
        cmd.output().expect("jsonl-import.sh must execute")
    };

    // First import: 3 valid records ingested, 2 unknown-field records rejected by `mem ingest`.
    let out1 = run_script(None);
    assert_eq!(
        out1.status.code(),
        Some(0),
        "first import failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr),
    );
    let summary1 = parse_stdout_json(&out1);
    assert_eq!(summary1["ingested"], 3);
    assert_eq!(summary1["deduplicated"], 0);
    assert_unknown_field_errors(&summary1["errors"], &[4, 5]);

    // Verify stored events via `mem diff`.
    let diff1 = run_mem_json(
        &home_dir,
        &mem_home,
        &db_path,
        &["diff", "--scope", scope, "--since", "0"],
    );
    let events1 = diff1["events"].as_array().unwrap();
    assert_eq!(events1.len(), 3);

    // Event 0: auto-filled deterministic external_ref = notes:records.jsonl:<16-hex>.
    let ext0 = events1[0]["external_ref"].as_str().unwrap();
    let hash0 = ext0
        .strip_prefix("notes:records.jsonl:")
        .expect("external_ref should use <channel>:<basename>:<sha16>");
    assert!(
        is_lower_hex(hash0, 16),
        "expected 16 lowercase hex chars in external_ref, got {ext0}"
    );
    assert_eq!(events1[0]["channel"], "notes");

    // Event 1: existing external_ref preserved verbatim.
    assert_eq!(events1[1]["external_ref"], "notes:manual:1");

    // Event 2: `meta` is passed through verbatim; the importer never rewrites it.
    let ext2 = events1[2]["external_ref"].as_str().unwrap();
    assert!(
        ext2.strip_prefix("notes:records.jsonl:")
            .is_some_and(|h| is_lower_hex(h, 16)),
        "expected deterministic external_ref, got {ext2}"
    );
    assert_eq!(
        events1[2]["meta"],
        json!({"source": "archive", "priority": 2})
    );

    // No rejected record leaked into the store under any rewritten shape.
    for ev in events1 {
        assert_ne!(ev["title"], "Loose record title");
        assert_ne!(ev["title"], "Shadowed meta");
    }

    // Second import of identical file: 0 new events, 3 deduplicated, same 2 rejections.
    let out2 = run_script(None);
    assert_eq!(
        out2.status.code(),
        Some(0),
        "second import failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr),
    );
    let summary2 = parse_stdout_json(&out2);
    assert_eq!(summary2["ingested"], 0);
    assert_eq!(summary2["deduplicated"], 3);
    assert_unknown_field_errors(&summary2["errors"], &[4, 5]);

    let diff2 = run_mem_json(
        &home_dir,
        &mem_home,
        &db_path,
        &["diff", "--scope", scope, "--since", "0"],
    );
    assert_eq!(diff2["events"].as_array().unwrap().len(), 3);
}

fn assert_unknown_field_errors(errors: &Value, lines: &[u64]) {
    let errors = errors.as_array().expect("errors must be an array");
    assert_eq!(errors.len(), lines.len(), "unexpected errors: {errors:?}");
    for (err, line) in errors.iter().zip(lines) {
        assert_eq!(err["code"], "ERR_INVALID_INPUT", "{err}");
        assert_eq!(err["line"], *line, "{err}");
    }
}

#[test]
fn jsonl_import_default_channel_matches_stored_channel() {
    if !tool_available("bash") || !tool_available("python3") {
        eprintln!(
            "skipping jsonl_import_default_channel_matches_stored_channel: bash/python3 unavailable"
        );
        return;
    }

    let tmp = TempDir::new().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    let home_dir = root.join("home");
    let mem_home = root.join("mem_home");
    let db_path = mem_home.join("store.db");
    fs::create_dir_all(&home_dir).unwrap();

    let jsonl_path = root.join("plain.jsonl");
    fs::write(
        &jsonl_path,
        "{\"title\":\"Default channel\",\"body\":\"No --channel flag given.\"}\n",
    )
    .unwrap();

    let scope = "repo:smoke-jsonl-default";
    let out = Command::new("bash")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", &home_dir)
        .env("MEM_HOME", &mem_home)
        .arg(connector_path("jsonl-import.sh"))
        .arg("--mem")
        .arg(env!("CARGO_BIN_EXE_mem"))
        .arg("--db")
        .arg(&db_path)
        .arg("--scope")
        .arg(scope)
        .arg("--json")
        .arg(&jsonl_path)
        .output()
        .expect("jsonl-import.sh must execute");
    assert_eq!(
        out.status.code(),
        Some(0),
        "import failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let summary = parse_stdout_json(&out);
    assert_eq!(summary["ingested"], 1);
    assert_eq!(summary["errors"], json!([]));

    let diff = run_mem_json(
        &home_dir,
        &mem_home,
        &db_path,
        &["diff", "--scope", scope, "--since", "0"],
    );
    let events = diff["events"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    // The channel used in the generated external_ref is the channel the Event is stored under.
    assert_eq!(events[0]["channel"], "jsonl");
    let ext = events[0]["external_ref"].as_str().unwrap();
    assert!(
        ext.strip_prefix("jsonl:plain.jsonl:")
            .is_some_and(|h| is_lower_hex(h, 16)),
        "external_ref must be <channel>:<file>:<sha16> with the stored channel, got {ext}"
    );
}

#[test]
fn markdown_watcher_smoke_once_edit_rerun_and_guardrails() {
    if !tool_available("python3") {
        eprintln!(
            "skipping markdown_watcher_smoke_once_edit_rerun_and_guardrails: python3 unavailable"
        );
        return;
    }

    let tmp = TempDir::new().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    let home_dir = root.join("home");
    let mem_home = root.join("mem_home");
    let db_path = mem_home.join("store.db");
    let vault = root.join("vault");
    let outside = root.join("outside");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(vault.join("notes")).unwrap();
    fs::create_dir_all(vault.join("ops")).unwrap();
    fs::create_dir_all(vault.join(".obsidian")).unwrap();
    fs::create_dir_all(vault.join(".hidden")).unwrap();
    fs::create_dir_all(&outside).unwrap();

    // 2 valid markdown files totaling 3 sections:
    //   1) notes/arch.md -> preamble ("Architecture") + "## Authentication" (2 sections)
    //   2) ops/deploy.md -> "## Rollback" (1 section; H1-only preamble has no prose)
    let arch_path = vault.join("notes/arch.md");
    fs::write(
        &arch_path,
        concat!(
            "# Architecture\n\n",
            "Cozilla stores lossless Events in local SQLite WAL.\n\n",
            "## Authentication\n\n",
            "Never retry JWT refresh more than twice.\n",
        ),
    )
    .unwrap();

    let deploy_path = vault.join("ops/deploy.md");
    fs::write(
        &deploy_path,
        concat!(
            "# Deploy Runbook\n\n",
            "## Rollback\n\n",
            "Keep schema migrations strictly additive.\n",
        ),
    )
    .unwrap();

    // Files that MUST be skipped by guardrails:
    fs::write(
        vault.join(".obsidian/workspace.md"),
        "## Ignored Obsidian\nMust not ingest.\n",
    )
    .unwrap();
    fs::write(
        vault.join(".hidden/secret-dir.md"),
        "## Ignored Hidden\nMust not ingest.\n",
    )
    .unwrap();
    fs::write(
        vault.join(".env.md"),
        "## Ignored Dotenv\nAPI_TOKEN=supersecret\n",
    )
    .unwrap();
    fs::write(
        vault.join("credentials.md"),
        "## Ignored Credentials\nDo not read.\n",
    )
    .unwrap();
    // > 1 MiB file (1,048,576 + 1 bytes).
    let oversized = format!("## Huge\n{}\n", "x".repeat(1_048_600));
    fs::write(vault.join("huge.md"), oversized).unwrap();

    // Symlink escaping vault root.
    let outside_note = outside.join("escaped.md");
    fs::write(&outside_note, "## Escaped\nOutside vault.\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_note, vault.join("escape.md")).unwrap();

    let script = connector_path("markdown-watcher.py");
    let mem_bin = env!("CARGO_BIN_EXE_mem");
    let scope = "repo:smoke-md";

    let run_once = || -> Output {
        let mut cmd = Command::new("python3");
        cmd.env_clear();
        if let Some(p) = std::env::var_os("PATH") {
            cmd.env("PATH", p);
        }
        cmd.env("HOME", &home_dir);
        cmd.env("MEM_HOME", &mem_home);
        cmd.arg(&script)
            .arg("--mem")
            .arg(mem_bin)
            .arg("--db")
            .arg(&db_path)
            .arg("--scope")
            .arg(scope)
            .arg("--root")
            .arg(&vault)
            .arg("--once")
            .arg("--json");
        cmd.output().expect("markdown-watcher.py must execute")
    };

    // Pass 1: 2 files / 3 sections -> 3 events ingested.
    let out1 = run_once();
    assert_eq!(
        out1.status.code(),
        Some(0),
        "first markdown scan failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr),
    );
    let summary1 = parse_stdout_json(&out1);
    assert_eq!(summary1["ingested"], 3);
    assert_eq!(summary1["deduplicated"], 0);
    assert_eq!(summary1["errors"], json!([]));

    let diff1 = run_mem_json(
        &home_dir,
        &mem_home,
        &db_path,
        &["diff", "--scope", scope, "--since", "0"],
    );
    let events1 = diff1["events"].as_array().unwrap();
    assert_eq!(events1.len(), 3);

    for ev in events1 {
        assert_eq!(ev["kind"], "note");
        assert_eq!(ev["channel"], "markdown");
        let ext = ev["external_ref"].as_str().unwrap();
        let (_prefix, hash) = ext
            .rsplit_once('@')
            .expect("external_ref must end with @sha12");
        assert!(
            is_lower_hex(hash, 12),
            "expected 12-char revision hash in {ext}"
        );
        assert_eq!(ev["meta"]["anchor"]["verifier"], "markdown_section");
        let rel = ev["meta"]["anchor"]["ref_json"]["path"].as_str().unwrap();
        assert!(
            rel == "notes/arch.md" || rel == "ops/deploy.md",
            "unexpected file ingested: {rel}"
        );
        assert!(
            ev["entities"].as_str().unwrap().contains(rel),
            "entities should include relpath {rel}"
        );
    }

    let auth_ev = events1
        .iter()
        .find(|e| e["title"] == "Authentication")
        .expect("Authentication section must be ingested");
    assert_eq!(
        auth_ev["meta"]["anchor"]["ref_json"],
        json!({"path": "notes/arch.md", "heading": "## Authentication"})
    );

    // Pass 2: Edit one section (`## Authentication`) and rerun -> exactly 1 new event.
    fs::write(
        &arch_path,
        concat!(
            "# Architecture\n\n",
            "Cozilla stores lossless Events in local SQLite WAL.\n\n",
            "## Authentication\n\n",
            "Never retry JWT refresh more than twice; use a refresh mutex.\n",
        ),
    )
    .unwrap();

    let out2 = run_once();
    assert_eq!(
        out2.status.code(),
        Some(0),
        "second markdown scan failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr),
    );
    let summary2 = parse_stdout_json(&out2);
    assert_eq!(summary2["ingested"], 1);
    assert_eq!(summary2["deduplicated"], 2);
    assert_eq!(summary2["errors"], json!([]));

    let diff2 = run_mem_json(
        &home_dir,
        &mem_home,
        &db_path,
        &["diff", "--scope", scope, "--since", "0"],
    );
    assert_eq!(diff2["events"].as_array().unwrap().len(), 4);

    // Pass 3: Rerun unchanged -> 0 new events.
    let out3 = run_once();
    assert_eq!(out3.status.code(), Some(0));
    let summary3 = parse_stdout_json(&out3);
    assert_eq!(summary3["ingested"], 0);
    assert_eq!(summary3["deduplicated"], 3);
    assert_eq!(summary3["errors"], json!([]));

    let diff3 = run_mem_json(
        &home_dir,
        &mem_home,
        &db_path,
        &["diff", "--scope", scope, "--since", "0"],
    );
    assert_eq!(diff3["events"].as_array().unwrap().len(), 4);

    // Search via `mem search` finds the edited note.
    let search = run_mem_json(
        &home_dir,
        &mem_home,
        &db_path,
        &["search", "mutex", "--scope", scope],
    );
    assert!(
        !search["hits"].as_array().unwrap().is_empty(),
        "expected mem search to find edited markdown section: {search}"
    );
}

#[test]
fn markdown_watcher_watch_mode_detects_edit() {
    if !tool_available("python3") {
        eprintln!("skipping markdown_watcher_watch_mode_detects_edit: python3 unavailable");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    let home_dir = root.join("home");
    let mem_home = root.join("mem_home");
    let db_path = mem_home.join("store.db");
    let vault = root.join("vault");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&vault).unwrap();

    let note_path = vault.join("live.md");
    fs::write(&note_path, "## Live\nInitial body.\n").unwrap();

    let script = connector_path("markdown-watcher.py");
    let mem_bin = env!("CARGO_BIN_EXE_mem");
    let scope = "repo:smoke-watch";

    let mut cmd = Command::new("python3");
    cmd.env_clear();
    if let Some(p) = std::env::var_os("PATH") {
        cmd.env("PATH", p);
    }
    cmd.env("HOME", &home_dir);
    cmd.env("MEM_HOME", &mem_home);
    cmd.arg(&script)
        .arg("--mem")
        .arg(mem_bin)
        .arg("--db")
        .arg(&db_path)
        .arg("--scope")
        .arg(scope)
        .arg("--root")
        .arg(&vault)
        .arg("--watch")
        .arg("--interval")
        .arg("0.1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("markdown-watcher --watch must spawn");

    let wait_for_events = |expected: usize| -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if db_path.exists() {
                let mut check = Command::new(mem_bin);
                check
                    .env_clear()
                    .env("HOME", &home_dir)
                    .env("MEM_HOME", &mem_home)
                    .arg("--json")
                    .arg("--db")
                    .arg(&db_path)
                    .args(["diff", "--scope", scope, "--since", "0"]);
                if let Some(p) = std::env::var_os("PATH") {
                    check.env("PATH", p);
                }
                if let Ok(out) = check.output()
                    && out.status.code() == Some(0)
                    && let Ok(val) = serde_json::from_slice::<Value>(&out.stdout)
                    && val["events"]
                        .as_array()
                        .is_some_and(|a| a.len() == expected)
                {
                    return true;
                }
            }
            thread::sleep(Duration::from_millis(50));
        }
        false
    };

    let saw_initial = wait_for_events(1);
    if saw_initial {
        // Modify size and content so (mtime_ns, size) changes unambiguously.
        fs::write(&note_path, "## Live\nUpdated body after watch edit.\n").unwrap();
    }
    let saw_updated = saw_initial && wait_for_events(2);

    let _ = child.kill();
    let _ = child.wait();

    assert!(
        saw_initial,
        "watcher did not ingest initial markdown section"
    );
    assert!(
        saw_updated,
        "watcher did not ingest edited markdown section"
    );
}
