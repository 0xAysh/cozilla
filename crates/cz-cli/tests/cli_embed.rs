#![allow(clippy::unwrap_used, clippy::disallowed_methods)]

use std::io::Write;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

struct Mem {
    home: TempDir,
}

impl Mem {
    fn new() -> Self {
        Self {
            home: TempDir::new().unwrap(),
        }
    }

    fn run(&self, settings: &[(&str, &str)], args: &[&str], stdin: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_mem"))
            .env_clear()
            .env("MEM_HOME", self.home.path())
            .env("MEM_SCOPE", "repo:ledger")
            .env("MEM_AUTHOR", "alice:human")
            .env("MEM_SESSION_ID", "session:embed")
            .current_dir(self.home.path())
            .envs(settings.iter().copied())
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn json(&self, settings: &[(&str, &str)], args: &[&str], stdin: &str) -> Value {
        let output = self.run(settings, args, stdin);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn save_ledger_item(&self) -> Value {
        self.json(
            &[],
            &[
                "save",
                "--kind",
                "fact",
                "--title",
                "ledger reconciliation",
                "--body",
                "ledger reconciliation",
                "--json",
            ],
            "",
        )["item"]["id"]
            .clone()
    }
}

const HASH: &[(&str, &str)] = &[("MEM_EMBED_BACKEND", "hash")];

#[test]
fn sync_status_and_rebuild_report_the_change_log_cursor() {
    let mem = Mem::new();
    mem.save_ledger_item();
    mem.json(
        &[],
        &["ingest", "--channel", "jsonl", "--json"],
        "{\"title\":\"ledger checkpoint\",\"body\":\"bookkeeping\"}\n",
    );
    let sync = mem.json(HASH, &["embed", "sync", "--max", "1", "--json"], "");
    assert_eq!(
        sync,
        json!({
            "enabled": true, "model_id": "hash-256", "dims": 256,
            "processed": 1, "upserted": 1, "deleted": 0, "last_seq": 1
        })
    );
    assert_eq!(
        mem.json(HASH, &["embed", "status", "--json"], ""),
        json!({
            "enabled": true, "model_id": "hash-256", "dims": 256,
            "last_seq": 1, "vector_count": 1, "pending": 1
        })
    );
    assert_eq!(
        mem.json(HASH, &["embed", "rebuild", "--json"], ""),
        json!({
            "enabled": true, "model_id": "hash-256", "dims": 256,
            "processed": 2, "upserted": 2, "deleted": 0, "last_seq": 2
        })
    );
    let status = mem.json(HASH, &["embed", "status", "--json"], "");
    assert_eq!(status["vector_count"], 2);
    assert_eq!(status["pending"], 0);
}

#[test]
fn search_fuses_hash_candidates_with_fts5() {
    let mem = Mem::new();
    let id = mem.save_ledger_item();
    let args = ["search", "ledger reconciliation", "--json"];

    let lexical = mem.json(&[], &args, "");
    mem.json(HASH, &["embed", "sync", "--json"], "");
    let hybrid = mem.json(HASH, &args, "");

    assert_eq!(lexical["hits"][0]["id"], id);
    assert_eq!(hybrid["hits"][0]["id"], id);
    assert!(
        hybrid["hits"][0]["bm25_norm"].as_f64().unwrap()
            > lexical["hits"][0]["bm25_norm"].as_f64().unwrap()
    );
}

#[test]
fn gate_and_prompt_submit_use_hybrid_recall() {
    let mem = Mem::new();
    let id = mem.save_ledger_item();
    mem.json(HASH, &["embed", "sync", "--json"], "");

    let prompt = "ledger reconciliation quarterly";
    let lexical = mem.json(&[], &["gate", "--json"], prompt);
    assert_eq!(lexical["gate_fired"], false);

    let gate = mem.json(HASH, &["gate", "--json"], prompt);
    assert_eq!(gate["emitted_ids"], json!([id]));

    let payload = json!({ "prompt": prompt, "turn_id": "hybrid-submit" });
    let hook = mem.run(HASH, &["hook", "user-prompt-submit"], &payload.to_string());
    assert!(
        hook.status.success(),
        "{}",
        String::from_utf8_lossy(&hook.stderr)
    );
    let stdout = String::from_utf8(hook.stdout).unwrap();
    assert!(stdout.contains("<mem-recall op=\"gate\""), "{stdout}");
    assert!(stdout.contains(id.as_str().unwrap()), "{stdout}");
}

#[test]
fn mcp_search_uses_inherited_vectors_with_the_existing_wire_shape() {
    let mem = Mem::new();
    let id = mem.save_ledger_item();
    let child_scope = [
        ("MEM_SCOPE", "ws:ledger"),
        ("MEM_PARENT_SCOPE", "repo:ledger"),
    ];
    mem.json(
        &child_scope,
        &["ingest", "--channel", "jsonl", "--json"],
        "{\"title\":\"worktree fact\",\"body\":\"treasury\"}\n",
    );
    mem.json(HASH, &["embed", "sync", "--json"], "");

    let requests = [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":"memory_search","arguments":{
                "query":"ledger reconciliation","scope":"ws:ledger"
            }}
        }),
    ];
    let input = format!("{}\n{}\n", requests[0], requests[1]);
    let rpc = |settings: &[(&str, &str)]| -> Vec<Value> {
        let output = mem.run(settings, &["mcp"], &input);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stderr.is_empty());
        String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    };
    let lexical = rpc(&child_scope);
    let hybrid = rpc(&[child_scope[0], child_scope[1], HASH[0]]);
    assert_eq!(lexical.len(), 2);
    assert_eq!(hybrid.len(), 2);
    assert_eq!(lexical[0], hybrid[0]);
    for (responses, expected_hybrid) in [(&lexical, false), (&hybrid, true)] {
        let result = &responses[1]["result"];
        assert_eq!(result["isError"], false);
        let content = &result["structuredContent"];
        assert_eq!(
            content.as_object().unwrap().keys().collect::<Vec<_>>(),
            ["hits", "hybrid_used", "total_candidates", "trace_id"]
        );
        assert_eq!(content["hybrid_used"], expected_hybrid);
        assert_eq!(content["hits"][0]["id"], id);
        let text = result["content"][0]["text"].as_str().unwrap();
        assert_eq!(serde_json::from_str::<Value>(text).unwrap(), *content);
    }
}

#[test]
fn disabled_and_unavailable_sidecar_preserve_lexical_stdout() {
    let mem = Mem::new();
    mem.save_ledger_item();
    let path = mem.home.path().join("vectors.db");
    let args = ["search", "ledger reconciliation"];
    let lexical = mem.run(&[], &args, "");
    assert!(lexical.status.success());
    let stdout = String::from_utf8_lossy(&lexical.stdout);
    assert!(stdout.contains("ledger reconciliation"), "{stdout}");
    for settings in [HASH, &[("MEM_EMBED_BACKEND", "off")]] {
        let search = mem.run(settings, &args, "");
        assert!(search.status.success());
        assert_eq!(search.stdout, lexical.stdout);
        assert!(search.stderr.is_empty());
        assert!(!path.exists(), "search must leave an absent index absent");
    }
    assert_eq!(
        mem.json(&[], &["embed", "status", "--json"], ""),
        json!({
            "enabled": false, "model_id": null, "dims": null, "last_seq": 0,
            "vector_count": 0, "pending": null
        })
    );
    for command in ["sync", "rebuild"] {
        let output = mem.run(&[], &["embed", command, "--json"], "");
        assert_eq!(output.status.code(), Some(2));
        let error: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(error["code"], "ERR_INVALID_INPUT");
        assert!(error["message"].as_str().unwrap().contains("disabled"));
    }
    assert!(!path.exists());

    std::fs::write(&path, b"corrupt vector index").unwrap();
    let degraded = mem.run(HASH, &args, "");
    assert!(degraded.status.success());
    assert_eq!(degraded.stdout, lexical.stdout);
    assert_one_degradation_warning(&degraded, "");
    assert_eq!(std::fs::read(path).unwrap(), b"corrupt vector index");
}

#[test]
fn invalid_embedding_settings_use_con11_errors() {
    let mem = Mem::new();
    for settings in [
        &[("MEM_EMBED_BACKEND", "unsupported")][..],
        &[
            ("MEM_EMBED_BACKEND", "ollama"),
            ("MEM_EMBED_URL", "http://192.0.2.1:11434"),
        ],
        &[
            ("MEM_EMBED_BACKEND", "hash"),
            ("MEM_EMBED_TIMEOUT_MS", "12ms"),
        ],
    ] {
        let output = mem.run(settings, &["search", "ledger", "--json"], "");
        assert_eq!(output.status.code(), Some(2));
        let error: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(error["code"], "ERR_INVALID_INPUT");
    }
    assert!(!mem.home.path().join("vectors.db").exists());
}

#[test]
fn forgotten_vector_is_invisible_immediately_and_removed_by_explicit_sync() {
    use clap::Parser;
    use cz_cli::{
        BufferedCliIo, Cli, LaunchConfig, ScriptedTtyApproval, generate_challenge,
        run_cli_with_kernel,
    };
    use cz_testkit::{
        SimEntropy,
        kernel_fixtures::{START_MS, open_sim_kernel},
    };

    let mem = Mem::new();
    let id = mem.save_ledger_item();
    mem.json(HASH, &["embed", "sync", "--json"], "");
    let home = mem.home.path();
    let launch = LaunchConfig::for_test(home.to_owned(), home.join("store.db"));
    let kernel = open_sim_kernel(launch.kernel_config(None), START_MS, 55);

    // Use the existing CLI entry point with its deterministic TTY adapter for Human Approval.
    let mut tty = ScriptedTtyApproval::interactive(generate_challenge(&SimEntropy::new(55)));
    let mut io = BufferedCliIo::default();
    let cli = Cli::try_parse_from([
        "mem",
        "forget",
        id.as_str().unwrap(),
        "--reason",
        "obsolete",
        "--yes",
        "--json",
    ])
    .unwrap();
    assert_eq!(
        run_cli_with_kernel(&kernel, cli, &launch, &mut io.as_io(), &mut tty),
        0,
        "{}",
        io.stdout_str()
    );
    drop(kernel);

    let args = ["search", "ledger reconciliation", "--json"];
    assert_eq!(mem.json(HASH, &args, "")["hits"], json!([]));
    let stale = mem.json(HASH, &["embed", "status", "--json"], "");
    assert_eq!(stale["vector_count"], 1);
    assert_eq!(stale["pending"], 1);

    let sync = mem.json(HASH, &["embed", "sync", "--json"], "");
    assert_eq!(sync["deleted"], 1);
    let current = mem.json(HASH, &["embed", "status", "--json"], "");
    assert_eq!(current["vector_count"], 0);
    assert_eq!(current["pending"], 0);
}

#[test]
fn unreachable_ollama_preserves_lexical_search() {
    use std::net::TcpListener;

    use cz_core::KernelConfig;
    use cz_embed::{HashEmbedder, VectorIndex};
    use cz_testkit::kernel_fixtures::{START_MS, open_sim_kernel};

    let mem = Mem::new();
    mem.save_ledger_item();
    let home = mem.home.path();
    let kernel = open_sim_kernel(KernelConfig::for_db(home.join("store.db")), START_MS, 56);
    let mut index = VectorIndex::open(home.join("vectors.db")).unwrap();
    // Seed an index matching Ollama's configured model and dimensions so search contacts it.
    let fixture = HashEmbedder::with_model_id("nomic-embed-text".to_owned(), 768).unwrap();
    assert_eq!(index.sync(&kernel, &fixture, 1).unwrap().upserted, 1);
    drop(index);
    drop(kernel);

    let socket = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let url = format!("http://{}", socket.local_addr().unwrap());
    drop(socket);
    let args = ["search", "ledger reconciliation"];
    let lexical = mem.run(&[], &args, "");
    let degraded = mem.run(
        &[("MEM_EMBED_BACKEND", "ollama"), ("MEM_EMBED_URL", &url)],
        &args,
        "",
    );
    assert!(lexical.status.success());
    assert!(degraded.status.success());
    assert_eq!(degraded.stdout, lexical.stdout);
    assert_one_degradation_warning(&degraded, "embedding HTTP error");
}

/// Stderr is exactly one `warning: semantic recall degraded: ...` line containing `detail`.
fn assert_one_degradation_warning(output: &Output, detail: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.starts_with("warning: semantic recall degraded: ") && stderr.contains(detail),
        "{stderr}"
    );
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
}

fn error_json(output: &Output) -> Value {
    let parsed = serde_json::from_slice(&output.stdout);
    assert!(
        parsed.is_ok(),
        "stdout {:?}, stderr {:?}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    parsed.unwrap()
}

fn vector_files(home: &std::path::Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(home)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with("vectors") && name.ends_with(".db"))
        .collect();
    names.sort();
    names
}

#[test]
fn each_store_under_one_mem_home_gets_its_own_vector_index() {
    let mem = Mem::new();
    let home = mem.home.path();
    let other_db = home.join("other").join("store.db");
    let other_db = other_db.to_str().unwrap();
    let other: &[(&str, &str)] = &[("MEM_DB_PATH", other_db)];
    let other_hash: &[(&str, &str)] = &[("MEM_EMBED_BACKEND", "hash"), ("MEM_DB_PATH", other_db)];

    mem.save_ledger_item();
    let first = mem.json(HASH, &["embed", "sync", "--json"], "");
    assert_eq!(
        (&first["processed"], &first["upserted"]),
        (&json!(1), &json!(1))
    );

    // The other store's first change is indexed, not skipped behind the default store's cursor.
    let args = ["search", "ledger audit trail", "--json"];
    mem.json(
        other,
        &["ingest", "--channel", "jsonl", "--json"],
        "{\"title\":\"ledger audit trail\",\"body\":\"ledger audit trail\"}\n",
    );
    let second = mem.json(other_hash, &["embed", "sync", "--json"], "");
    assert_eq!(
        (
            &second["processed"],
            &second["upserted"],
            &second["last_seq"]
        ),
        (&json!(1), &json!(1), &json!(1))
    );
    let lexical = mem.json(other, &args, "");
    let hybrid = mem.json(other_hash, &args, "");
    assert_eq!(hybrid["hits"][0]["id"], lexical["hits"][0]["id"]);
    assert!(
        hybrid["hits"][0]["bm25_norm"].as_f64().unwrap()
            > lexical["hits"][0]["bm25_norm"].as_f64().unwrap()
    );

    // Default store keeps $MEM_HOME/vectors.db; the other gets vectors-<12 hex>.db.
    let files = vector_files(home);
    assert_eq!(files.len(), 2, "{files:?}");
    assert_eq!(files[1], "vectors.db");
    let hex = files[0]
        .strip_prefix("vectors-")
        .and_then(|rest| rest.strip_suffix(".db"))
        .unwrap();
    assert!(
        hex.len() == 12
            && hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );

    // Switching back and forth needs no rebuild.
    for settings in [HASH, other_hash] {
        let again = mem.json(settings, &["embed", "sync", "--json"], "");
        assert_eq!(again["processed"], 0);
        let status = mem.json(settings, &["embed", "status", "--json"], "");
        assert_eq!(
            (&status["vector_count"], &status["pending"]),
            (&json!(1), &json!(0))
        );
    }
}

#[test]
fn recreated_store_requires_rebuild_and_search_stays_lexical() {
    let mem = Mem::new();
    let home = mem.home.path();
    mem.save_ledger_item();
    mem.json(
        &[],
        &["ingest", "--channel", "jsonl", "--json"],
        "{\"title\":\"ledger checkpoint\",\"body\":\"bookkeeping\"}\n",
    );
    assert_eq!(
        mem.json(HASH, &["embed", "sync", "--json"], "")["last_seq"],
        2
    );

    for suffix in ["", "-wal", "-shm"] {
        let file = home.join(format!("store.db{suffix}"));
        if file.exists() {
            std::fs::remove_file(file).unwrap();
        }
    }
    mem.save_ledger_item();

    let sync = mem.run(HASH, &["embed", "sync", "--json"], "");
    assert_eq!(sync.status.code(), Some(5));
    let error = error_json(&sync);
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("mem embed rebuild"),
        "{error}"
    );

    let args = ["search", "ledger reconciliation"];
    let lexical = mem.run(&[], &args, "");
    let degraded = mem.run(HASH, &args, "");
    assert!(lexical.status.success() && degraded.status.success());
    assert_eq!(degraded.stdout, lexical.stdout);
    assert_one_degradation_warning(&degraded, "mem embed rebuild");

    let rebuild = mem.json(HASH, &["embed", "rebuild", "--json"], "");
    assert_eq!(
        (&rebuild["processed"], &rebuild["upserted"]),
        (&json!(1), &json!(1))
    );
}

#[test]
fn enabled_status_reports_lag_without_creating_the_index() {
    let mem = Mem::new();
    mem.save_ledger_item();
    assert_eq!(
        mem.json(HASH, &["embed", "status", "--json"], ""),
        json!({
            "enabled": true, "model_id": null, "dims": null,
            "last_seq": 0, "vector_count": 0, "pending": 1
        })
    );
    assert!(vector_files(mem.home.path()).is_empty());
}

/// Answer every `/api/embed` request with one `dims`-coordinate vector per input, or never
/// answer at all when `dims` is `None` (a stalled backend). Runs until the process exits.
fn fake_ollama(dims: Option<usize>) -> String {
    use std::io::{BufRead, BufReader, Read};
    use std::net::TcpListener;

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        let mut stalled = Vec::new();
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let Some(dims) = dims else {
                stalled.push(stream);
                continue;
            };
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            let mut len = 0;
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                if line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    len = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; len];
            reader.read_exact(&mut body).unwrap();
            let request: Value = serde_json::from_slice(&body).unwrap();
            let count = request["input"].as_array().unwrap().len();
            let mut vector = vec![0.0_f32; dims];
            vector[0] = 1.0;
            let response = json!({ "embeddings": vec![vector; count] }).to_string();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                response.len()
            )
            .unwrap();
        }
    });
    url
}

#[test]
fn ollama_dimensions_are_configurable_and_validated() {
    let mem = Mem::new();
    for dims in ["0", "4097", "768d", ""] {
        let output = mem.run(
            &[("MEM_EMBED_BACKEND", "ollama"), ("MEM_EMBED_DIMS", dims)],
            &["search", "ledger", "--json"],
            "",
        );
        assert_eq!(output.status.code(), Some(2), "{dims:?}");
        assert_eq!(error_json(&output)["code"], "ERR_INVALID_INPUT", "{dims:?}");
    }

    mem.save_ledger_item();
    let url = fake_ollama(Some(3));
    let three = [
        ("MEM_EMBED_BACKEND", "ollama"),
        ("MEM_EMBED_URL", url.as_str()),
        ("MEM_EMBED_DIMS", "3"),
    ];
    let sync = mem.json(&three, &["embed", "sync", "--json"], "");
    assert_eq!(
        (&sync["model_id"], &sync["dims"], &sync["upserted"]),
        (&json!("nomic-embed-text"), &json!(3), &json!(1))
    );

    // A model whose vectors do not match the configured dimensions is a configuration error.
    let four = [
        ("MEM_EMBED_BACKEND", "ollama"),
        ("MEM_EMBED_URL", url.as_str()),
        ("MEM_EMBED_DIMS", "4"),
    ];
    let mismatch = mem.run(&four, &["embed", "rebuild", "--json"], "");
    assert_eq!(mismatch.status.code(), Some(2));
    let error = error_json(&mismatch);
    assert_eq!(error["code"], "ERR_INVALID_INPUT");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("MEM_EMBED_DIMS"),
        "{error}"
    );
}

#[test]
fn stalled_ollama_makes_sync_time_out_instead_of_hanging() {
    let mem = Mem::new();
    for timeout in ["0", "30s", ""] {
        let output = mem.run(
            &[
                ("MEM_EMBED_BACKEND", "hash"),
                ("MEM_EMBED_SYNC_TIMEOUT_MS", timeout),
            ],
            &["embed", "status", "--json"],
            "",
        );
        assert_eq!(output.status.code(), Some(2), "{timeout:?}");
        assert_eq!(error_json(&output)["code"], "ERR_INVALID_INPUT");
    }

    mem.save_ledger_item();
    let url = fake_ollama(None);
    let started = std::time::Instant::now();
    let sync = mem.run(
        &[
            ("MEM_EMBED_BACKEND", "ollama"),
            ("MEM_EMBED_URL", url.as_str()),
            ("MEM_EMBED_SYNC_TIMEOUT_MS", "300"),
        ],
        &["embed", "sync", "--json"],
        "",
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
    assert_eq!(sync.status.code(), Some(6));
    assert_eq!(error_json(&sync)["code"], "ERR_QUERY_TIMEOUT");
}

#[test]
fn mcp_reports_a_model_mismatch_on_stderr_only() {
    let mem = Mem::new();
    mem.save_ledger_item();
    mem.json(HASH, &["embed", "sync", "--json"], "");
    let call = json!({
        "jsonrpc":"2.0","id":1,"method":"tools/call",
        "params":{"name":"memory_search","arguments":{
            "query":"ledger reconciliation","scope":"repo:ledger"
        }}
    });
    let input = format!("{call}\n");
    let lexical = mem.run(&[], &["mcp"], &input);
    let mismatch = mem.run(
        &[
            ("MEM_EMBED_BACKEND", "hash"),
            ("MEM_EMBED_MODEL", "other-model"),
        ],
        &["mcp"],
        &input,
    );
    assert!(lexical.status.success() && mismatch.status.success());
    let strip_trace = |stdout: &[u8]| -> Value {
        let mut response: Value = serde_json::from_slice(stdout).unwrap();
        let content = &mut response["result"]["structuredContent"];
        content["trace_id"] = Value::Null;
        content.clone()
    };
    assert_eq!(strip_trace(&mismatch.stdout), strip_trace(&lexical.stdout));
    assert_eq!(
        String::from_utf8(mismatch.stderr).unwrap(),
        "warning: semantic recall degraded: configured embedding model or dimensions differ \
         from the vector index; run mem embed rebuild\n"
    );
    assert!(lexical.stderr.is_empty());
}

/// Run `mem forget <id> --yes --json [--purge]` in process with Human Approval scripted, under a
/// launch configuration read from `MEM_HOME` plus `settings`.
fn forget_in_process(
    mem: &Mem,
    settings: &[(&str, &str)],
    id: &Value,
    purge: bool,
    seed: u64,
) -> String {
    use clap::Parser;
    use cz_cli::{
        BufferedCliIo, Cli, CliOverrides, LaunchConfig, ScriptedTtyApproval, generate_challenge,
        run_cli_with_kernel,
    };
    use cz_testkit::{
        SimEntropy,
        kernel_fixtures::{START_MS, open_sim_kernel},
    };

    let home = mem.home.path().to_str().unwrap().to_owned();
    let launch = LaunchConfig::from_lookup(&CliOverrides::default(), None, None, |key| {
        if key == "MEM_HOME" {
            return Some(home.clone());
        }
        settings
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, value)| (*value).to_owned())
    })
    .unwrap();
    let kernel = open_sim_kernel(launch.kernel_config(None), START_MS, seed);
    let mut tty = ScriptedTtyApproval::interactive(generate_challenge(&SimEntropy::new(seed)));
    let mut io = BufferedCliIo::default();
    let mut args = vec![
        "mem",
        "forget",
        id.as_str().unwrap(),
        "--reason",
        "obsolete",
        "--yes",
        "--json",
    ];
    if purge {
        args.push("--purge");
    }
    let cli = Cli::try_parse_from(args).unwrap();
    assert_eq!(
        run_cli_with_kernel(&kernel, cli, &launch, &mut io.as_io(), &mut tty),
        0,
        "{} {}",
        io.stdout_str(),
        io.stderr_str()
    );
    let record: Value = serde_json::from_str(io.stdout_str().trim()).unwrap();
    assert_eq!(&record["target_id"], id);
    io.stderr_str().to_owned()
}

#[test]
fn forget_and_purge_delete_the_vector_without_a_sync() {
    let mem = Mem::new();
    let hidden = mem.save_ledger_item();
    let purged = mem.save_ledger_item();
    assert_eq!(
        mem.json(HASH, &["embed", "sync", "--json"], "")["upserted"],
        2
    );

    for (seed, id, purge, remaining) in [(61, &hidden, false, 1), (62, &purged, true, 0)] {
        let stderr = forget_in_process(&mem, HASH, id, purge, seed);
        assert_eq!(stderr, "");
        let status = mem.json(HASH, &["embed", "status", "--json"], "");
        assert_eq!(status["vector_count"], remaining, "{status}");
        assert_eq!(status["last_seq"], 2, "the watermark is untouched");
    }
    let sync = mem.json(HASH, &["embed", "sync", "--json"], "");
    assert_eq!(sync["deleted"], 0, "{sync}");
}

#[test]
fn forget_without_embeddings_or_an_index_creates_no_vector_file() {
    let mem = Mem::new();
    let off = mem.save_ledger_item();
    let absent = mem.save_ledger_item();
    assert_eq!(forget_in_process(&mem, &[], &off, false, 63), "");
    assert_eq!(forget_in_process(&mem, HASH, &absent, true, 64), "");
    assert_eq!(vector_files(mem.home.path()), Vec::<String>::new());
}

#[test]
fn failed_vector_deletion_warns_without_failing_the_forget() {
    let mem = Mem::new();
    let id = mem.save_ledger_item();
    let path = mem.home.path().join("vectors.db");
    std::fs::write(&path, b"corrupt vector index").unwrap();
    let stderr = forget_in_process(&mem, HASH, &id, false, 65);
    assert!(
        stderr.starts_with("warning: could not delete the forgotten record's vector: "),
        "{stderr}"
    );
    assert_eq!(stderr.lines().count(), 1);
    let args = ["search", "ledger reconciliation", "--json"];
    assert_eq!(mem.json(&[], &args, "")["hits"], json!([]));
}

#[test]
fn search_gate_and_prompt_submit_report_a_model_mismatch_on_stderr_only() {
    let mem = Mem::new();
    mem.save_ledger_item();
    mem.json(HASH, &["embed", "sync", "--json"], "");
    let mismatch = [
        ("MEM_EMBED_BACKEND", "hash"),
        ("MEM_EMBED_MODEL", "other-model"),
    ];
    let prompt = "ledger reconciliation quarterly";
    let rebuild = "configured embedding model or dimensions differ from the vector index; \
                   run mem embed rebuild";

    for args in [&["search", prompt][..], &["search", prompt, "--json"][..]] {
        let lexical = mem.run(&[], args, "");
        let degraded = mem.run(&mismatch, args, "");
        assert!(lexical.status.success() && degraded.status.success());
        if args.contains(&"--json") {
            let strip = |stdout: &[u8]| -> Value {
                let mut response: Value = serde_json::from_slice(stdout).unwrap();
                response["trace_id"] = Value::Null;
                response
            };
            assert_eq!(strip(&degraded.stdout), strip(&lexical.stdout));
        } else {
            assert_eq!(degraded.stdout, lexical.stdout);
        }
        assert_one_degradation_warning(&degraded, rebuild);
        assert!(lexical.stderr.is_empty());
    }

    let gate = mem.run(&mismatch, &["gate", "--json"], prompt);
    assert!(gate.status.success());
    let response: Value = serde_json::from_slice(&gate.stdout).unwrap();
    assert_eq!(response["gate_fired"], false);
    assert_one_degradation_warning(&gate, rebuild);

    let payload = json!({ "prompt": prompt, "turn_id": "mismatch-submit" });
    let hook = mem.run(
        &mismatch,
        &["hook", "user-prompt-submit"],
        &payload.to_string(),
    );
    assert!(hook.status.success());
    assert_one_degradation_warning(&hook, rebuild);
}
