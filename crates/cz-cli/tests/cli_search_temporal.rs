#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

//! `mem search --since/--until/--sort/--mmr` and query date hints (`SRC-07`, `CON-11`).

use clap::Parser;
use cz_cli::{
    BufferedCliIo, Cli, LaunchConfig, ScriptedTtyApproval, TtyApproval, run_cli_with_kernel,
};
use cz_core::{
    AuthorId, ChannelName, Clock, EnsureScopeRequest, EpochMs, IngestRequest, Kernel, ScopeId,
};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::{Value, json};
use tempfile::TempDir;

type SimKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;

const DAY: i64 = 86_400_000;
/// 2025-03-01T00:00:00Z.
const MAR_1: i64 = 1_740_787_200_000;
const APR_1: i64 = MAR_1 + 31 * DAY;

struct Fixture {
    _dir: TempDir,
    launch: LaunchConfig,
    kernel: SimKernel,
}

fn fixture() -> Fixture {
    let dir = TempDir::new().unwrap();
    let launch = LaunchConfig::for_test(dir.path().join("mem_home"), dir.path().join("store.db"));
    let kernel = Kernel::open(
        launch.kernel_config(None),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::new(11),
    )
    .unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: ScopeId::parse("repo:time").unwrap(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    Fixture {
        _dir: dir,
        launch,
        kernel,
    }
}

fn event(f: &Fixture, event_time: i64, title: &str) -> String {
    f.kernel.clock().advance_ms(2);
    f.kernel
        .ingest(vec![IngestRequest {
            scope: ScopeId::parse("repo:time").unwrap(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(event_time),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: String::new(),
            title: title.to_owned(),
            body: "rollout".to_owned(),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap()[0]
        .event_id
        .clone()
        .unwrap()
        .as_str()
        .to_owned()
}

fn run(f: &Fixture, extra: &[&str]) -> (u8, Value, String) {
    let mut args = vec!["mem", "--json", "search"];
    args.extend_from_slice(extra);
    args.extend(["--scope", "repo:time"]);
    let cli = Cli::try_parse_from(args).unwrap();
    let mut io = BufferedCliIo::with_stdin("");
    let mut tty = ScriptedTtyApproval::Unattended;
    let tty: &mut dyn TtyApproval = &mut tty;
    let code = run_cli_with_kernel(&f.kernel, cli, &f.launch, &mut io.as_io(), tty);
    let stdout = io.stdout_str();
    let json = serde_json::from_str(stdout.trim()).unwrap_or(Value::Null);
    (code, json, io.stderr_str().to_string())
}

fn ids(body: &Value) -> Vec<String> {
    body["hits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["id"].as_str().unwrap().to_owned())
        .collect()
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

#[test]
fn since_until_accept_epoch_ms_and_filter_inclusively() {
    let f = fixture();
    let a = event(&f, MAR_1 + 1_000, "deploy one");
    let b = event(&f, MAR_1 + 2_000, "deploy two");
    let c = event(&f, MAR_1 + 3_000, "deploy three");
    let since = (MAR_1 + 2_000).to_string();
    let until = (MAR_1 + 3_000).to_string();
    let (code, body, err) = run(&f, &["deploy", "--since", &since, "--until", &until]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(sorted(ids(&body)), sorted(vec![b.clone(), c.clone()]));
    let (_, body, _) = run(&f, &["deploy", "--until", &since]);
    assert_eq!(sorted(ids(&body)), sorted(vec![a, b]));
}

#[test]
fn since_until_accept_iso_dates_as_start_and_end_of_day() {
    let f = fixture();
    let last_ms_of_march = event(&f, APR_1 - 1, "deploy last millisecond");
    let first_ms_of_april = event(&f, APR_1, "deploy first millisecond");
    let before = event(&f, MAR_1 - 1, "deploy before march");
    let first_day = event(&f, MAR_1, "deploy start of march");
    let (code, body, err) = run(
        &f,
        &["deploy", "--since", "2025-03-01", "--until", "2025-03-31"],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        sorted(ids(&body)),
        sorted(vec![last_ms_of_march.clone(), first_day.clone()])
    );
    // A bare `--since` day starts at 00:00:00.000; a bare `--until` day ends at 23:59:59.999.
    let (_, body, _) = run(&f, &["deploy", "--since", "2025-04-01"]);
    assert_eq!(ids(&body), vec![first_ms_of_april.clone()]);
    let (_, body, _) = run(&f, &["deploy", "--until", "2025-02-28"]);
    assert_eq!(ids(&body), vec![before]);
    // Month granularity too.
    let (_, body, _) = run(&f, &["deploy", "--since", "2025-03", "--until", "2025-03"]);
    assert_eq!(
        sorted(ids(&body)),
        sorted(vec![last_ms_of_march, first_day])
    );
}

#[test]
fn since_accepts_a_duration_relative_to_the_kernel_clock() {
    let f = fixture();
    let now = f.kernel.clock().now_ms().0;
    let old = event(&f, now - 10 * DAY, "deploy old");
    let recent = event(&f, now - 2 * DAY, "deploy recent");
    let (code, body, err) = run(&f, &["deploy", "--since", "7d"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(ids(&body), vec![recent.clone()]);
    let (_, body, _) = run(&f, &["deploy", "--until", "7d"]);
    assert_eq!(ids(&body), vec![old]);
}

#[test]
fn sort_chronological_orders_by_time_and_mmr_flags_parse() {
    let f = fixture();
    let late = event(&f, MAR_1 + 9_000, "deploy deploy deploy");
    let early = event(&f, MAR_1 + 1_000, "deploy once");
    let mid = event(&f, MAR_1 + 5_000, "deploy twice deploy");
    let (_, relevance, _) = run(&f, &["deploy", "--sort", "relevance"]);
    assert_eq!(ids(&relevance)[0], late);
    let (code, body, err) = run(&f, &["deploy", "--sort", "chronological"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(ids(&body), vec![early.clone(), mid.clone(), late.clone()]);
    for mode in ["auto", "on", "off"] {
        let (code, body, err) = run(&f, &["deploy", "--mmr", mode]);
        assert_eq!(code, 0, "{mode}: {err}");
        assert_eq!(ids(&body).len(), 3, "{mode}");
    }
}

#[test]
fn query_date_hint_applies_only_without_explicit_bounds() {
    let f = fixture();
    let in_march = event(&f, MAR_1 + 4 * DAY, "deploy march");
    let ancient = event(&f, MAR_1 - 40 * DAY, "deploy ancient");
    let (_, body, _) = run(&f, &["deploy in March 2025"]);
    assert_eq!(ids(&body), vec![in_march]);
    let until = (MAR_1 - DAY).to_string();
    let (_, body, _) = run(&f, &["deploy in March 2025", "--until", &until]);
    assert_eq!(ids(&body), vec![ancient]);
}

#[test]
fn bad_time_arguments_exit_2_and_bad_enums_are_rejected_by_clap() {
    let f = fixture();
    event(&f, MAR_1, "deploy");
    for args in [
        vec!["deploy", "--since", "garbage"],
        vec!["deploy", "--until", "2025-02-30"],
        vec!["deploy", "--since=-5"],
        vec!["deploy", "--since", "2025-03-10", "--until", "2025-03-01"],
    ] {
        let (code, _, err) = run(&f, &args);
        assert_eq!(code, 2, "{args:?}: {err}");
    }
    for args in [
        vec!["mem", "search", "x", "--sort", "newest"],
        vec!["mem", "search", "x", "--mmr", "maybe"],
    ] {
        assert!(Cli::try_parse_from(args).is_err());
    }
}
