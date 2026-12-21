//! Differential tests: the `fts5vocab` implementation against the incumbent per-phrase
//! `highlight()` implementation (kept here verbatim as the oracle), plus large-scope latency.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use rusqlite::types::Value;
use rusqlite::{Connection, params, params_from_iter};
use serde_json::json;
use tempfile::TempDir;

use super::*;
use crate::os_adapters::{OsClock, OsEntropy, OsWorkspaceFs};
use crate::types::{
    AuthorId, ChannelName, EnsureScopeRequest, HumanApproval, IngestRequest, KernelConfig,
    RequestContext, SaveItemRequest, ScopeChainRequest, ScopeId, ScoringProfile,
};
use crate::{Clock, Kernel};

type OsKernel = Kernel<OsClock, OsWorkspaceFs, OsEntropy>;

const HIGHLIGHT_MARK: char = '\u{1}';

// ---------------------------------------------------------------------------------------------
// Oracle: the pre-M4a implementation, per-phrase `highlight()` over full columns.
// ---------------------------------------------------------------------------------------------

fn reference_all_matches_sql(table: FtsTable) -> TrustedSql {
    match table {
        FtsTable::Items => TrustedSql(
            "SELECT i.id, i.scope_id, i.scope_depth, i.trust_tier, i.root_id, i.kind,
                    i.pinned, i.tags, i.title, i.body, i.source_ids, i.updated_at
             FROM items_fts f
             JOIN scoped_items i ON i.id = f.id
             WHERE items_fts MATCH ?1
               AND (?2 IS NULL OR i.kind = ?2)
               AND (?3 = 0 OR i.pinned = 0)",
        ),
        FtsTable::Events => TrustedSql(
            "SELECT e.id, e.scope_id, e.scope_depth, e.trust_tier, e.root_id, e.kind,
                    e.entities, e.title, e.body, e.event_time, e.raw
             FROM events_fts f
             JOIN scoped_events e ON e.id = f.id
             WHERE events_fts MATCH ?1
               AND (?2 IS NULL OR e.kind = ?2)
               AND (?3 IS NULL OR e.session_id IS NULL OR e.session_id != ?3)",
        ),
    }
}

fn reference_tf_sql(table: FtsTable) -> TrustedSql {
    match table {
        FtsTable::Items => TrustedSql(
            "SELECT i.id,
                    highlight(items_fts, 1, char(1), ''),
                    highlight(items_fts, 2, char(1), ''),
                    highlight(items_fts, 3, char(1), '')
             FROM items_fts f JOIN scoped_items i ON i.id = f.id
             WHERE items_fts MATCH ?1",
        ),
        FtsTable::Events => TrustedSql(
            "SELECT e.id,
                    highlight(events_fts, 1, char(1), ''),
                    highlight(events_fts, 2, char(1), ''),
                    highlight(events_fts, 3, char(1), ''),
                    highlight(events_fts, 4, char(1), '')
             FROM events_fts f JOIN scoped_events e ON e.id = f.id
             WHERE events_fts MATCH ?1",
        ),
    }
}

fn count_marks(text: &str) -> usize {
    text.chars().filter(|&c| c == HIGHLIGHT_MARK).count()
}

/// `(id, raw_bm25)` of the incumbent's top-40, in rank order.
fn reference_candidates(
    handle: &SandboxedReadHandle,
    table: FtsTable,
    fts_match: &FtsMatch,
    filter: Value,
) -> Vec<(String, f64)> {
    let mut rows: Vec<RawCandidate> = Vec::new();
    let mut columns: Vec<Vec<String>> = Vec::new();
    {
        let mut stmt = handle
            .prepare_trusted(reference_all_matches_sql(table))
            .unwrap();
        let binds = [Value::Text(fts_match.expr.clone()), Value::Null, filter];
        let mut fetched = stmt.query(params_from_iter(binds)).unwrap();
        while let Some(r) = fetched.next().unwrap() {
            let raw = match table {
                FtsTable::Items => map_item_row(r, false).unwrap(),
                FtsTable::Events => map_event_row(r, false).unwrap(),
            };
            let mut cols = vec![
                raw.entity_field.clone(),
                raw.title.clone(),
                raw.body.clone(),
            ];
            if matches!(table, FtsTable::Events) {
                cols.push(r.get::<_, Option<String>>(10).unwrap().unwrap_or_default());
            }
            columns.push(cols);
            rows.push(raw);
        }
    }
    if rows.is_empty() {
        return Vec::new();
    }
    let weights = table.weights();
    let row_index: BTreeMap<String, usize> = rows
        .iter()
        .enumerate()
        .map(|(i, row)| (row.id.clone(), i))
        .collect();
    let doc_len: Vec<f64> = columns
        .iter()
        .map(|cols| cols.iter().map(|c| unicode61_token_count(c)).sum::<usize>() as f64)
        .collect();
    let total_len: f64 = doc_len.iter().sum();
    let avgdl = if total_len > 0.0 {
        total_len / rows.len() as f64
    } else {
        1.0
    };
    let n_local = fts_match.total_rows as f64;
    let mut magnitude = vec![0.0_f64; rows.len()];
    let mut tf_stmt = handle.prepare_trusted(reference_tf_sql(table)).unwrap();
    for phrase in &fts_match.phrases {
        let mut df = 0_i64;
        let mut freq = vec![0.0_f64; rows.len()];
        let mut fetched_rows = tf_stmt.query(params![phrase]).unwrap();
        while let Some(r) = fetched_rows.next().unwrap() {
            df += 1;
            let id: String = r.get(0).unwrap();
            let Some(&i) = row_index.get(&id) else {
                continue;
            };
            let mut weighted = 0.0_f64;
            for (col, weight) in weights.iter().enumerate() {
                let highlighted: Option<String> = r.get(col + 1).unwrap();
                let marks = highlighted.as_deref().map_or(0, count_marks);
                let instances = marks.saturating_sub(count_marks(&columns[i][col]));
                weighted += weight * instances as f64;
            }
            freq[i] = weighted;
        }
        if df == 0 {
            continue;
        }
        let df = df as f64;
        let idf = ((n_local - df + 0.5) / (df + 0.5) + 1.0).ln();
        for (i, f) in freq.into_iter().enumerate() {
            if f > 0.0 {
                let norm = 1.0 - BM25_B + BM25_B * doc_len[i] / avgdl;
                magnitude[i] += idf * (f * (BM25_K1 + 1.0)) / (f + BM25_K1 * norm);
            }
        }
    }
    for (row, mag) in rows.iter_mut().zip(magnitude) {
        row.raw_bm25 = -mag;
    }
    rows.sort_by(|a, b| {
        a.raw_bm25
            .total_cmp(&b.raw_bm25)
            .then_with(|| a.id.cmp(&b.id))
    });
    rows.truncate(FTS_CANDIDATE_LIMIT_USIZE);
    rows.into_iter().map(|r| (r.id, r.raw_bm25)).collect()
}

// ---------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------

struct Store {
    _dir: TempDir,
    kernel: OsKernel,
    ctx: RequestContext,
}

fn author() -> AuthorId {
    AuthorId::parse("alice:human").unwrap()
}

fn store() -> Store {
    let dir = TempDir::new().unwrap();
    let kernel = Kernel::open(
        KernelConfig::for_db(dir.path().join("store.db")),
        OsClock::new(),
        OsWorkspaceFs,
        OsEntropy,
    )
    .unwrap();
    for scope in ["ws:main", "ws:sibling"] {
        kernel
            .ensure_scope(EnsureScopeRequest {
                id: ScopeId::parse(scope).unwrap(),
                parent_id: None,
                ephemeral: false,
                protected: false,
            })
            .unwrap();
    }
    let ctx = RequestContext::new(
        None,
        author(),
        ChannelName::parse("cli").unwrap(),
        ScopeChainRequest::single(ScopeId::parse("ws:main").unwrap()),
        None,
    );
    Store {
        _dir: dir,
        kernel,
        ctx,
    }
}

type EventRow<'a> = (&'a str, &'a str, &'a str, &'a str);

fn ingest(s: &Store, scope: &str, rows: &[EventRow<'_>]) {
    let now = s.kernel.clock().now_ms();
    let reqs: Vec<IngestRequest> = rows
        .iter()
        .map(|(entities, title, body, raw)| IngestRequest {
            scope: ScopeId::parse(scope).unwrap(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: now,
            author: author(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: (*entities).to_owned(),
            title: (*title).to_owned(),
            body: (*body).to_owned(),
            raw: (*raw).to_owned(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        })
        .collect();
    for chunk in reqs.chunks(500) {
        s.kernel.ingest(chunk.to_vec()).unwrap();
    }
}

fn save_item(s: &Store, scope: &str, tags: &str, title: &str, body: &str) {
    let ctx = RequestContext::new(
        None,
        author(),
        ChannelName::parse("cli").unwrap(),
        ScopeChainRequest::single(ScopeId::parse(scope).unwrap()),
        None,
    );
    s.kernel
        .save_item(SaveItemRequest {
            ctx,
            scope: ScopeId::parse(scope).unwrap(),
            kind: "decision".to_owned(),
            title: title.to_owned(),
            body: body.to_owned(),
            tags: tags.to_owned(),
            pinned: false,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta: json!({}),
            approval: Some(HumanApproval::from_explicit_human(author(), "test").unwrap()),
            valid_from: None,
            valid_to: None,
        })
        .unwrap();
}

fn handle(s: &Store) -> SandboxedReadHandle {
    s.kernel
        .open_search_handle(
            &ScopeChainRequest::single(ScopeId::parse("ws:main").unwrap()),
            s.ctx.binding(),
            s.kernel.current_truth(),
        )
        .unwrap()
        .0
}

fn total_rows(h: &SandboxedReadHandle, table: FtsTable) -> i64 {
    let sql = match table {
        FtsTable::Items => "SELECT COUNT(*) FROM scoped_items",
        FtsTable::Events => "SELECT COUNT(*) FROM scoped_events",
    };
    h.prepare_trusted(TrustedSql(sql))
        .unwrap()
        .query_row([], |r| r.get(0))
        .unwrap()
}

fn fts_match(h: &SandboxedReadHandle, table: FtsTable, phrases: &[&str]) -> FtsMatch {
    let phrases: Vec<String> = phrases.iter().map(|p| (*p).to_owned()).collect();
    FtsMatch {
        expr: phrases.join(" OR "),
        phrases,
        total_rows: total_rows(h, table),
    }
}

fn filter_for(table: FtsTable) -> Value {
    match table {
        FtsTable::Items => Value::Integer(0),
        FtsTable::Events => Value::Null,
    }
}

fn new_candidates(h: &SandboxedReadHandle, table: FtsTable, m: &FtsMatch) -> Vec<(String, f64)> {
    let profile = ScoringProfile::default();
    let opts = RetrieveOptions {
        query: "",
        kind: None,
        include_events: true,
        include_items: true,
        compact: false,
        exclude_session_id: None,
        exclude_pinned_items: false,
        scoring: &profile,
        external_candidates: &[],
        since: None,
        until: None,
        expand_links: false,
        lexical_exact_floor: true,
    };
    scope_local_candidates(h, table, m, &opts, filter_for(table))
        .unwrap()
        .into_iter()
        .map(|r| (r.id, r.raw_bm25))
        .collect()
}

fn assert_bit_identical(h: &SandboxedReadHandle, table: FtsTable, phrases: &[&str], label: &str) {
    let m = fts_match(h, table, phrases);
    let expected = reference_candidates(h, table, &m, filter_for(table));
    let actual = new_candidates(h, table, &m);
    let bits = |v: &[(String, f64)]| -> Vec<(String, u64)> {
        v.iter().map(|(id, s)| (id.clone(), s.to_bits())).collect()
    };
    assert_eq!(bits(&actual), bits(&expected), "{label}: {phrases:?}");
}

fn all_single_and_combined(
    h: &SandboxedReadHandle,
    table: FtsTable,
    phrases: &[&str],
    label: &str,
) {
    for p in phrases {
        assert_bit_identical(h, table, &[p], label);
    }
    assert_bit_identical(h, table, phrases, label);
}

// ---------------------------------------------------------------------------------------------
// Differential tests
// ---------------------------------------------------------------------------------------------

const EVENT_PHRASES: &[&str] = &[
    "\"running\"",
    "\"tests\"",
    "\"cafe\"",
    "\"café\"",
    "\"naïve\"",
    "\"ΑΘΗΝΑ\"",
    "\"foo bar\"",
    "\"foo bar foo\"",
    "\"a a\"",
    "\"a\"",
    "\"zebra\"",
    "\"auth service\"",
    "\"x\"\"y\"",
];

#[test]
fn matches_highlight_reference_bit_for_bit_on_curated_events() {
    let s = store();
    let a = "a a a a";
    let foo = "foo bar foo bar foo";
    let ctrl = "run\u{1}ning \u{1} tests \u{1}\u{1} auth service";
    ingest(
        &s,
        "ws:main",
        &[
            (
                "Running",
                "Run the tests",
                "tests were running, runs ran",
                "",
            ),
            ("", "Café Auth", "naïve CAFE cafe café Cafés", "raw cafe"),
            ("ΑΘΗΝΑ", "athens", "ΑΘΗΝΑ αθηνα", "ΑΘΗΝΑ"),
            ("", "overlap", a, a),
            ("", "overlap two", foo, "foo bar"),
            ("", "ctrl chars", ctrl, ctrl),
            (
                "auth",
                "auth service",
                "the auth service restarted; auth service ok",
                "",
            ),
            ("", "empty body", "", ""),
            ("x y", "x y", "x\"y quoted", "a a"),
            ("", "tests everywhere", "tests tests tests tests", "tests"),
        ],
    );
    // Sibling-Scope rows with the same vocabulary must stay invisible to both implementations.
    ingest(
        &s,
        "ws:sibling",
        &[
            (
                "",
                "running tests",
                "foo bar foo bar foo a a a a",
                "cafe café",
            ),
            ("", "zebra", "zebra zebra", "zebra"),
        ],
    );
    let h = handle(&s);
    all_single_and_combined(&h, FtsTable::Events, EVENT_PHRASES, "curated events");
}

#[test]
fn matches_highlight_reference_bit_for_bit_on_curated_items() {
    let s = store();
    for (tags, title, body) in [
        (
            "auth, running",
            "Running the tests",
            "tests ran; foo bar foo bar foo",
        ),
        ("café", "Naïve cafe", "a a a a"),
        ("", "Athens ΑΘΗΝΑ", "αθηνα\u{1}ΑΘΗΝΑ"),
        ("foo bar", "foo bar foo", "foo bar foo bar foo bar"),
        ("auth service", "auth service", "x\"y"),
    ] {
        save_item(&s, "ws:main", tags, title, body);
    }
    save_item(
        &s,
        "ws:sibling",
        "running",
        "tests foo bar a a",
        "café zebra",
    );
    let h = handle(&s);
    all_single_and_combined(&h, FtsTable::Items, EVENT_PHRASES, "curated items");
}

#[test]
fn sibling_scope_rows_never_change_candidates() {
    let s = store();
    ingest(
        &s,
        "ws:main",
        &[
            ("", "deploy checks", "deploy deploy foo bar", "raw"),
            ("", "deploy", "foo bar foo bar foo", ""),
            ("", "other", "unrelated", ""),
        ],
    );
    let phrases = ["\"deploy\"", "\"foo bar\"", "\"foo bar foo\""];
    let before = {
        let h = handle(&s);
        let m = fts_match(&h, FtsTable::Events, &phrases);
        new_candidates(&h, FtsTable::Events, &m)
    };
    let sibling: Vec<EventRow<'_>> = (0..200)
        .map(|_| ("", "deploy deploy", "deploy foo bar foo bar foo", "deploy"))
        .collect();
    ingest(&s, "ws:sibling", &sibling);
    let after = {
        let h = handle(&s);
        let m = fts_match(&h, FtsTable::Events, &phrases);
        new_candidates(&h, FtsTable::Events, &m)
    };
    let bits = |v: &[(String, f64)]| -> Vec<(String, u64)> {
        v.iter().map(|(i, s)| (i.clone(), s.to_bits())).collect()
    };
    assert!(!before.is_empty());
    assert_eq!(bits(&after), bits(&before));
}

/// Tiny deterministic generator (xorshift) so the corpus is reproducible.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }

    fn text(&mut self, alphabet: &[&str], max_words: usize) -> String {
        let n = self.below(max_words + 1);
        (0..n)
            .map(|_| alphabet[self.below(alphabet.len())])
            .collect::<Vec<_>>()
            .join(" ")
    }
}

const ALPHABET: &[&str] = &["a", "b", "foo", "bar", "run", "running", "runs", "tests"];

#[test]
fn random_corpora_match_highlight_reference_bit_for_bit() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for trial in 0..12 {
        let s = store();
        let rows: Vec<(String, String, String, String)> = (0..24)
            .map(|_| {
                (
                    rng.text(ALPHABET, 3),
                    rng.text(ALPHABET, 5),
                    rng.text(ALPHABET, 14),
                    rng.text(ALPHABET, 8),
                )
            })
            .collect();
        let borrowed: Vec<EventRow<'_>> = rows
            .iter()
            .map(|(e, t, b, r)| (e.as_str(), t.as_str(), b.as_str(), r.as_str()))
            .collect();
        ingest(&s, "ws:main", &borrowed);
        for (_, t, b, _) in &rows {
            save_item(&s, "ws:main", "foo", &format!("t {t}"), b);
        }
        let h = handle(&s);
        for _ in 0..6 {
            let n_phrases = 1 + rng.below(4);
            let quoted: Vec<String> = (0..n_phrases)
                .map(|_| {
                    let k = 1 + rng.below(3);
                    let words: Vec<&str> = (0..k)
                        .map(|_| ALPHABET[rng.below(ALPHABET.len())])
                        .collect();
                    format!("\"{}\"", words.join(" "))
                })
                .collect();
            let refs: Vec<&str> = quoted.iter().map(String::as_str).collect();
            assert_bit_identical(
                &h,
                FtsTable::Events,
                &refs,
                &format!("events trial {trial}"),
            );
            assert_bit_identical(&h, FtsTable::Items, &refs, &format!("items trial {trial}"));
        }
    }
}

/// `count_phrase_spans` over real `fts5vocab` offsets equals the `highlight()` mark count, for
/// self-overlapping and adjacent instances.
#[test]
fn phrase_span_counting_matches_highlight_marks() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE VIRTUAL TABLE d USING fts5(t, tokenize='porter unicode61');
         CREATE VIRTUAL TABLE v USING fts5vocab(d, 'instance');",
    )
    .unwrap();
    let mut rng = Rng(0xDEAD_BEEF_CAFE_F00D);
    let alphabet = ["a", "b", "c"];
    let docs: Vec<String> = (0..60)
        .map(|_| {
            let n = 1 + rng.below(16);
            (0..n)
                .map(|_| alphabet[rng.below(alphabet.len())])
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect();
    for (i, doc) in docs.iter().enumerate() {
        conn.execute(
            "INSERT INTO d(rowid, t) VALUES (?1, ?2)",
            params![i64::try_from(i).unwrap(), doc],
        )
        .unwrap();
    }
    let stems_of = |phrase: &[&str]| -> Vec<Vec<(i64, usize, i64)>> {
        phrase
            .iter()
            .map(|term| {
                let mut stmt = conn
                    .prepare("SELECT doc, \"offset\" FROM v WHERE term = ?1")
                    .unwrap();
                let mut rows: Vec<(i64, usize, i64)> = stmt
                    .query_map(params![term], |r| Ok((r.get(0)?, 0, r.get(1)?)))
                    .unwrap()
                    .map(Result::unwrap)
                    .collect();
                rows.sort_unstable();
                rows
            })
            .collect()
    };
    let mut checked = 0;
    for _ in 0..150 {
        let k = 1 + rng.below(4);
        let phrase: Vec<&str> = (0..k)
            .map(|_| alphabet[rng.below(alphabet.len())])
            .collect();
        let spans: BTreeMap<i64, u64> = count_phrase_spans(&stems_of(&phrase))
            .into_iter()
            .map(|(doc, _, n)| (doc, n))
            .collect();
        let query = format!("\"{}\"", phrase.join(" "));
        let mut stmt = conn
            .prepare("SELECT rowid, highlight(d, 0, char(1), '') FROM d WHERE d MATCH ?1")
            .unwrap();
        let expected: BTreeMap<i64, u64> = stmt
            .query_map(params![query], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
            })
            .unwrap()
            .map(Result::unwrap)
            .map(|(doc, h)| (doc, u64::try_from(count_marks(&h)).unwrap()))
            .collect();
        assert_eq!(spans, expected, "phrase {query}");
        checked += expected.len();
    }
    assert!(checked > 100, "fuzz must exercise real matches");
}

#[test]
fn phrase_stems_use_sqlite_porter_unicode61_and_unquote_phrases() {
    let phrases = vec![
        "\"running tests\"".to_owned(),
        "\"Café\"".to_owned(),
        "\"x\"\"y\"".to_owned(),
        "\"\"".to_owned(),
    ];
    let stems = phrase_stems(&phrases).unwrap();
    assert_eq!(
        stems[0],
        PhraseStems::Utf8(vec!["run".to_owned(), "test".to_owned()])
    );
    assert_eq!(stems[1], PhraseStems::Utf8(vec!["cafe".to_owned()]));
    assert_eq!(
        stems[2],
        PhraseStems::Utf8(vec!["x".to_owned(), "y".to_owned()])
    );
    assert_eq!(stems[3], PhraseStems::Utf8(Vec::new()));
    assert!(phrase_stems(&[]).unwrap().is_empty());
}

#[test]
fn handles_without_search_vocab_fail_closed() {
    let s = store();
    let (plain, _) = s
        .kernel
        .open_read_handle(
            &ScopeChainRequest::single(ScopeId::parse("ws:main").unwrap()),
            s.ctx.binding(),
        )
        .unwrap();
    let err = plain
        .prepare_vocab(VocabTable::Events, FtsTable::Events.stem_counts_sql())
        .err()
        .unwrap();
    assert!(matches!(err, KernelError::InvariantViolation(_)), "{err:?}");
    // `query_sql` / `reads` / `slice` handles never see vocab tables in their TEMP schema.
    let temp_vocab: i64 = plain
        .prepare_trusted(TrustedSql(
            "SELECT COUNT(*) FROM sqlite_temp_master WHERE name LIKE '_cz_fv_%'",
        ))
        .unwrap()
        .query_row([], |r| r.get(0))
        .unwrap();
    assert_eq!(temp_vocab, 0);
    let with_vocab = handle(&s);
    let temp_vocab: i64 = with_vocab
        .prepare_trusted(TrustedSql(
            "SELECT COUNT(*) FROM sqlite_temp_master WHERE name LIKE '_cz_fv_%'",
        ))
        .unwrap()
        .query_row([], |r| r.get(0))
        .unwrap();
    assert_eq!(temp_vocab, 2);
}

// ---------------------------------------------------------------------------------------------
// Large single-scope latency (`SRC-06`, `RT-43b`)
// ---------------------------------------------------------------------------------------------

/// `events` Events in one Scope (the MemoryBench ATM-Bench shape) plus a sibling Scope: the
/// `fts5vocab` path returns the bit-identical top 40 as the `highlight()` oracle (`RT-43b`).
fn large_single_scope_is_bit_identical(events: usize) {
    let s = store();
    let rows: Vec<(String, String, String)> = (0..events)
        .map(|i| {
            (
                format!("deploy{}", i % 7),
                format!("ledger entry {i} rollout {}", i % 13),
                format!(
                    "ledger rollout notes for entry {i}: the quick brown fox jumps over the lazy \
                     dog while services deploy and ledger totals reconcile across region {}",
                    i % 29
                ),
            )
        })
        .collect();
    let borrowed: Vec<EventRow<'_>> = rows
        .iter()
        .map(|(e, t, b)| (e.as_str(), t.as_str(), b.as_str(), ""))
        .collect();
    ingest(&s, "ws:main", &borrowed);
    ingest(&s, "ws:sibling", &borrowed[..events.min(2_000)]);

    let h = handle(&s);
    let phrases = ["\"ledger\"", "\"rollout\"", "\"deploy\"", "\"reconcile\""];
    let m = fts_match(&h, FtsTable::Events, &phrases);
    assert_eq!(m.total_rows, i64::try_from(events).unwrap());

    let expected = reference_candidates(&h, FtsTable::Events, &m, filter_for(FtsTable::Events));
    let actual = new_candidates(&h, FtsTable::Events, &m);
    let bits = |v: &[(String, f64)]| -> Vec<(String, u64)> {
        v.iter().map(|(i, s)| (i.clone(), s.to_bits())).collect()
    };
    assert_eq!(expected.len(), FTS_CANDIDATE_LIMIT_USIZE);
    assert_eq!(bits(&actual), bits(&expected));
}

#[test]
fn multi_thousand_row_scope_is_bit_identical_with_sibling_scope_present() {
    large_single_scope_is_bit_identical(3_000);
}

/// Skipped by `make check-fast` (`slow_`).
#[test]
fn slow_large_single_scope_12_5k_is_bit_identical() {
    large_single_scope_is_bit_identical(12_500);
}

#[test]
fn read_snapshot_pins_item_timestamp_across_concurrent_wal_write() {
    let s = store();
    save_item(
        &s,
        "ws:main",
        "snapshot",
        "snapshot sentinel",
        "consistent wal window test",
    );
    let db_path = s._dir.path().join("store.db");
    let writer = Connection::open(&db_path).unwrap();
    let item_id: String = writer
        .query_row("SELECT id FROM items LIMIT 1", [], |r| r.get(0))
        .unwrap();
    writer
        .execute(
            "UPDATE items SET updated_at = 100 WHERE id = ?1",
            params![&item_id],
        )
        .unwrap();

    let h = handle(&s);
    let m = fts_match(&h, FtsTable::Items, &["\"sentinel\""]);
    let profile = ScoringProfile::default();
    let opts = RetrieveOptions {
        query: "sentinel",
        kind: None,
        include_events: false,
        include_items: true,
        compact: false,
        exclude_session_id: None,
        exclude_pinned_items: false,
        scoring: &profile,
        external_candidates: &[],
        since: Some(crate::types::EpochMs(50)),
        until: Some(crate::types::EpochMs(150)),
        expand_links: false,
        lexical_exact_floor: true,
    };

    let (matched_id, materialized_ts) = h
        .read_snapshot(|| {
            let matched = matched_rows(
                &h,
                FtsTable::Items,
                &m,
                &opts,
                Value::Null,
                Value::Integer(0),
            )?;
            assert_eq!(matched.len(), 1);
            // Concurrent writer moves `updated_at` outside `until = 150` mid-search.
            writer
                .execute(
                    "UPDATE items SET updated_at = 500 WHERE id = ?1",
                    params![&item_id],
                )
                .unwrap();
            let mut stmt = h.prepare_trusted(FtsTable::Items.row_sql())?;
            let raw = stmt
                .query_row(params![&matched[0].id], |r| map_item_row(r, false))
                .unwrap();
            Ok((matched[0].id.clone(), raw.timestamp_ms))
        })
        .unwrap();

    assert_eq!(matched_id, item_id);
    assert_eq!(
        materialized_ts, 100,
        "read_snapshot must materialize the pre-write timestamp inside the temporal window"
    );

    // Outside the snapshot, the concurrent write is visible.
    let mut stmt = h.prepare_trusted(FtsTable::Items.row_sql()).unwrap();
    let post_ts = stmt
        .query_row(params![&item_id], |r| map_item_row(r, false))
        .unwrap()
        .timestamp_ms;
    assert_eq!(post_ts, 500);
}
