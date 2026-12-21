//! `STO-01`, made executable: every forward migration is "verified against both fresh and
//! populated prior-version stores" and "advances `user_version` in the same transaction".
//!
//! Oracle: a fresh store opened by `Kernel::open` at the current schema version. A migrated store
//! must be indistinguishable from it (same objects, same normalized DDL), must keep every row it
//! started with, and must be served by the kernel afterwards.
//!
//! Fixture provenance: `fixtures/schema_v2.sql` is byte-identical to
//! `git show 74dbd31:crates/dk-core/src/schema.sql` (sha256 `33d2807a…5bbd`), the DDL that fresh
//! stores were initialized with while `CURRENT_SCHEMA_VERSION = 2`. No v1 DDL was ever committed;
//! the v1 store here is the v2 DDL minus `session_turns`, which is exactly what migration `1 → 2`
//! adds.
//! `fixtures/schema_v3.sql` is the fresh v3 DDL at commit `e6791f9`.
//!
//! When a new migration lands (e.g. `3 → 4` in `M3`), add the previous version's DDL as a
//! fixture and extend `PRIOR_VERSIONS`; the fresh-store oracle updates itself.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::path::Path;

use cz_core::{
    AuthorId, ChangeLogEntry, ChangeOp, ChangeTargetKind, ChannelName, EpochMs, KernelConfig,
    KernelError, ScopeChainRequest, ScopeId, SearchRequest,
};
use cz_testkit::kernel_fixtures::{chain, ctx, open_sim_kernel};
use rusqlite::Connection;
use rusqlite::types::Value;
use tempfile::TempDir;

const SCHEMA_V2: &str = include_str!("fixtures/schema_v2.sql");
const SCHEMA_V3: &str = include_str!("fixtures/schema_v3.sql");

const SCOPE: &str = "repo:migration";
const EVENT_ID: &str = "ev_01JF0000000000000000000001";
const ITEM_ID: &str = "it_01JF0000000000000000000002";

/// A `session_turns` row in a prior-version store:
/// `(session_id, turn_id, trace_ids_json, cursor_json, finalized, updated_at)`.
type PriorTurn = (
    &'static str,
    &'static str,
    &'static str,
    Option<&'static str>,
    i64,
    i64,
);

/// A migrated `session_turns` row: the prior columns plus `created_at` before `updated_at`.
type MigratedTurn = (String, String, String, Option<String>, i64, i64, i64);

const TURNS: &[PriorTurn] = &[
    (
        "sess_a",
        "turn_1",
        r#"["tr_01JF0000000000000000000003"]"#,
        Some(r#"{"path":"/t/a.jsonl","offset":42}"#),
        1,
        2_000,
    ),
    ("sess_b", "turn_9", "[]", None, 0, 3_000),
];

fn schema_v1() -> &'static str {
    let cut = SCHEMA_V2
        .find("-- Sidecar 5")
        .expect("v2 fixture ends with the session_turns sidecar");
    let tail = &SCHEMA_V2[cut..];
    // Guard the derivation: the only objects removed are session_turns and its index.
    assert_eq!(
        tail.matches("CREATE ").count(),
        2,
        "unexpected DDL after session_turns"
    );
    assert!(tail.contains("CREATE TABLE IF NOT EXISTS session_turns"));
    &SCHEMA_V2[..cut]
}

/// Prior schema versions that `Kernel::open` must migrate forward.
const PRIOR_VERSIONS: &[i64] = &[1, 2, 3];

fn prior_ddl(version: i64) -> &'static str {
    if version == 1 {
        return schema_v1();
    }
    if version == 3 {
        return SCHEMA_V3;
    }
    assert_eq!(version, 2, "no DDL fixture for schema v{version}");
    SCHEMA_V2
}

fn create_prior_store(path: &Path, version: i64) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(prior_ddl(version)).unwrap();
    conn.execute_batch(&format!("PRAGMA user_version = {version};"))
        .unwrap();
}

fn populate_prior_store(path: &Path, version: i64) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    conn.execute(
        "INSERT INTO scopes(id, parent_id, ephemeral, protected, created_at)
         VALUES (?1, NULL, 0, 0, 1000)",
        [SCOPE],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO events(id, scope_id, lamport_ts, root_id, author_id, session_id, channel,
                            external_ref, trust_tier, kind, entities, title, body, raw,
                            meta_json, event_time, ingested_at)
         VALUES (?1, ?2, 1, ?1, 'alice:human', 'sess_a', 'cli', NULL, 'trusted', 'turn',
                 'orders_ledger', 'Ledger migration note',
                 'Prior-version body mentions zanzibarquokka for search', '', '{}', 1100, 1100)",
        [EVENT_ID, SCOPE],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO items(id, scope_id, kind, pinned, status, trust_tier, root_id, title, body,
                           tags, supersedes_id, corrects_id, source_ids, meta_json, updated_at)
         VALUES (?1, ?2, 'rule', 1, 'active', 'trusted', ?1, 'Keep migrations additive',
                 'Never drop a column in place.', 'schema', NULL, NULL, ?3, '{}', 1200)",
        rusqlite::params![ITEM_ID, SCOPE, format!(r#"["{EVENT_ID}"]"#)],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO session_state(session_id, scope_id, author_id, watched_resources_json,
                                   updated_at)
         VALUES ('sess_a', ?1, 'alice:human', '[\"file:src/ledger.rs\"]', 1300)",
        [SCOPE],
    )
    .unwrap();
    if version >= 2 {
        let insert_turn = if version == 3 {
            "INSERT INTO session_turns(session_id, turn_id, trace_ids_json, cursor_json,
                                       finalized, updated_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)"
        } else {
            "INSERT INTO session_turns(session_id, turn_id, trace_ids_json, cursor_json,
                                       finalized, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
        };
        for &(sid, tid, traces, cursor, finalized, updated_at) in TURNS {
            conn.execute(
                insert_turn,
                rusqlite::params![sid, tid, traces, cursor, finalized, updated_at],
            )
            .unwrap();
        }
    }
}

fn open_kernel(path: &Path) -> cz_testkit::kernel_fixtures::SimKernel {
    open_sim_kernel(
        KernelConfig::for_db(path.to_path_buf()),
        1_765_000_000_000,
        7,
    )
}

fn user_version(path: &Path) -> i64 {
    Connection::open(path)
        .unwrap()
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap()
}

/// Normalize DDL so that formatting-only differences (comments, whitespace, quoting,
/// `IF NOT EXISTS`) are ignored but every column, constraint, and index term is compared.
fn normalize_ddl(sql: &str) -> String {
    let without_comments: String = sql
        .lines()
        .map(|line| line.split("--").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ");
    let collapsed = without_comments
        .replace(['"', '\'', '`'], "")
        .replace("IF NOT EXISTS ", "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut out = String::with_capacity(collapsed.len());
    for (i, ch) in collapsed.char_indices() {
        let prev = collapsed[..i].chars().next_back();
        let next = collapsed[i + ch.len_utf8()..].chars().next();
        let around_punct = matches!(prev, Some('(' | ',')) || matches!(next, Some('(' | ')' | ','));
        if ch == ' ' && around_punct {
            continue;
        }
        out.push(ch);
    }
    out
}

/// `type:name` → normalized DDL for every schema object.
fn schema_shape(path: &Path) -> BTreeMap<String, String> {
    let conn = Connection::open(path).unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT type, name, sql FROM sqlite_master
             WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
        )
        .unwrap();
    stmt.query_map([], |r| {
        let kind: String = r.get(0)?;
        let name: String = r.get(1)?;
        let sql: Option<String> = r.get(2)?;
        Ok((
            format!("{kind}:{name}"),
            normalize_ddl(&sql.unwrap_or_default()),
        ))
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

/// Every row of every ordinary table except FTS shadow tables, as sorted debug strings.
fn table_rows(path: &Path, skip: &[&str]) -> BTreeMap<String, Vec<String>> {
    let conn = Connection::open(path).unwrap();
    let tables: Vec<String> = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table'
             AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '%_fts%' ORDER BY name",
        )
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .filter(|name: &String| !skip.contains(&name.as_str()))
        .collect();
    tables
        .into_iter()
        .map(|table| {
            let mut stmt = conn.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
            let width = stmt.column_count();
            let mut rows: Vec<String> = stmt
                .query_map([], |r| {
                    (0..width)
                        .map(|i| r.get::<_, Value>(i))
                        .collect::<Result<Vec<_>, _>>()
                })
                .unwrap()
                .map(|row| format!("{:?}", row.unwrap()))
                .collect();
            rows.sort();
            (table, rows)
        })
        .collect()
}

fn fresh_store() -> (TempDir, std::path::PathBuf) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("fresh.db");
    drop(open_kernel(&path));
    (dir, path)
}

#[test]
fn v4_schema_is_current_and_has_an_empty_change_log_on_fresh_stores() {
    let (_dir, fresh) = fresh_store();
    assert_eq!(user_version(&fresh), 4);
    assert_eq!(table_rows(&fresh, &[]).get("change_log"), Some(&vec![]));
}

#[test]
fn every_prior_version_migrates_to_the_fresh_schema() {
    let (_fresh_dir, fresh) = fresh_store();
    let current = user_version(&fresh);
    let expected = schema_shape(&fresh);

    for &version in PRIOR_VERSIONS {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(format!("v{version}.db"));
        create_prior_store(&path, version);
        drop(open_kernel(&path));

        assert_eq!(
            user_version(&path),
            current,
            "v{version} store did not reach v{current}"
        );
        let actual = schema_shape(&path);
        let only_fresh: Vec<_> = expected
            .keys()
            .filter(|k| !actual.contains_key(*k))
            .collect();
        let only_migrated: Vec<_> = actual
            .keys()
            .filter(|k| !expected.contains_key(*k))
            .collect();
        assert!(
            only_fresh.is_empty() && only_migrated.is_empty(),
            "v{version}: objects only in fresh={only_fresh:?}, only in migrated={only_migrated:?}"
        );
        for (object, fresh_ddl) in &expected {
            assert_eq!(
                &actual[object], fresh_ddl,
                "v{version}: migrated DDL for {object} differs from a fresh store"
            );
        }
    }
}

#[test]
fn backfill_lists_events_then_items_in_insertion_order_for_every_prior_version() {
    for &version in PRIOR_VERSIONS {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(format!("order-v{version}.db"));
        create_prior_store(&path, version);
        populate_prior_store(&path, version);
        // Insert the lexicographically smaller IDs last so ID order differs from insertion order.
        let later_event = "ev_01JF0000000000000000000000";
        let later_item = "it_01JF0000000000000000000000";
        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO events(id, scope_id, lamport_ts, root_id, author_id, channel,
                                trust_tier, kind, event_time, ingested_at)
             VALUES (?1, ?2, 2, ?1, 'alice:human', 'cli', 'tainted', 'turn', 1150, 1150)",
            [later_event, SCOPE],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO items(id, scope_id, kind, status, trust_tier, root_id, title, body,
                               updated_at)
             VALUES (?1, ?2, 'rule', 'retired', 'tainted', ?1, 'Retired record', 'body', 1250)",
            [later_item, SCOPE],
        )
        .unwrap();
        drop(conn);

        let kernel = open_kernel(&path);
        let order: Vec<_> = kernel
            .read_change_log(0, 500)
            .unwrap()
            .into_iter()
            .map(|entry| (entry.seq, entry.target_kind, entry.target_id, entry.op))
            .collect();
        assert_eq!(
            order,
            vec![
                (
                    1,
                    ChangeTargetKind::Event,
                    EVENT_ID.to_owned(),
                    ChangeOp::Upsert
                ),
                (
                    2,
                    ChangeTargetKind::Event,
                    later_event.to_owned(),
                    ChangeOp::Upsert
                ),
                (
                    3,
                    ChangeTargetKind::Item,
                    ITEM_ID.to_owned(),
                    ChangeOp::Upsert
                ),
                (
                    4,
                    ChangeTargetKind::Item,
                    later_item.to_owned(),
                    ChangeOp::Upsert
                ),
            ],
            "v{version}: backfill is events then items, each by insertion order, ineligible rows included"
        );
        let report = kernel.doctor().unwrap();
        assert!(report.ok, "v{version}: doctor failed: {report:?}");
    }
}

#[test]
fn populated_prior_stores_keep_every_row_and_stay_servable() {
    for &version in PRIOR_VERSIONS {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(format!("v{version}.db"));
        create_prior_store(&path, version);
        populate_prior_store(&path, version);
        // `session_turns` changes shape in 2 → 3; it is checked column by column below.
        let before = table_rows(&path, &["session_turns"]);
        assert!(before.values().any(|rows| !rows.is_empty()));

        let kernel = open_kernel(&path);

        let report = kernel.doctor().unwrap();
        assert!(
            report.ok,
            "v{version}: doctor failed after migration: {report:?}"
        );

        let scope_id = ScopeId::parse(SCOPE).unwrap();
        assert_eq!(
            kernel.read_change_log(0, 500).unwrap(),
            vec![
                ChangeLogEntry {
                    seq: 1,
                    target_kind: ChangeTargetKind::Event,
                    target_id: EVENT_ID.to_owned(),
                    scope_id: scope_id.clone(),
                    op: ChangeOp::Upsert,
                    updated_at: EpochMs(1_765_000_000_000),
                },
                ChangeLogEntry {
                    seq: 2,
                    target_kind: ChangeTargetKind::Item,
                    target_id: ITEM_ID.to_owned(),
                    scope_id,
                    op: ChangeOp::Upsert,
                    updated_at: EpochMs(1_765_000_000_000),
                },
            ],
            "v{version}: migration must backfill exactly one upsert per record"
        );
        let after = table_rows(&path, &["session_turns", "change_log"]);
        assert_eq!(
            after, before,
            "v{version}: migration changed pre-existing rows"
        );

        let conn = Connection::open(&path).unwrap();
        let mut turns: Vec<MigratedTurn> = conn
            .prepare(
                "SELECT session_id, turn_id, trace_ids_json, cursor_json, finalized,
                        created_at, updated_at
                 FROM session_turns ORDER BY session_id, turn_id",
            )
            .unwrap()
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        turns.sort();
        let expected_turns: Vec<_> = if version >= 2 {
            TURNS
                .iter()
                .map(|&(sid, tid, traces, cursor, finalized, updated_at)| {
                    (
                        sid.to_owned(),
                        tid.to_owned(),
                        traces.to_owned(),
                        cursor.map(str::to_owned),
                        finalized,
                        // 2 → 3 backfills created_at from updated_at.
                        updated_at,
                        updated_at,
                    )
                })
                .collect()
        } else {
            Vec::new()
        };
        assert_eq!(
            turns, expected_turns,
            "v{version}: session_turns rows not preserved"
        );

        let hits = kernel
            .search(SearchRequest {
                ctx: ctx(Some("sess_reader"), chain(SCOPE, &[])),
                scope_chain: ScopeChainRequest::single(ScopeId::parse(SCOPE).unwrap()),
                query: "zanzibarquokka".to_owned(),
                kind: None,
                limit: 5,
                include_events: true,
                include_items: true,
                verify_anchors: false,
                since: None,
                until: None,
                sort_by: cz_core::SearchSortOrder::Relevance,
                mmr_mode: cz_core::MmrMode::Auto,
                compact: true,
                external_candidates: Vec::new(),
            })
            .unwrap()
            .hits;
        assert!(
            hits.iter().any(|hit| hit.id == EVENT_ID),
            "v{version}: migrated event is not searchable: {hits:?}"
        );

        // The migrated store accepts new writes through the kernel.
        kernel
            .ingest(vec![cz_core::IngestRequest {
                scope: ScopeId::parse(SCOPE).unwrap(),
                parent_scope: None,
                auto_create_scope: false,
                channel: ChannelName::parse("cli").unwrap(),
                event_time: cz_core::EpochMs(1_765_000_000_000),
                author: AuthorId::parse("alice:human").unwrap(),
                session_id: None,
                bound_session_id: None,
                external_ref: None,
                entities: String::new(),
                title: "Post-migration write".to_owned(),
                body: "written after upgrade".to_owned(),
                raw: String::new(),
                kind: "turn".to_owned(),
                root_id: None,
                meta: serde_json::json!({}),
            }])
            .unwrap();
    }
}

#[test]
fn failed_migration_rolls_back_and_leaves_user_version() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("v2.db");
    create_prior_store(&path, 2);
    populate_prior_store(&path, 2);
    // Make migration 2 → 3 fail midway: its first statement creates `session_turns_v3`.
    Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TABLE session_turns_v3 (blocker INTEGER);")
        .unwrap();
    let before = table_rows(&path, &[]);
    let shape_before = schema_shape(&path);

    let err = cz_core::Kernel::open(
        KernelConfig::for_db(path.clone()),
        cz_testkit::SimClock::new(1_765_000_000_000),
        cz_testkit::SimWorkspaceFs::new(),
        cz_testkit::SimEntropy::new(7),
    )
    .err()
    .expect("migration over a conflicting table must fail");
    assert!(
        matches!(err, KernelError::Storage(_)),
        "unexpected error: {err:?}"
    );

    assert_eq!(
        user_version(&path),
        2,
        "user_version advanced despite failed migration"
    );
    assert_eq!(
        schema_shape(&path),
        shape_before,
        "failed migration left partial DDL"
    );
    assert_eq!(
        table_rows(&path, &[]),
        before,
        "failed migration changed rows"
    );
}

#[test]
fn newer_schema_version_is_rejected_without_touching_the_store() {
    let (_fresh_dir, fresh) = fresh_store();
    let current = user_version(&fresh);

    let dir = TempDir::new().unwrap();
    let path = dir.path().join("future.db");
    create_prior_store(&path, 2);
    populate_prior_store(&path, 2);
    let future = current + 1;
    Connection::open(&path)
        .unwrap()
        .execute_batch(&format!("PRAGMA user_version = {future};"))
        .unwrap();
    let before = table_rows(&path, &[]);
    let shape_before = schema_shape(&path);

    let err = cz_core::Kernel::open(
        KernelConfig::for_db(path.clone()),
        cz_testkit::SimClock::new(1_765_000_000_000),
        cz_testkit::SimWorkspaceFs::new(),
        cz_testkit::SimEntropy::new(7),
    )
    .err()
    .expect("a store from a newer binary must be rejected");
    assert!(
        matches!(err, KernelError::Storage(_)),
        "unexpected error: {err:?}"
    );

    assert_eq!(user_version(&path), future, "store was downgraded");
    assert_eq!(schema_shape(&path), shape_before);
    assert_eq!(table_rows(&path, &[]), before);
}

#[test]
fn fresh_store_creates_no_migration_backup() {
    let (dir, fresh) = fresh_store();
    let entries: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".bak"))
        .collect();
    assert!(
        entries.is_empty(),
        "fresh store {} unexpectedly created backup files: {entries:?}",
        fresh.display()
    );
}

#[test]
fn upgrading_existing_store_snapshots_prior_version_including_wal_and_preserves_existing_backup() {
    for &version in PRIOR_VERSIONS {
        let dir = TempDir::new().unwrap();
        // Exercise a single-quote filename to verify bound VACUUM INTO ?1 escaping.
        let path = dir.path().join(format!("o'store-v{version}.db"));
        create_prior_store(&path, version);
        populate_prior_store(&path, version);

        // Leave an uncheckpointed WAL write to prove VACUUM INTO captures WAL state too.
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;")
                .unwrap();
            conn.execute(
                "INSERT INTO scopes(id, parent_id, ephemeral, protected, created_at)
                 VALUES ('repo:wal_only', NULL, 0, 0, 1765000000123)",
                [],
            )
            .unwrap();
        }
        let rows_before = table_rows(&path, &[]);
        let shape_before = schema_shape(&path);

        drop(open_kernel(&path));
        assert_eq!(user_version(&path), 4);

        let backup = dir
            .path()
            .join(format!("o'store-v{version}.db.v{version}.bak"));
        assert!(
            backup.is_file(),
            "expected pre-migration backup {}",
            backup.display()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&backup)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(mode, 0o600, "backup {} must be mode 0600", backup.display());
        }
        assert_eq!(
            user_version(&backup),
            version,
            "backup {} must preserve pre-migration user_version",
            backup.display()
        );
        assert_eq!(schema_shape(&backup), shape_before);
        assert_eq!(table_rows(&backup, &[]), rows_before);

        // No stray temp files remain after publishing.
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");

        // Re-opening at the current version must not overwrite or touch the backup.
        let before_bytes = std::fs::read(&backup).unwrap();
        drop(open_kernel(&path));
        assert_eq!(std::fs::read(&backup).unwrap(), before_bytes);
    }
}

#[cfg(unix)]
#[test]
fn migration_fails_closed_if_backup_target_is_a_symlink() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let path = dir.path().join("v3.db");
    create_prior_store(&path, 3);
    populate_prior_store(&path, 3);
    let decoy = dir.path().join("decoy.txt");
    std::fs::write(&decoy, "do-not-touch").unwrap();
    let backup_link = dir.path().join("v3.db.v3.bak");
    symlink(&decoy, &backup_link).unwrap();

    let rows_before = table_rows(&path, &[]);
    let err = cz_core::Kernel::open(
        KernelConfig::for_db(path.clone()),
        cz_testkit::SimClock::new(1_765_000_000_000),
        cz_testkit::SimWorkspaceFs::new(),
        cz_testkit::SimEntropy::new(7),
    )
    .err()
    .expect("migration must fail closed when backup path is a symlink");
    assert!(matches!(err, KernelError::Storage(_)), "got {err:?}");
    assert_eq!(
        user_version(&path),
        3,
        "store must not migrate past symlink error"
    );
    assert_eq!(table_rows(&path, &[]), rows_before);
    assert_eq!(std::fs::read_to_string(&decoy).unwrap(), "do-not-touch");
}
