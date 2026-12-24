//! Forward-only, strictly additive schema evolution (`STO-01`, `CON-02` §2.2): fresh-store
//! initialization, the ordered `MIGRATIONS` table, and the pre-migration `VACUUM INTO` backup.

use rusqlite::{Connection, OpenFlags};

use crate::error::KernelError;
use crate::os_adapters::{
    ensure_backup_target_safe, pre_migration_backup_path, publish_migration_backup,
    remove_file_best_effort, temp_backup_path,
};
use crate::seams::{Clock, Entropy};

const SCHEMA_SQL: &str = include_str!("schema.sql");
pub(crate) const CURRENT_SCHEMA_VERSION: i64 = 6;

/// One forward-only schema migration step (`STO-01`): `ddl`, then an optional data `backfill`
/// given the transaction's `clock.now_ms()`, both inside the migration's `BEGIN IMMEDIATE`.
struct Migration {
    version: i64,
    ddl: &'static str,
    backfill: Option<fn(&rusqlite::Transaction<'_>, i64) -> rusqlite::Result<()>>,
}

/// Ordered forward-only schema migrations applied sequentially from `user_version` (`STO-01`).
const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 2,
        ddl: "CREATE TABLE IF NOT EXISTS session_turns (
           session_id      TEXT PRIMARY KEY CHECK (length(session_id) BETWEEN 1 AND 128),
           turn_id         TEXT NOT NULL CHECK (length(turn_id) BETWEEN 1 AND 128),
           trace_ids_json  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(trace_ids_json)),
           cursor_json     TEXT CHECK (cursor_json IS NULL OR json_valid(cursor_json)),
           finalized       INTEGER NOT NULL DEFAULT 0 CHECK (finalized IN (0, 1)),
           updated_at      INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_session_turns_updated ON session_turns(updated_at);",
        backfill: None,
    },
    Migration {
        version: 3,
        ddl: "CREATE TABLE session_turns_v3 (
           session_id      TEXT NOT NULL CHECK (length(session_id) BETWEEN 1 AND 128),
           turn_id         TEXT NOT NULL CHECK (length(turn_id) BETWEEN 1 AND 128),
           trace_ids_json  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(trace_ids_json)),
           cursor_json     TEXT CHECK (cursor_json IS NULL OR json_valid(cursor_json)),
           finalized       INTEGER NOT NULL DEFAULT 0 CHECK (finalized IN (0, 1)),
           created_at      INTEGER NOT NULL,
           updated_at      INTEGER NOT NULL,
           PRIMARY KEY (session_id, turn_id)
         );
         INSERT INTO session_turns_v3(
           session_id, turn_id, trace_ids_json, cursor_json, finalized, created_at, updated_at
         )
         SELECT session_id, turn_id, trace_ids_json, cursor_json, finalized, updated_at, updated_at
         FROM session_turns;
         DROP TABLE session_turns;
         ALTER TABLE session_turns_v3 RENAME TO session_turns;
         CREATE INDEX IF NOT EXISTS idx_session_turns_updated ON session_turns(updated_at);
         CREATE INDEX IF NOT EXISTS idx_session_turns_session_active
           ON session_turns(session_id, finalized, created_at DESC);",
        backfill: None,
    },
    Migration {
        version: 4,
        ddl: "CREATE TABLE change_log (
           seq         INTEGER PRIMARY KEY AUTOINCREMENT,
           target_kind TEXT NOT NULL CHECK (target_kind IN ('event','item')),
           target_id   TEXT NOT NULL,
           scope_id    TEXT NOT NULL,
           op          TEXT NOT NULL CHECK (op IN ('upsert','tombstone','purge','quarantine','retire')),
           updated_at  INTEGER NOT NULL
         );
         CREATE INDEX idx_change_log_target ON change_log(target_id);",
        backfill: Some(backfill_change_log_v4),
    },
    // `M4b` (`STO-11`, `STO-12`, `TRC-02b`): additive DDL plus deterministic `item_utility`
    // backfill from existing `traces` so migrated v4 traces never steal new v5 credits on
    // feedback/citation updates. Existing Items keep `valid_from = valid_to = NULL`; `links`
    // starts empty.
    Migration {
        version: 5,
        ddl: "ALTER TABLE items ADD COLUMN valid_from INTEGER;
         ALTER TABLE items ADD COLUMN valid_to INTEGER;
         CREATE TABLE links (
           id         TEXT PRIMARY KEY,
           scope_id   TEXT NOT NULL REFERENCES scopes(id),
           src_id     TEXT NOT NULL,
           rel        TEXT NOT NULL CHECK (length(rel) BETWEEN 1 AND 64),
           dst_id     TEXT NOT NULL,
           trust_tier TEXT NOT NULL CHECK (trust_tier IN ('trusted','provisional','tainted')),
           weight     REAL NOT NULL DEFAULT 1.0 CHECK (weight > 0.0 AND weight <= 1000.0),
           meta_json  TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(meta_json)),
           created_at INTEGER NOT NULL
         );
         CREATE INDEX idx_links_src ON links(scope_id, src_id, rel);
         CREATE INDEX idx_links_dst ON links(scope_id, dst_id, rel);
         CREATE TABLE item_utility (
           item_id        TEXT PRIMARY KEY REFERENCES items(id) ON DELETE CASCADE,
           shown_count    INTEGER NOT NULL DEFAULT 0 CHECK (shown_count >= 0),
           cited_count    INTEGER NOT NULL DEFAULT 0 CHECK (cited_count >= 0),
           helped_count   INTEGER NOT NULL DEFAULT 0 CHECK (helped_count >= 0),
           hurt_count     INTEGER NOT NULL DEFAULT 0 CHECK (hurt_count >= 0),
           last_shown_at  INTEGER,
           last_useful_at INTEGER
         );",
        backfill: Some(backfill_item_utility_v5),
    },
    // `M4c` (`CON-02` §2.2, `CUR-02`..`CUR-04`): two empty tables, no backfill. Existing stores
    // start with no watermarks and no spend, so the first curation reads from the beginning.
    Migration {
        version: 6,
        ddl: "CREATE TABLE curation_state (
           scope_id                TEXT PRIMARY KEY REFERENCES scopes(id),
           last_curated_lamport_ts INTEGER NOT NULL DEFAULT 0 CHECK (last_curated_lamport_ts >= 0),
           last_curated_at         INTEGER,
           last_rem_at             INTEGER,
           surprise_watermark_ts   INTEGER NOT NULL DEFAULT 0 CHECK (surprise_watermark_ts >= 0),
           updated_at              INTEGER NOT NULL
         );
         CREATE TABLE curation_budget_log (
           id                    TEXT PRIMARY KEY,
           scope_id              TEXT NOT NULL REFERENCES scopes(id),
           tier                  TEXT NOT NULL CHECK (tier IN ('digest','deep_dream','rem_synthesis','post_mortem')),
           model_id              TEXT NOT NULL,
           reasoning_effort      TEXT,
           input_tokens          INTEGER NOT NULL DEFAULT 0 CHECK (input_tokens >= 0),
           cached_input_tokens   INTEGER NOT NULL DEFAULT 0 CHECK (cached_input_tokens >= 0),
           output_tokens         INTEGER NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
           estimated_cost_micros INTEGER NOT NULL DEFAULT 0 CHECK (estimated_cost_micros >= 0),
           deltas_applied        INTEGER NOT NULL DEFAULT 0 CHECK (deltas_applied >= 0),
           created_at            INTEGER NOT NULL
         );
         CREATE INDEX idx_curation_budget_time ON curation_budget_log(created_at DESC);",
        backfill: None,
    },
];

/// `v4` backfill: one `upsert` per existing Event, then per Item, in `rowid` order (`STO-10`).
fn backfill_change_log_v4(tx: &rusqlite::Transaction<'_>, now_ms: i64) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO change_log(target_kind, target_id, scope_id, op, updated_at)
         SELECT 'event', id, scope_id, 'upsert', ?1 FROM events ORDER BY rowid ASC",
        [now_ms],
    )?;
    tx.execute(
        "INSERT INTO change_log(target_kind, target_id, scope_id, op, updated_at)
         SELECT 'item', id, scope_id, 'upsert', ?1 FROM items ORDER BY rowid ASC",
        [now_ms],
    )?;
    Ok(())
}

/// `v5` backfill: derive initial `item_utility` rows from pre-existing `traces` (`TRC-02b`),
/// counting only live non-tombstoned Items so prior v4 feedback/citation state stays balanced
/// with subsequent v5 delta updates.
fn backfill_item_utility_v5(tx: &rusqlite::Transaction<'_>, _now_ms: i64) -> rusqlite::Result<()> {
    use std::collections::{BTreeMap, BTreeSet};

    use crate::types::ItemId;

    #[derive(Default)]
    struct Acc {
        shown: i64,
        cited: i64,
        helped: i64,
        hurt: i64,
        last_shown: Option<i64>,
        last_useful: Option<i64>,
    }

    let mut live_items: BTreeSet<String> = BTreeSet::new();
    {
        let mut stmt = tx.prepare(
            "SELECT i.id FROM items i
             LEFT JOIN tombstones t ON t.target_id = i.id
             WHERE t.target_id IS NULL",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for row in rows {
            live_items.insert(row?);
        }
    }
    if live_items.is_empty() {
        return Ok(());
    }

    let parse_raw = |raw: Option<String>| -> Vec<String> {
        raw.as_deref()
            .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
            .unwrap_or_default()
    };
    let filter_live_items = |ids: &[String]| -> BTreeSet<String> {
        ids.iter()
            .filter(|id| ItemId::parse(id.as_str()).is_ok() && live_items.contains(id.as_str()))
            .cloned()
            .collect()
    };

    let mut accs: BTreeMap<String, Acc> = BTreeMap::new();
    {
        let mut stmt = tx.prepare(
            "SELECT op_kind, emitted_ids_json, cited_ids_json, feedback, created_at
             FROM traces ORDER BY rowid ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?;
        for row in rows {
            let (op_kind, emitted_raw, cited_raw, feedback, created_at) = row?;
            let emitted_raw_ids = parse_raw(emitted_raw);
            let cited_raw_ids = parse_raw(cited_raw);
            let emitted = filter_live_items(&emitted_raw_ids);
            let cited = filter_live_items(&cited_raw_ids);

            if op_kind == "gate" {
                for id in &emitted {
                    let a = accs.entry(id.clone()).or_default();
                    a.shown += 1;
                    a.last_shown = Some(a.last_shown.map_or(created_at, |p| p.max(created_at)));
                }
            }
            for id in &cited {
                let a = accs.entry(id.clone()).or_default();
                a.cited += 1;
                a.last_useful = Some(a.last_useful.map_or(created_at, |p| p.max(created_at)));
            }
            if let Some(fb) = feedback.as_deref() {
                // Match `traces::record_feedback` target selection BEFORE filtering to live Items,
                // so a trace citing only an Event (or tombstoned Item) never falls back to emitted Items.
                let raw_targets = if cited_raw_ids.is_empty() {
                    &emitted_raw_ids
                } else {
                    &cited_raw_ids
                };
                for id in filter_live_items(raw_targets) {
                    let a = accs.entry(id).or_default();
                    match fb {
                        "helped" => {
                            a.helped += 1;
                            a.last_useful =
                                Some(a.last_useful.map_or(created_at, |p| p.max(created_at)));
                        }
                        "hurt" => {
                            a.hurt += 1;
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    let mut insert = tx.prepare(
        "INSERT INTO item_utility
           (item_id, shown_count, cited_count, helped_count, hurt_count, last_shown_at, last_useful_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?;
    for (item_id, a) in accs {
        insert.execute(rusqlite::params![
            item_id,
            a.shown,
            a.cited,
            a.helped,
            a.hurt,
            a.last_shown,
            a.last_useful
        ])?;
    }
    Ok(())
}

/// `STO-01` step 4: check `user_version`, snapshot an existing store before upgrading, and
/// initialize or migrate atomically inside `BEGIN IMMEDIATE` (re-reading the version under lock).
pub(crate) fn initialize_or_migrate<C: Clock, E: Entropy>(
    conn: &mut Connection,
    db_path: &std::path::Path,
    clock: &C,
    entropy: &E,
) -> Result<(), KernelError> {
    let user_version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if !(0..=CURRENT_SCHEMA_VERSION).contains(&user_version) {
        return Err(KernelError::Storage(format!(
            "unsupported database schema version {user_version} (supported: 0..={CURRENT_SCHEMA_VERSION})"
        )));
    }
    if user_version > 0 && user_version < CURRENT_SCHEMA_VERSION {
        snapshot_before_migration(conn, db_path, user_version, entropy)?;
    }
    if user_version < CURRENT_SCHEMA_VERSION {
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut locked_ver: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if !(0..=CURRENT_SCHEMA_VERSION).contains(&locked_ver) {
            return Err(KernelError::Storage(format!(
                "unsupported database schema version {locked_ver} (supported: 0..={CURRENT_SCHEMA_VERSION})"
            )));
        }
        if locked_ver == 0 {
            tx.execute_batch(SCHEMA_SQL)?;
            tx.execute_batch(&format!("PRAGMA user_version = {CURRENT_SCHEMA_VERSION};"))?;
        } else {
            for migration in MIGRATIONS {
                if locked_ver < migration.version {
                    tx.execute_batch(migration.ddl)?;
                    if let Some(backfill) = migration.backfill {
                        backfill(&tx, clock.now_ms().0)?;
                    }
                    tx.execute_batch(&format!("PRAGMA user_version = {};", migration.version))?;
                    locked_ver = migration.version;
                }
            }
        }
        tx.commit()?;
    }
    Ok(())
}

/// Create `<db_path>.v<from_version>.bak` via `VACUUM INTO` before upgrading an existing store
/// (`STO-01`). Runs outside any transaction because SQLite forbids `VACUUM INTO` inside one.
fn snapshot_before_migration<E: Entropy>(
    conn: &Connection,
    db_path: &std::path::Path,
    from_version: i64,
    entropy: &E,
) -> Result<(), KernelError> {
    let Some(backup_path) = pre_migration_backup_path(db_path, from_version) else {
        return Ok(());
    };
    if ensure_backup_target_safe(&backup_path)? {
        return Ok(());
    }

    let mut nonce_bytes = [0u8; 8];
    entropy.fill(&mut nonce_bytes);
    let mut nonce_hex = String::with_capacity(16);
    for byte in nonce_bytes {
        use std::fmt::Write as _;
        let _ = write!(nonce_hex, "{byte:02x}");
    }
    let temp_path = temp_backup_path(&backup_path, &nonce_hex);
    let temp_str = temp_path.to_str().ok_or_else(|| {
        KernelError::Storage(format!(
            "migration backup path is not valid UTF-8: {}",
            temp_path.display()
        ))
    })?;

    if let Err(err) = conn.execute("VACUUM INTO ?1", [temp_str]) {
        remove_file_best_effort(&temp_path);
        return Err(KernelError::Storage(format!(
            "failed to create pre-migration backup {}: {err}",
            backup_path.display()
        )));
    }

    // Check the final path component here: SQLITE_OPEN_NOFOLLOW also rejects linked directories.
    match ensure_backup_target_safe(&temp_path) {
        Ok(true) => {}
        Ok(false) => {
            remove_file_best_effort(&temp_path);
            return Err(KernelError::Storage(format!(
                "failed to verify pre-migration backup {}: temporary file is missing",
                backup_path.display()
            )));
        }
        Err(err) => {
            remove_file_best_effort(&temp_path);
            return Err(err);
        }
    }

    // Confirm a concurrent opener did not finish migrating right before VACUUM INTO ran.
    let snap_ver = Connection::open_with_flags(&temp_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .and_then(|snap| snap.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0)));
    match snap_ver {
        Ok(ver) if ver == from_version => publish_migration_backup(&temp_path, &backup_path),
        Ok(_) => {
            remove_file_best_effort(&temp_path);
            Ok(())
        }
        Err(err) => {
            remove_file_best_effort(&temp_path);
            Err(KernelError::Storage(format!(
                "failed to verify pre-migration backup {}: {err}",
                backup_path.display()
            )))
        }
    }
}
