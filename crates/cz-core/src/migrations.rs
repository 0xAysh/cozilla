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
pub(crate) const CURRENT_SCHEMA_VERSION: i64 = 5;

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
    // `M4b` (`STO-11`, `STO-12`, `TRC-02b`): purely additive, no backfill. Existing Items keep
    // `valid_from = valid_to = NULL` (always valid); `links` and `item_utility` start empty.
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

    // Confirm a concurrent opener did not finish migrating right before VACUUM INTO ran.
    let snap_ver = Connection::open_with_flags(
        &temp_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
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
