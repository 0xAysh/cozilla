//! External semantic candidates (`SRC-05`, `RT-43`): contract validation before any read, and
//! fail-closed revalidation through the request's `SandboxedReadHandle`.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::params_from_iter;
use rusqlite::types::Value;

use super::{RawCandidate, RetrieveOptions, map_event_row, map_item_row};
use crate::error::KernelError;
use crate::sandbox::{MAX_BIND_PARAMS, SandboxedReadHandle, TrustedSql};
use crate::types::{EventId, ExternalCandidate, ItemId};

/// Maximum external candidates accepted per request (`SRC-05`).
const MAX_EXTERNAL_CANDIDATES: usize = 64;

/// Reject an out-of-contract external candidate list before any read (`SRC-05`): more than 64
/// entries, `rank == 0`, a non-finite or out-of-range `similarity`, or a duplicate `id`.
///
/// IDs that are not Kernel ids are NOT rejected here: they are dropped during revalidation exactly
/// like nonexistent or invisible ids, so the error surface never depends on what the store holds.
///
/// `Kernel::search` and `Kernel::retrieve_recall_candidates` call this first; verticals that read
/// before delegating (e.g. `cz_coding::CodingHarness::run_gate`) call it before their own reads.
///
/// # Errors
///
/// `KernelError::InvalidInput` for any out-of-contract list.
pub fn validate_external_candidates(candidates: &[ExternalCandidate]) -> Result<(), KernelError> {
    if candidates.len() > MAX_EXTERNAL_CANDIDATES {
        return Err(KernelError::InvalidInput(format!(
            "external_candidates must hold at most {MAX_EXTERNAL_CANDIDATES} entries"
        )));
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for cand in candidates {
        if cand.rank == 0 {
            return Err(KernelError::InvalidInput(
                "external candidate rank must be >= 1".to_owned(),
            ));
        }
        if !cand.similarity.is_finite() || !(0.0..=1.0).contains(&cand.similarity) {
            return Err(KernelError::InvalidInput(
                "external candidate similarity must be finite and in 0.0..=1.0".to_owned(),
            ));
        }
        if !seen.insert(cand.id.as_str()) {
            return Err(KernelError::InvalidInput(
                "external candidate ids must be unique".to_owned(),
            ));
        }
    }
    Ok(())
}

/// SQLite bind slots used for IDs in one revalidation chunk (`?5..?62`; `?1..?4` are kind,
/// pin/session, since, until), staying under `SQLITE_LIMIT_VARIABLE_NUMBER = 64` (`SBX-01`).
const EXTERNAL_ID_CHUNK: usize = 58;

/// Revalidate external `Item` IDs through `scoped_items` with the lexical path's filters (`RT-43`, `SRC-07`).
const EXTERNAL_ITEMS_SQL: TrustedSql = TrustedSql(
    "SELECT i.id, i.scope_id, i.scope_depth, i.trust_tier, i.root_id, i.kind,
            i.pinned, i.tags, i.title, i.body, i.source_ids, COALESCE(i.valid_from, i.updated_at)
     FROM scoped_items i
     WHERE i.id IN (?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34, ?35, ?36, ?37, ?38, ?39, ?40, ?41, ?42, ?43, ?44, ?45, ?46, ?47, ?48, ?49, ?50, ?51, ?52, ?53, ?54, ?55, ?56, ?57, ?58, ?59, ?60, ?61, ?62)
       AND (?1 IS NULL OR i.kind = ?1)
       AND (?2 = 0 OR i.pinned = 0)
       AND (?3 IS NULL OR CASE WHEN i.valid_from IS NULL AND i.valid_to IS NULL
            THEN i.updated_at >= ?3 ELSE (i.valid_to IS NULL OR i.valid_to >= ?3) END)
       AND (?4 IS NULL OR CASE WHEN i.valid_from IS NULL AND i.valid_to IS NULL
            THEN i.updated_at <= ?4 ELSE (i.valid_from IS NULL OR i.valid_from <= ?4) END)",
);

/// Revalidate external `Event` IDs through `scoped_events` with the lexical path's filters (`RT-43`, `SRC-07`).
const EXTERNAL_EVENTS_SQL: TrustedSql = TrustedSql(
    "SELECT e.id, e.scope_id, e.scope_depth, e.trust_tier, e.root_id, e.kind,
            e.entities, e.title, e.body, e.event_time
     FROM scoped_events e
     WHERE e.id IN (?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34, ?35, ?36, ?37, ?38, ?39, ?40, ?41, ?42, ?43, ?44, ?45, ?46, ?47, ?48, ?49, ?50, ?51, ?52, ?53, ?54, ?55, ?56, ?57, ?58, ?59, ?60, ?61, ?62)
       AND (?1 IS NULL OR e.kind = ?1)
       AND (?2 IS NULL OR e.session_id IS NULL OR e.session_id != ?2)
       AND (?3 IS NULL OR e.event_time >= ?3)
       AND (?4 IS NULL OR e.event_time <= ?4)",
);

// The hand-written `IN (...)` lists above must be exactly `?5..?(4 + EXTERNAL_ID_CHUNK)`, and the
// filters plus one chunk must fit the sandbox's bind-parameter cap.
const _: () = assert!(4 + EXTERNAL_ID_CHUNK <= MAX_BIND_PARAMS as usize);
const _: () = assert!(in_list_binds_are(
    EXTERNAL_ITEMS_SQL.0,
    5,
    EXTERNAL_ID_CHUNK
));
const _: () = assert!(in_list_binds_are(
    EXTERNAL_EVENTS_SQL.0,
    5,
    EXTERNAL_ID_CHUNK
));

/// `true` iff the first `IN (` list in `sql` is exactly `?first, ?first+1, .., ?first+count-1`.
const fn in_list_binds_are(sql: &str, first: usize, count: usize) -> bool {
    let b = sql.as_bytes();
    let pat = b"IN (";
    let mut pos = 0;
    loop {
        if pos + pat.len() > b.len() {
            return false;
        }
        let mut j = 0;
        while j < pat.len() && b[pos + j] == pat[j] {
            j += 1;
        }
        pos += 1;
        if j == pat.len() {
            pos += pat.len() - 1;
            break;
        }
    }
    let mut n = 0;
    while n < count {
        if n > 0 {
            if pos >= b.len() || b[pos] != b',' {
                return false;
            }
            pos += 1;
            while pos < b.len() && b[pos] == b' ' {
                pos += 1;
            }
        }
        if pos >= b.len() || b[pos] != b'?' {
            return false;
        }
        pos += 1;
        let digits = pos;
        let mut value = 0usize;
        while pos < b.len() && b[pos].is_ascii_digit() {
            value = value * 10 + (b[pos] - b'0') as usize;
            pos += 1;
        }
        if pos == digits || value != first + n {
            return false;
        }
        n += 1;
    }
    pos < b.len() && b[pos] == b')'
}

/// Fetch every external candidate ONLY through the per-request `SandboxedReadHandle`, applying the
/// same `include_*`, `kind`, Pin and caller-session filters as the lexical path (`SRC-05`, `RT-43`).
///
/// Unparseable, nonexistent, out-of-scope, tainted, quarantined, retired, shadowed, tombstoned and
/// purged IDs are simply not returned, so they are dropped without any observable difference.
pub(super) fn revalidate_external_candidates<'c>(
    handle: &SandboxedReadHandle,
    opts: &RetrieveOptions<'c>,
) -> Result<Vec<(RawCandidate, &'c ExternalCandidate)>, KernelError> {
    if opts.external_candidates.is_empty() {
        return Ok(Vec::new());
    }
    let by_id: BTreeMap<&str, &'c ExternalCandidate> = opts
        .external_candidates
        .iter()
        .map(|cand| (cand.id.as_str(), cand))
        .collect();
    let ids = opts.external_candidates.iter().map(|cand| cand.id.as_str());
    let rows = fetch_visible_rows(handle, opts, ids)?;
    Ok(rows
        .into_iter()
        .filter_map(|raw| {
            let cand = by_id.get(raw.id.as_str()).copied()?;
            Some((raw, cand))
        })
        .collect())
}

/// Re-read `ids` ONLY through `scoped_items` / `scoped_events` with every lexical-path filter
/// (`include_*`, `kind`, Pin exclusion, caller Session, `since` / `until`), chunked under the bind
/// cap (`SRC-05`, `SRC-08a`, `RT-43`, `RT-47`). IDs that are malformed, invisible, or filtered
/// out are simply absent from the result: callers can never observe why.
pub(super) fn fetch_visible_rows<'i>(
    handle: &SandboxedReadHandle,
    opts: &RetrieveOptions<'_>,
    ids: impl IntoIterator<Item = &'i str>,
) -> Result<Vec<RawCandidate>, KernelError> {
    let mut event_ids: Vec<&str> = Vec::new();
    let mut item_ids: Vec<&str> = Vec::new();
    for id in ids {
        if opts.include_events && EventId::parse(id).is_ok() {
            event_ids.push(id);
        } else if opts.include_items && ItemId::parse(id).is_ok() {
            item_ids.push(id);
        }
    }

    let mut rows: Vec<RawCandidate> = Vec::new();
    let kind = opts.kind.map_or(Value::Null, |k| Value::Text(k.to_owned()));
    let (since_opt, until_opt) = opts.window_binds();
    let since = since_opt.map_or(Value::Null, Value::Integer);
    let until = until_opt.map_or(Value::Null, Value::Integer);
    if !item_ids.is_empty() {
        let mut stmt = handle.prepare_trusted(EXTERNAL_ITEMS_SQL)?;
        let excl_pins = Value::Integer(i64::from(opts.exclude_pinned_items));
        for chunk in item_ids.chunks(EXTERNAL_ID_CHUNK) {
            let binds = chunk_binds(
                kind.clone(),
                excl_pins.clone(),
                since.clone(),
                until.clone(),
                chunk,
            );
            for row in stmt.query_map(params_from_iter(binds), |r| map_item_row(r, false))? {
                rows.push(row?);
            }
        }
    }
    if !event_ids.is_empty() {
        let mut stmt = handle.prepare_trusted(EXTERNAL_EVENTS_SQL)?;
        let excl_sid = opts
            .exclude_session_id
            .map_or(Value::Null, |sid| Value::Text(sid.as_str().to_owned()));
        for chunk in event_ids.chunks(EXTERNAL_ID_CHUNK) {
            let binds = chunk_binds(
                kind.clone(),
                excl_sid.clone(),
                since.clone(),
                until.clone(),
                chunk,
            );
            for row in stmt.query_map(params_from_iter(binds), |r| map_event_row(r, false))? {
                rows.push(row?);
            }
        }
    }
    Ok(rows)
}

/// `[?1, ?2, ?3, ?4, ids..., NULL padding]` for one revalidation chunk (`NULL` never matches `IN`).
fn chunk_binds(
    first: Value,
    second: Value,
    since: Value,
    until: Value,
    ids: &[&str],
) -> Vec<Value> {
    let mut binds = Vec::with_capacity(4 + EXTERNAL_ID_CHUNK);
    binds.push(first);
    binds.push(second);
    binds.push(since);
    binds.push(until);
    binds.extend(ids.iter().map(|id| Value::Text((*id).to_owned())));
    binds.resize(4 + EXTERNAL_ID_CHUNK, Value::Null);
    binds
}
