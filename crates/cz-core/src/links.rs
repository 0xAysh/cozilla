//! Scoped typed `Links` (`STO-12`, `CON-06`, `M4b`): validated, taint-refusing, idempotent writes
//! and reads strictly through the sandboxed `scoped_links` view, plus the `ING-06` entity-mention
//! insert used by untainted ingest.

use rusqlite::{OptionalExtension, Row, Transaction, params};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::KernelError;
use crate::kernel::{Kernel, validate_as_of};
use crate::sandbox::{ItemTemporalFilter, TrustedSql};
use crate::sanitize::{EchoStripper, ensure_meta_depth, redact_secrets_json};
use crate::scopes::validate_scope_in_binding;
use crate::seams::{Clock, Entropy, WorkspaceFs};
use crate::sessions::is_session_tainted_in_tx;
use crate::types::{
    EpochMs, EventId, ItemId, LinkId, LinkInput, LinkRecord, ListLinksRequest, ScopeId, TrustTier,
    UpsertLinksRequest, encode_ulid,
};

/// Maximum edges per `upsert_links` call (`CON-13`).
const MAX_UPSERT_LINKS: usize = 64;
/// Maximum edges per `list_links` call (`CON-13`).
const MAX_LIST_LINKS: usize = 200;
/// Maximum `rel` length in bytes (`CON-02` §2.2 `CHECK`).
const MAX_REL_BYTES: usize = 64;
/// Maximum `src_id` / `dst_id` length in bytes.
const MAX_ENDPOINT_BYTES: usize = 256;
/// Maximum serialized, sanitized `meta_json` in bytes (`CON-13`).
const MAX_LINK_META_BYTES: usize = 4 * 1024;
/// Upper weight bound (`CON-02` §2.2 `CHECK (weight > 0.0 AND weight <= 1000.0)`).
const MAX_WEIGHT: f64 = 1000.0;

/// The relation of `ING-06` automatic entity-mention links (`SRC-08a`).
pub(crate) const MENTIONS_REL: &str = "mentions";

/// One edge after `CON-13` validation and `ING-02`/`ING-03` meta sanitization.
pub(crate) struct ValidLink {
    src_id: String,
    rel: String,
    dst_id: String,
    weight: f64,
    meta_json: String,
}

/// `rel`: `1..=64` ASCII `[a-z0-9_:-]`, Rust-enforced like `anchors.verifier` (`STO-12`).
fn validate_rel(rel: &str) -> Result<(), KernelError> {
    let ok = !rel.is_empty()
        && rel.len() <= MAX_REL_BYTES
        && rel.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b':' | b'-')
        });
    if ok {
        Ok(())
    } else {
        Err(KernelError::InvalidInput(format!(
            "link rel must be 1..={MAX_REL_BYTES} ASCII [a-z0-9_:-]"
        )))
    }
}

/// An endpoint must be a valid `EventId`, `ItemId`, or canonical entity key (`entity:<key>`),
/// trimmed, `<= 256` bytes, and free of control characters (`STO-12`).
fn validate_endpoint(id: &str, what: &str) -> Result<(), KernelError> {
    if id.is_empty()
        || id.trim() != id
        || id.len() > MAX_ENDPOINT_BYTES
        || id.chars().any(char::is_control)
    {
        return Err(KernelError::InvalidInput(format!(
            "link {what} must be non-empty, trimmed, <= {MAX_ENDPOINT_BYTES} bytes, and \
             free of control characters"
        )));
    }
    if id.starts_with("ev_") {
        EventId::parse(id)?;
        return Ok(());
    }
    if id.starts_with("it_") {
        ItemId::parse(id)?;
        return Ok(());
    }
    if let Some(rest) = id.strip_prefix(crate::entity_mentions::ENTITY_PREFIX)
        && !rest.is_empty()
        && !rest.chars().any(char::is_whitespace)
    {
        return Ok(());
    }
    Err(KernelError::InvalidInput(format!(
        "link {what} must be an EventId, ItemId, or canonical entity:<key>"
    )))
}

fn validate_link_input(input: &LinkInput, echo: &EchoStripper) -> Result<ValidLink, KernelError> {
    validate_endpoint(&input.src_id, "src_id")?;
    validate_endpoint(&input.dst_id, "dst_id")?;
    validate_rel(&input.rel)?;
    if !input.weight.is_finite() || input.weight <= 0.0 || input.weight > MAX_WEIGHT {
        return Err(KernelError::InvalidInput(format!(
            "link weight must be finite and in (0.0, {MAX_WEIGHT}]"
        )));
    }
    if !input.meta.is_object() {
        return Err(KernelError::InvalidInput(
            "link meta must be a JSON object".to_owned(),
        ));
    }
    // Depth first: the recursive sanitizers below must never see an unreadable value (`CON-13`).
    ensure_meta_depth(&input.meta, "link meta")?;
    let (meta, _) = redact_secrets_json(&echo.strip_json(&input.meta))?;
    let meta_json = serde_json::to_string(&meta)?;
    if meta_json.len() > MAX_LINK_META_BYTES {
        return Err(KernelError::InvalidInput(format!(
            "link meta_json exceeds {MAX_LINK_META_BYTES} bytes"
        )));
    }
    Ok(ValidLink {
        src_id: input.src_id.clone(),
        rel: input.rel.clone(),
        dst_id: input.dst_id.clone(),
        weight: input.weight,
        meta_json,
    })
}

pub(crate) fn validate_links(
    inputs: &[LinkInput],
    echo: &EchoStripper,
) -> Result<Vec<ValidLink>, KernelError> {
    if inputs.len() > MAX_UPSERT_LINKS {
        return Err(KernelError::InvalidInput(format!(
            "upsert_links accepts at most {MAX_UPSERT_LINKS} links"
        )));
    }
    inputs
        .iter()
        .map(|input| validate_link_input(input, echo))
        .collect()
}

const LINK_COLUMNS: &str =
    "id, scope_id, src_id, rel, dst_id, trust_tier, weight, meta_json, created_at";

/// Decode one `LINK_COLUMNS` row; undecodable stored `meta_json` reads back as `null` (`CON-13`).
fn row_to_link_record(row: &Row<'_>) -> rusqlite::Result<Result<LinkRecord, KernelError>> {
    let id: String = row.get(0)?;
    let scope: String = row.get(1)?;
    let src_id: String = row.get(2)?;
    let rel: String = row.get(3)?;
    let dst_id: String = row.get(4)?;
    let trust: String = row.get(5)?;
    let weight: f64 = row.get(6)?;
    let meta_raw: String = row.get(7)?;
    let created_at: i64 = row.get(8)?;
    Ok((|| {
        Ok(LinkRecord {
            id: LinkId::parse(id)?,
            scope_id: ScopeId::parse(scope)?,
            src_id,
            rel,
            dst_id,
            trust_tier: TrustTier::parse_db(&trust)?,
            weight,
            meta: serde_json::from_str(&meta_raw).unwrap_or(Value::Null),
            created_at: EpochMs(created_at),
        })
    })())
}

fn read_link_in_tx(tx: &Transaction<'_>, id: &str) -> Result<LinkRecord, KernelError> {
    tx.query_row(
        &format!("SELECT {LINK_COLUMNS} FROM links WHERE id = ?1"),
        params![id],
        row_to_link_record,
    )?
}

/// Upsert one validated edge on the active (non-tombstoned) `(scope_id, src_id, rel, dst_id)`.
///
/// A same-or-higher-trust writer refreshes `weight` / `meta` and never lowers `trust_tier`; a
/// `provisional` writer leaves an existing `trusted` edge untouched.
fn upsert_one(
    tx: &Transaction<'_>,
    scope_id: &ScopeId,
    link: ValidLink,
    trust: TrustTier,
    now_ms: EpochMs,
    clock: &dyn Clock,
    entropy: &dyn Entropy,
) -> Result<LinkRecord, KernelError> {
    let existing: Option<(String, String)> = tx
        .query_row(
            "SELECT l.id, l.trust_tier
             FROM links l
             LEFT JOIN tombstones t ON t.target_id = l.id
             WHERE l.scope_id = ?1 AND l.src_id = ?2 AND l.rel = ?3 AND l.dst_id = ?4
               AND t.target_id IS NULL
               AND l.trust_tier != 'tainted'
             ORDER BY l.created_at ASC, l.id ASC
             LIMIT 1",
            params![scope_id.as_str(), link.src_id, link.rel, link.dst_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((id, stored_trust)) = existing {
        let stored_trust = TrustTier::parse_db(&stored_trust)?;
        if trust >= stored_trust {
            tx.execute(
                "UPDATE links SET weight = ?2, meta_json = ?3, trust_tier = ?4 WHERE id = ?1",
                params![id, link.weight, link.meta_json, trust.as_str()],
            )?;
        }
        return read_link_in_tx(tx, &id);
    }
    let id = LinkId::generate(clock, entropy);
    tx.execute(
        "INSERT INTO links(id, scope_id, src_id, rel, dst_id, trust_tier, weight, meta_json,
                           created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            id.as_str(),
            scope_id.as_str(),
            link.src_id,
            link.rel,
            link.dst_id,
            trust.as_str(),
            link.weight,
            link.meta_json,
            now_ms.0
        ],
    )?;
    read_link_in_tx(tx, id.as_str())
}

/// Deterministic ULID for the `mentions` edge `event_id → key`: the commit time plus 80 bits of
/// `SHA-256("cz-mention-link\0" || event_id || "\0" || key)`.
///
/// Ingest must not draw from the shared `Entropy` stream for its automatic edges: every ID minted
/// after an ingest (Items, Traces, ...) would shift, breaking the Sim-seeded byte-identical
/// fixtures (`VER-05`). Event IDs are unique and keys are deduplicated per Event, so the edges of
/// one store never collide.
fn mention_link_id(now_ms: EpochMs, event_id: &EventId, key: &str) -> Result<LinkId, KernelError> {
    let mut hasher = Sha256::new();
    hasher.update(b"cz-mention-link\0");
    hasher.update(event_id.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(key.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    let mut payload = [0u8; 10];
    payload.copy_from_slice(&digest[..10]);
    LinkId::parse(format!("lk_{}", encode_ulid(now_ms, payload)))
}

/// The `mentions` edges of one freshly inserted Event (`ING-06`, `SRC-08a`).
pub(crate) struct EntityMentions<'a> {
    pub scope_id: &'a ScopeId,
    pub event_id: &'a EventId,
    pub entity_keys: &'a [String],
    /// The Event's effective (never tainted) Trust Tier, inherited by its edges.
    pub trust: TrustTier,
}

/// `ING-06` / `SRC-08a`: insert one `mentions` edge (`weight = 1.0`, `meta = {}`) from a freshly
/// inserted untainted Event to each extracted `entity:<norm>` key, inside the ingest transaction.
pub(crate) fn insert_entity_mentions_in_tx(
    tx: &Transaction<'_>,
    mentions: EntityMentions<'_>,
    now_ms: EpochMs,
) -> Result<(), KernelError> {
    let EntityMentions {
        scope_id,
        event_id,
        entity_keys,
        trust,
    } = mentions;
    crate::verify_invariant!(
        trust != TrustTier::Tainted,
        "tainted Events must never populate links"
    );
    let mut stmt = tx.prepare(
        "INSERT INTO links(id, scope_id, src_id, rel, dst_id, trust_tier, weight, meta_json,
                           created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1.0, '{}', ?7)",
    )?;
    for key in entity_keys {
        let id = mention_link_id(now_ms, event_id, key)?;
        stmt.execute(params![
            id.as_str(),
            scope_id.as_str(),
            event_id.as_str(),
            MENTIONS_REL,
            key,
            trust.as_str(),
            now_ms.0
        ])?;
    }
    Ok(())
}

/// `?1` src filter, `?2` dst filter, `?3` rel filter (all nullable), `?4` limit.
const SQL_LIST_LINKS: &str = "SELECT id, scope_id, src_id, rel, dst_id, trust_tier, weight,
        meta_json, created_at
 FROM scoped_links
 WHERE (?1 IS NULL OR src_id = ?1) AND (?2 IS NULL OR dst_id = ?2) AND (?3 IS NULL OR rel = ?3)
 ORDER BY scope_depth ASC, created_at ASC, id ASC
 LIMIT ?4";

impl<C: Clock, F: WorkspaceFs, E: Entropy> Kernel<C, F, E> {
    /// Upsert `<= 64` typed edges into one bound Scope (`STO-12`, `CON-06`).
    ///
    /// Validates every edge before any write (`rel` charset, finite `weight` in `(0, 1000]`,
    /// sanitized object `meta <= 4 KiB`, well-formed endpoints), then inside one `BEGIN IMMEDIATE`
    /// checks the Scope Binding and refuses a tainted Session or tainted Channel with
    /// `ERR_PRIVILEGE_VIOLATION` before writing anything. Returns one record per input edge.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for out-of-contract edges, `PrivilegeViolation` for a Scope outside
    /// `ctx.binding()` or a tainted writer, and storage errors.
    pub fn upsert_links(&self, req: UpsertLinksRequest) -> Result<Vec<LinkRecord>, KernelError> {
        let validated = validate_links(&req.links, self.echo())?;
        let mut conn = self.lock_writer()?;
        let now_ms = self.clock().now_ms();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let records = self.upsert_links_in_tx(&tx, &req, validated, now_ms)?;
        tx.commit()?;
        Ok(records)
    }

    pub(crate) fn upsert_links_in_tx(
        &self,
        tx: &Transaction<'_>,
        req: &UpsertLinksRequest,
        validated: Vec<ValidLink>,
        now_ms: EpochMs,
    ) -> Result<Vec<LinkRecord>, KernelError> {
        validate_scope_in_binding(tx, &req.scope_id, req.ctx.binding())?;
        let session_tainted = match req.ctx.session_id() {
            Some(sid) => is_session_tainted_in_tx(tx, sid)?,
            None => false,
        };
        let trust = self
            .config()
            .channel_trust
            .classify(req.ctx.channel(), req.ctx.author_id());
        if session_tainted || trust == TrustTier::Tainted {
            return Err(KernelError::PrivilegeViolation(
                "tainted sessions and channels cannot write links".to_owned(),
            ));
        }
        let mut records = Vec::with_capacity(validated.len());
        for link in validated {
            records.push(upsert_one(
                tx,
                &req.scope_id,
                link,
                trust,
                now_ms,
                self.clock(),
                self.entropy(),
            )?);
        }
        Ok(records)
    }

    /// List `<= 200` edges strictly through `scoped_links` (`STO-12`): Scope chain, Trust Tier,
    /// Tombstones on the edge and both endpoints, endpoint visibility (`RT-47`), and CoW shadowing.
    /// Ordered by `(scope_depth ASC, created_at ASC, id ASC)`.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for a `limit` outside `1..=200`, a malformed filter, or a negative `as_of`;
    /// `PrivilegeViolation` when `scope_chain` does not narrow `ctx.binding()`.
    pub fn list_links(&self, req: ListLinksRequest) -> Result<Vec<LinkRecord>, KernelError> {
        if !(1..=MAX_LIST_LINKS).contains(&req.limit) {
            return Err(KernelError::InvalidInput(format!(
                "list_links limit must be in 1..={MAX_LIST_LINKS}"
            )));
        }
        if let Some(src) = &req.src_id {
            validate_endpoint(src, "src_id")?;
        }
        if let Some(dst) = &req.dst_id {
            validate_endpoint(dst, "dst_id")?;
        }
        if let Some(rel) = &req.rel {
            validate_rel(rel)?;
        }
        validate_as_of(req.as_of)?;
        let temporal = ItemTemporalFilter::for_request(
            req.as_of,
            req.include_historical,
            self.clock().now_ms(),
        );
        let (handle, _resolved) =
            self.open_read_handle_at(&req.scope_chain, req.ctx.binding(), temporal)?;
        let limit = i64::try_from(req.limit).unwrap_or(i64::MAX);
        handle.read_snapshot(|| {
            let mut stmt = handle.prepare_trusted(TrustedSql(SQL_LIST_LINKS))?;
            let rows = stmt.query_map(
                params![req.src_id, req.dst_id, req.rel, limit],
                row_to_link_record,
            )?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row??);
            }
            Ok(out)
        })
    }
}
