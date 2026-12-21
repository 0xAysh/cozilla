//! Sandboxed caller-supplied read-only SQL (`Kernel::query_sql`, `VS-06`, `SBX-02`..`SBX-04`).
//!
//! The armed `QuerySqlHandle` (authorizer + progress handler) lives in `sandbox`; this module
//! validates the request, prepares exactly one statement, rejects `EXPLAIN` and non-read-only
//! statements, steps rows under the row and byte caps, and scrubs the view nonce from every error.

use rusqlite::ErrorCode;
use rusqlite::types::ValueRef;
use serde_json::{Number, Value};

use crate::error::KernelError;
use crate::kernel::{Kernel, validate_as_of};
use crate::sandbox::{ItemTemporalFilter, QuerySqlHandle, hex_lower};
use crate::seams::{Clock, Entropy, WorkspaceFs};
use crate::traces::{self, CommitReadTraceParams, ReadTracePayload};
use crate::types::{QuerySqlRequest, QuerySqlResponse};
use crate::verify_invariant;

/// Maximum caller SQL length in UTF-8 bytes (`CON-13`, `SBX-01` `SQL_LENGTH`).
pub(crate) const MAX_QUERY_SQL_BYTES: usize = 16_384;
/// Maximum rows returned (`SBX-04`).
pub(crate) const MAX_QUERY_ROWS: usize = 50;
/// Maximum serialized UTF-8 bytes of the full JSON response (`SBX-04`, `CON-13`).
pub(crate) const MAX_QUERY_BYTES: usize = 16_384;
/// Execution timeout enforced by the progress handler (`SBX-04`).
pub(crate) const QUERY_TIMEOUT_MS: u64 = 500;
/// Conservative worst-case overhead of the `QuerySqlResponse` JSON envelope other than `columns`
/// and row contents (reserving 24 bytes for `elapsed_ms` and 29 bytes for `trace_id` so the final
/// serialized response never exceeds `MAX_QUERY_BYTES`).
const RESPONSE_ENVELOPE_OVERHEAD: usize =
    r#"{"columns":,"rows":[],"row_count":50,"truncated":false,"elapsed_ms":,"trace_id":""}"#.len()
        + 24
        + 29;

/// Capped result of one sandboxed statement.
pub(crate) struct QueryOutput {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    pub truncated: bool,
}

/// Reject empty/whitespace, NUL-bearing, or oversized SQL before any connection is opened.
pub(crate) fn validate_sql(sql: &str) -> Result<(), KernelError> {
    if sql.trim().is_empty() {
        return Err(KernelError::InvalidInput("SQL query is empty".to_owned()));
    }
    if sql.contains('\0') {
        return Err(KernelError::InvalidInput(
            "SQL query must not contain NUL bytes".to_owned(),
        ));
    }
    if sql.len() > MAX_QUERY_SQL_BYTES {
        return Err(KernelError::InvalidInput(format!(
            "SQL query exceeds {MAX_QUERY_SQL_BYTES} UTF-8 bytes"
        )));
    }
    Ok(())
}

/// End-to-end orchestration of `Kernel::query_sql` (`VS-06`, `SBX-02`..`SBX-04`, `ENG-04`).
pub(crate) fn run_query_sql<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    req: QuerySqlRequest,
) -> Result<QuerySqlResponse, KernelError> {
    let start_us = kernel.clock().monotonic_us();
    validate_sql(&req.sql)?;
    validate_as_of(req.as_of)?;
    // `as_of` only re-dates `scoped_items` (and the Item endpoints of `scoped_links`) (`STO-11`).
    let temporal = ItemTemporalFilter::for_request(req.as_of, false, kernel.clock().now_ms());
    let (handle, resolved) =
        kernel.open_read_handle_at(&req.scope_chain, req.ctx.binding(), temporal)?;
    let monotonic = kernel.clock().monotonic_reader();
    let handle = handle.arm_for_query_sql(monotonic, QUERY_TIMEOUT_MS)?;
    let output = execute(&handle, &req.sql)?;
    drop(handle);
    let elapsed_ms = kernel.clock().monotonic_us().saturating_sub(start_us) as f64 / 1000.0;
    let row_count = output.rows.len();

    let primary_scope = resolved
        .first()
        .map(|(s, _)| s)
        .unwrap_or(&req.scope_chain.primary);
    let mut conn = kernel.lock_writer()?;
    let (trace_id, _) = traces::commit_read_trace(
        &mut conn,
        CommitReadTraceParams {
            scope_id: primary_scope,
            channel: req.ctx.channel(),
            model_id: &kernel.config().default_model_id,
            session_id: req.ctx.session_id(),
            emitted_ids: Vec::new(),
            payload: ReadTracePayload::Query {
                row_count,
                truncated: output.truncated,
            },
            start_us,
        },
        kernel.clock(),
        kernel.entropy(),
    )?;

    let response = QuerySqlResponse {
        columns: output.columns,
        rows: output.rows,
        row_count,
        truncated: output.truncated,
        elapsed_ms,
        trace_id,
    };
    let response_bytes = serde_json::to_string(&response)?.len();
    verify_invariant!(
        response_bytes <= MAX_QUERY_BYTES,
        "query_sql response serializes to {response_bytes} bytes (> {MAX_QUERY_BYTES})"
    );
    Ok(response)
}

/// Execute one caller statement on an armed handle; every error is nonce-scrubbed (`SBX-04`).
pub(crate) fn execute(handle: &QuerySqlHandle, sql: &str) -> Result<QueryOutput, KernelError> {
    let result = execute_unscrubbed(handle, sql);
    match result {
        Ok(out) => {
            verify_invariant!(
                out.rows.len() <= MAX_QUERY_ROWS,
                "query_sql returned {} rows (> {MAX_QUERY_ROWS})",
                out.rows.len()
            );
            let cols_bytes = serde_json::to_string(&out.columns)?.len();
            let rows_bytes = serde_json::to_string(&out.rows)?.len();
            let full_upper_bound =
                RESPONSE_ENVELOPE_OVERHEAD + cols_bytes + rows_bytes.saturating_sub(2);
            verify_invariant!(
                full_upper_bound <= MAX_QUERY_BYTES,
                "query_sql output bound {full_upper_bound} bytes (> {MAX_QUERY_BYTES})"
            );
            Ok(out)
        }
        Err(err) => {
            let scrubbed = map_message(err, |m| handle.scrub(m));
            verify_invariant!(
                !handle.leaks_nonce(&scrubbed.to_string()),
                "query_sql error string leaked the view nonce"
            );
            Err(scrubbed)
        }
    }
}

fn execute_unscrubbed(handle: &QuerySqlHandle, sql: &str) -> Result<QueryOutput, KernelError> {
    if handle.leaks_nonce(sql) {
        return Err(KernelError::SandboxDenied(
            "SQL must not reference private sandbox views".to_owned(),
        ));
    }
    let mut stmt = handle.prepare_untrusted(sql).map_err(classify)?;
    if stmt.is_explain() != 0 {
        return Err(KernelError::SandboxDenied(
            "EXPLAIN statements are not allowed".to_owned(),
        ));
    }
    if !stmt.readonly() {
        return Err(KernelError::SandboxDenied(
            "non-read-only statements are not allowed".to_owned(),
        ));
    }

    let columns: Vec<String> = stmt.column_names().map(|c| handle.scrub(c)).collect();
    let column_count = columns.len();
    let cols_bytes = serde_json::to_string(&columns)?.len();
    // Account for the full serialized `QuerySqlResponse` JSON (columns, metadata, and `rows` array)
    // so the wire payload never exceeds `MAX_QUERY_BYTES` (`SBX-04`, `CON-13`, `ENG-04`).
    let mut bytes = RESPONSE_ENVELOPE_OVERHEAD + cols_bytes;
    if bytes > MAX_QUERY_BYTES {
        return Err(KernelError::SandboxDenied(format!(
            "query column headers exceed {MAX_QUERY_BYTES}-byte JSON output cap"
        )));
    }

    let mut rows_iter = stmt.query([]).map_err(classify)?;
    let mut rows: Vec<Vec<Value>> = Vec::new();
    let mut truncated = false;
    while let Some(row) = rows_iter.next().map_err(classify)? {
        if rows.len() == MAX_QUERY_ROWS {
            truncated = true;
            break;
        }
        let mut values = Vec::with_capacity(column_count);
        for idx in 0..column_count {
            values.push(value_to_json(row.get_ref(idx).map_err(classify)?));
        }
        let added = serde_json::to_string(&values)?.len() + usize::from(!rows.is_empty());
        if bytes + added > MAX_QUERY_BYTES {
            truncated = true;
            break;
        }
        bytes += added;
        rows.push(values);
    }

    Ok(QueryOutput {
        columns,
        rows,
        truncated,
    })
}

fn value_to_json(value: ValueRef<'_>) -> Value {
    match value {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => Value::from(i),
        ValueRef::Real(f) => Number::from_f64(f).map_or(Value::Null, Value::Number),
        ValueRef::Text(b) => Value::String(String::from_utf8_lossy(b).into_owned()),
        ValueRef::Blob(b) => Value::String(hex_lower(b)),
    }
}

/// `true` for SQLite authorizer refusals reported as a generic `SQLITE_ERROR`
/// (for example `not authorized to use function: randomblob`).
fn is_authorizer_message(msg: &str) -> bool {
    msg.starts_with("not authorized") || msg.contains("is prohibited")
}

fn classify_sqlite(code: ErrorCode, msg: String) -> KernelError {
    match code {
        ErrorCode::AuthorizationForStatementDenied | ErrorCode::ReadOnly => {
            KernelError::SandboxDenied(msg)
        }
        ErrorCode::OperationInterrupted => KernelError::QueryTimeout(format!(
            "query exceeded the {QUERY_TIMEOUT_MS} ms execution timeout"
        )),
        ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked => KernelError::Busy(msg),
        ErrorCode::Unknown
        | ErrorCode::TooBig
        | ErrorCode::ConstraintViolation
        | ErrorCode::TypeMismatch => {
            if is_authorizer_message(&msg) {
                KernelError::SandboxDenied(msg)
            } else {
                KernelError::InvalidInput(msg)
            }
        }
        _ => KernelError::Storage(msg),
    }
}

/// Map a `rusqlite` error from caller SQL onto the canonical `CON-12` codes.
fn classify(err: rusqlite::Error) -> KernelError {
    match err {
        rusqlite::Error::MultipleStatement => {
            KernelError::SandboxDenied("multi-statement SQL is not allowed".to_owned())
        }
        rusqlite::Error::Empty => KernelError::InvalidInput("SQL query is empty".to_owned()),
        rusqlite::Error::InvalidParameterCount(..) => {
            KernelError::InvalidInput("bound parameters are not supported in query_sql".to_owned())
        }
        rusqlite::Error::SqliteFailure(e, msg) => {
            classify_sqlite(e.code, msg.unwrap_or_else(|| e.to_string()))
        }
        // Never echo the caller SQL back (`SqlInputError`'s `Display` embeds it).
        rusqlite::Error::SqlInputError {
            error, msg, offset, ..
        } => classify_sqlite(error.code, format!("{msg} at offset {offset}")),
        other => KernelError::Storage(other.to_string()),
    }
}

/// Rebuild `err` with `f` applied to its message, preserving the variant (and so its wire code).
fn map_message(err: KernelError, f: impl Fn(&str) -> String) -> KernelError {
    match err {
        KernelError::InvalidInput(m) => KernelError::InvalidInput(f(&m)),
        KernelError::Conflict(m) => KernelError::Conflict(f(&m)),
        KernelError::ScopeNotFound(m) => KernelError::ScopeNotFound(f(&m)),
        KernelError::ItemNotFound(m) => KernelError::ItemNotFound(f(&m)),
        KernelError::EventNotFound(m) => KernelError::EventNotFound(f(&m)),
        KernelError::TraceNotFound(m) => KernelError::TraceNotFound(f(&m)),
        KernelError::LinkNotFound(m) => KernelError::LinkNotFound(f(&m)),
        KernelError::ScopeCycle(m) => KernelError::ScopeCycle(f(&m)),
        KernelError::LineageCycle(m) => KernelError::LineageCycle(f(&m)),
        KernelError::PrivilegeViolation(m) => KernelError::PrivilegeViolation(f(&m)),
        KernelError::Unauthorized(m) => KernelError::Unauthorized(f(&m)),
        KernelError::SandboxDenied(m) => KernelError::SandboxDenied(f(&m)),
        KernelError::QueryTimeout(m) => KernelError::QueryTimeout(f(&m)),
        KernelError::BudgetExceeded(m) => KernelError::BudgetExceeded(f(&m)),
        KernelError::PayloadTooLarge(m) => KernelError::PayloadTooLarge(f(&m)),
        KernelError::Busy(m) => KernelError::Busy(f(&m)),
        KernelError::InvariantViolation(m) => KernelError::InvariantViolation(f(&m)),
        KernelError::Storage(m) => KernelError::Storage(f(&m)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_sql_rejects_empty_nul_and_oversized_input() {
        assert!(matches!(
            validate_sql(""),
            Err(KernelError::InvalidInput(_))
        ));
        assert!(matches!(
            validate_sql(" \n\t"),
            Err(KernelError::InvalidInput(_))
        ));
        assert!(matches!(
            validate_sql("SELECT 1\0"),
            Err(KernelError::InvalidInput(_))
        ));
        let at_cap = format!("SELECT 1{}", " ".repeat(MAX_QUERY_SQL_BYTES - 8));
        assert_eq!(at_cap.len(), MAX_QUERY_SQL_BYTES);
        assert!(validate_sql(&at_cap).is_ok());
        let over = format!("{at_cap} ");
        assert!(matches!(
            validate_sql(&over),
            Err(KernelError::InvalidInput(_))
        ));
    }

    #[test]
    fn blob_and_non_finite_values_convert_to_json_safely() {
        assert_eq!(
            value_to_json(ValueRef::Blob(&[0xde, 0xad])),
            Value::from("dead")
        );
        assert_eq!(value_to_json(ValueRef::Real(f64::NAN)), Value::Null);
        assert_eq!(value_to_json(ValueRef::Integer(-3)), Value::from(-3));
        assert_eq!(
            value_to_json(ValueRef::Text(b"a\xffb")),
            Value::from("a\u{fffd}b")
        );
    }
}
