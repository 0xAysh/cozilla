//! Safe FTS5 `MATCH` expression construction with the `SRC-01` 50%-df drop.

use std::collections::BTreeSet;

use rusqlite::{OptionalExtension, params};

use super::{MAX_FTS_QUERY_TERMS, MIN_ROWS_FOR_DF_DROP};
use crate::error::KernelError;
use crate::sandbox::{SandboxedReadHandle, TrustedSql};
use crate::tokenizer::{fts5_escape_term, fts5_phrase_for_compound};

/// Safe FTS5 `MATCH` expression plus the scope-local statistics scope-local IDF needs (`SRC-01`).
pub(super) struct FtsMatch {
    /// `phrases` joined with ` OR `.
    pub(super) expr: String,
    /// Quoted FTS5 phrases (compound `code_tokens` first, then kept `raw_terms`), `<= 24`.
    pub(super) phrases: Vec<String>,
    /// Rows visible in the scoped view of this table (`N_local`).
    pub(super) total_rows: i64,
}

pub(super) fn build_fts5_match_expr(
    handle: &SandboxedReadHandle,
    raw_terms: &[String],
    code_tokens: &[String],
    is_items: bool,
) -> Result<Option<FtsMatch>, KernelError> {
    // Strictly scope-local corpus size via `scoped_items` / `scoped_events` so sibling scopes
    // never leak document-frequency statistics across isolation boundaries (`SRC-01`).
    let total_rows: i64 = if is_items {
        handle
            .prepare_trusted(TrustedSql("SELECT COUNT(*) FROM scoped_items"))?
            .query_row([], |r| r.get(0))?
    } else {
        handle
            .prepare_trusted(TrustedSql("SELECT COUNT(*) FROM scoped_events"))?
            .query_row([], |r| r.get(0))?
    };

    let mut exprs: Vec<String> = Vec::new();
    let mut seen_canonical: BTreeSet<String> = BTreeSet::new();

    // Compound code_tokens as FTS5 phrases first (SRC-01).
    for tok in code_tokens {
        if let Some(phrase) = fts5_phrase_for_compound(tok) {
            let canon = canonical_fts_meaning(tok);
            if seen_canonical.insert(canon) {
                exprs.push(phrase);
                if exprs.len() >= MAX_FTS_QUERY_TERMS {
                    return Ok(Some(FtsMatch {
                        expr: exprs.join(" OR "),
                        phrases: exprs,
                        total_rows,
                    }));
                }
            }
        }
    }

    // Filter high-DF terms (>50% of visible scoped rows) via SQLite's own Porter-stemmed FTS5
    // joined against `scoped_items` / `scoped_events` (`LIMIT 1 OFFSET total_rows / 2`).
    let mut high_df_stmt = if total_rows >= MIN_ROWS_FOR_DF_DROP {
        Some(handle.prepare_trusted(TrustedSql(if is_items {
            "SELECT 1
             FROM items_fts f
             JOIN scoped_items i ON i.id = f.id
             WHERE items_fts MATCH ?1
             LIMIT 1 OFFSET ?2"
        } else {
            "SELECT 1
             FROM events_fts f
             JOIN scoped_events e ON e.id = f.id
             WHERE events_fts MATCH ?1
             LIMIT 1 OFFSET ?2"
        }))?)
    } else {
        None
    };
    let df_offset = total_rows / 2;

    let mut kept_terms: Vec<String> = Vec::new();
    let mut fallback_terms: Vec<String> = Vec::new();
    let mut df_checks = 0usize;
    let max_df_checks = MAX_FTS_QUERY_TERMS * 2;
    for term in raw_terms {
        if exprs.len() + kept_terms.len() >= MAX_FTS_QUERY_TERMS {
            break;
        }
        let Some(escaped) = fts5_escape_term(term) else {
            continue;
        };
        let canon = canonical_fts_meaning(term);
        if canon.is_empty() || !seen_canonical.insert(canon) {
            continue;
        }
        fallback_terms.push(escaped.clone());

        let too_common = if let Some(ref mut stmt) = high_df_stmt
            && df_checks < max_df_checks
        {
            df_checks += 1;
            stmt.query_row(params![&escaped, df_offset], |_| Ok(()))
                .optional()?
                .is_some()
        } else {
            false
        };

        if !too_common {
            kept_terms.push(escaped);
        }
    }

    let source_terms = if kept_terms.is_empty() && exprs.is_empty() {
        fallback_terms
    } else {
        kept_terms
    };

    for t in source_terms {
        exprs.push(t);
        if exprs.len() >= MAX_FTS_QUERY_TERMS {
            break;
        }
    }

    if exprs.is_empty() {
        Ok(None)
    } else {
        Ok(Some(FtsMatch {
            expr: exprs.join(" OR "),
            phrases: exprs,
            total_rows,
        }))
    }
}

/// Normalize a term/compound into its canonical FTS5 alphanumeric token sequence to prevent duplicate MATCH clauses.
pub(super) fn canonical_fts_meaning(tok: &str) -> String {
    tok.split(|c: char| !c.is_alphanumeric())
        .filter(|p| !p.is_empty())
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join(" ")
}
