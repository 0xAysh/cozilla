//! Reciprocal Rank Fusion of revalidated external candidates with the lexical ranking (`SRC-05`).

use std::collections::BTreeMap;

use super::{LexicalRow, RawCandidate, bm25_norm};
use crate::types::ExternalCandidate;

/// RRF smoothing constant and fusion weights (`SRC-05`).
const RRF_K: f64 = 60.0;
const W_LEX: f64 = 1.0;
const W_VEC: f64 = 1.0;
/// Largest possible `rrf_raw` (lexical and semantic rank `1`), the `SRC-05` normalizer.
const RRF_MAX: f64 = W_LEX / (RRF_K + 1.0) + W_VEC / (RRF_K + 1.0);
/// Share of `sem_norm` given to normalized RRF; the rest is raw `similarity` (`SRC-05`).
const RRF_SHARE: f64 = 0.65;
const SIMILARITY_SHARE: f64 = 0.35;

/// Output of RRF fusion: `sem_norm` for externally matched lexical rows, and the semantic-only rows.
pub(super) struct SemanticFusion {
    pub(super) semantic_norm_by_id: BTreeMap<String, f64>,
    pub(super) semantic_only: Vec<(RawCandidate, f64)>,
}

/// Reciprocal Rank Fusion of revalidated external candidates with the lexical ranking (`SRC-05`).
///
/// `r_lex` ranks lexical rows by `(FTS5 before fallback, bm25_norm DESC, id ASC)`; `r_vec` ranks the
/// surviving external candidates (after revalidation and the `min_semantic_similarity` drop of
/// semantic-only ones) by `(rank ASC, id ASC)`, so a dropped ID never shifts another's rank.
pub(super) fn fuse_semantic(
    lexical: &[LexicalRow],
    external: Vec<(RawCandidate, &ExternalCandidate)>,
    min_semantic_similarity: f64,
) -> SemanticFusion {
    let mut fusion = SemanticFusion {
        semantic_norm_by_id: BTreeMap::new(),
        semantic_only: Vec::new(),
    };
    if external.is_empty() {
        return fusion;
    }

    let mut lex_order: Vec<(bool, f64, &str)> = lexical
        .iter()
        .map(|row| (!row.fts, bm25_norm(row.raw.raw_bm25), row.raw.id.as_str()))
        .collect();
    lex_order.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| b.1.total_cmp(&a.1))
            .then_with(|| a.2.cmp(b.2))
    });
    let r_lex: BTreeMap<&str, usize> = lex_order
        .iter()
        .enumerate()
        .map(|(i, (_, _, id))| (*id, i + 1))
        .collect();

    let mut survivors: Vec<(RawCandidate, &ExternalCandidate)> = external
        .into_iter()
        .filter(|(raw, cand)| {
            r_lex.contains_key(raw.id.as_str()) || cand.similarity >= min_semantic_similarity
        })
        .collect();
    survivors.sort_by(|a, b| a.1.rank.cmp(&b.1.rank).then_with(|| a.1.id.cmp(&b.1.id)));

    for (i, (raw, cand)) in survivors.into_iter().enumerate() {
        let r_vec = (i + 1) as f64;
        let lex_rank = r_lex.get(raw.id.as_str()).copied();
        let mut rrf_raw = 0.0;
        if let Some(r) = lex_rank {
            rrf_raw += W_LEX / (RRF_K + r as f64);
        }
        rrf_raw += W_VEC / (RRF_K + r_vec);
        let semantic_norm =
            (rrf_raw / RRF_MAX * RRF_SHARE + SIMILARITY_SHARE * cand.similarity).min(1.0);
        if lex_rank.is_some() {
            fusion.semantic_norm_by_id.insert(raw.id, semantic_norm);
        } else {
            fusion.semantic_only.push((raw, semantic_norm));
        }
    }
    fusion
}
