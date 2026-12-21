//! `RecallReranker`: the caller-supplied, zero-ML rescoring seam (`SRC-08b`, `CON-06a`, `M4b`).
//!
//! `cz-core` never runs a model (`INV-05`); a sidecar such as `cz-embed` implements this trait
//! with a local cross-encoder. The Kernel invokes it strictly AFTER `SandboxedReadHandle`
//! revalidation and Origin Root dedup, over at most [`MAX_RERANK_CANDIDATES`] candidates, and
//! BEFORE MMR / `sort_by` / packing.

use std::collections::BTreeMap;

use super::{ScoredCandidate, cmp_score_desc};
use crate::error::KernelError;

/// Candidates handed to a reranker per search (`CON-13`).
pub(crate) const MAX_RERANK_CANDIDATES: usize = 80;

/// One revalidated, deduplicated candidate offered to a [`RecallReranker`].
#[derive(Clone, Debug, PartialEq)]
pub struct RerankCandidate {
    /// `EventId` / `ItemId` string.
    pub id: String,
    /// Title text.
    pub title: String,
    /// Body text (compact when the request asked for compact output).
    pub body: String,
    /// The Kernel's `SRC-03` score before reranking.
    pub base_score: f64,
}

/// A reranker's relevance for one candidate: finite and in `0.0..=1.0`.
#[derive(Clone, Debug, PartialEq)]
pub struct RerankScore {
    /// Candidate ID; IDs the Kernel did not offer are ignored (zero existence oracle, `RT-47`).
    pub id: String,
    /// Calibrated relevance in `0.0..=1.0`.
    pub relevance: f64,
}

/// Caller-supplied rescoring of revalidated recall candidates (`SRC-08b`).
pub trait RecallReranker: Send + Sync {
    /// Score `candidates` for `query`. Omitted candidates rank as relevance `0.0`; returning no
    /// score for any offered candidate leaves the Kernel's own ranking in place.
    ///
    /// # Errors
    ///
    /// Any error aborts the search with that error.
    fn rerank(
        &self,
        query: &str,
        candidates: &[RerankCandidate],
    ) -> Result<Vec<RerankScore>, KernelError>;
}

/// Rerank the best-first `pool` in place: keep the top [`MAX_RERANK_CANDIDATES`], blend relevance
/// with `scope_bonus`, `kind_bonus`, `trust_mult` and `anchor_mult`, and re-sort. Returns whether
/// the reranker scored anything.
///
/// # Errors
///
/// The reranker's own error, or `InvalidInput` when an offered candidate receives a non-finite,
/// out-of-range, or duplicate relevance.
pub(crate) fn apply_reranker(
    reranker: &dyn RecallReranker,
    query: &str,
    pool: &mut Vec<ScoredCandidate>,
) -> Result<bool, KernelError> {
    if pool.is_empty() {
        return Ok(false);
    }
    let offer_len = pool.len().min(MAX_RERANK_CANDIDATES);
    let offered: Vec<RerankCandidate> = pool[..offer_len]
        .iter()
        .map(|c| RerankCandidate {
            id: c.hit.id.clone(),
            title: c.hit.title.clone(),
            body: c.hit.body.clone(),
            base_score: c.hit.score,
        })
        .collect();
    let scores = reranker.rerank(query, &offered)?;

    let mut relevance: BTreeMap<&str, f64> = BTreeMap::new();
    for score in &scores {
        // Unknown IDs are ignored exactly like absent ones: no error, no existence signal.
        let Some(offer) = offered.iter().find(|o| o.id == score.id) else {
            continue;
        };
        if !score.relevance.is_finite() || !(0.0..=1.0).contains(&score.relevance) {
            return Err(KernelError::InvalidInput(
                "reranker relevance must be finite and in 0.0..=1.0".to_owned(),
            ));
        }
        if relevance
            .insert(offer.id.as_str(), score.relevance)
            .is_some()
        {
            return Err(KernelError::InvalidInput(
                "reranker returned a candidate more than once".to_owned(),
            ));
        }
    }
    if relevance.is_empty() {
        return Ok(false);
    }

    pool.truncate(offer_len);
    let blended: Vec<f64> = pool
        .iter()
        .map(|c| {
            let rel = relevance.get(c.hit.id.as_str()).copied().unwrap_or(0.0);
            (rel + c.hit.scope_bonus + c.hit.kind_bonus) * c.hit.trust_mult * c.hit.anchor_mult
        })
        .collect();
    for (cand, score) in pool.iter_mut().zip(blended) {
        cand.hit.score = score;
    }
    pool.sort_by(cmp_score_desc);
    Ok(true)
}
