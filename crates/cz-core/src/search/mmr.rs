//! Greedy lexical MMR diversification shared by live search and Gate/replay (`SRC-04`).

use std::cmp::Ordering;

use super::ScoredCandidate;
use crate::tokenizer::jaccard_similarity;

/// Ranking and tie-breaking key shared by live search MMR and Gate/replay MMR.
#[derive(Clone, Copy, Debug)]
pub struct MmrKey<'a> {
    /// Positive-is-better relevance score.
    pub score: f64,
    /// Scope depth (`0` = primary); lower wins ties.
    pub scope_depth: usize,
    /// Record ID; lexicographically lower wins remaining ties.
    pub id: &'a str,
}

impl MmrKey<'_> {
    /// Deterministic ranking comparator: `score DESC`, `scope_depth ASC`, `id ASC`.
    pub(crate) fn cmp_rank(&self, other: &Self) -> Ordering {
        other
            .score
            .total_cmp(&self.score)
            .then_with(|| self.scope_depth.cmp(&other.scope_depth))
            .then_with(|| self.id.cmp(other.id))
    }
}

/// Apply greedy lexical MMR diversification over index space (`SRC-04` step 2).
pub fn select_mmr_indices<'a, K, S>(
    count: usize,
    limit: usize,
    lambda: f64,
    key_at: K,
    similarity: S,
) -> Vec<usize>
where
    K: Fn(usize) -> MmrKey<'a>,
    S: Fn(usize, usize) -> f64,
{
    let target = limit.min(count);
    if target == 0 {
        return Vec::new();
    }

    let mut selected_indices: Vec<usize> = Vec::with_capacity(target);
    let mut chosen = vec![false; count];

    // First candidate is argmax by MmrKey::cmp_rank (index 0 when pre-sorted).
    let first = (0..count)
        .min_by(|&a, &b| key_at(a).cmp_rank(&key_at(b)))
        .unwrap_or(0);
    selected_indices.push(first);
    chosen[first] = true;

    while selected_indices.len() < target {
        let mut best_idx: Option<usize> = None;
        let mut best_mmr = f64::NEG_INFINITY;

        for (i, &is_chosen) in chosen.iter().enumerate() {
            if is_chosen {
                continue;
            }
            let key_i = key_at(i);
            let max_sim = selected_indices
                .iter()
                .map(|&s_idx| similarity(i, s_idx))
                .fold(0.0_f64, f64::max);
            let mmr = lambda * key_i.score - (1.0 - lambda) * max_sim;

            let is_better = match best_idx {
                None => true,
                Some(b_idx) => {
                    if (mmr - best_mmr).abs() > 1e-12 {
                        mmr > best_mmr
                    } else {
                        key_i.cmp_rank(&key_at(b_idx)) == Ordering::Less
                    }
                }
            };
            if is_better {
                best_mmr = mmr;
                best_idx = Some(i);
            }
        }

        if let Some(idx) = best_idx {
            chosen[idx] = true;
            selected_indices.push(idx);
        } else {
            break;
        }
    }

    selected_indices
}

/// Deterministic aggregation / list / counting / ordering cues (`SRC-07` step 4), matched as whole
/// lowercase word sequences so `"every"` never fires inside `"everything"`.
const AGGREGATION_CUES: [&str; 14] = [
    "list all",
    "list every",
    "how many",
    "count of",
    "count all",
    "every",
    "in order",
    "chronological",
    "chronologically",
    "timeline",
    "all decisions",
    "all migrations",
    "all events",
    "all items",
];

/// Whether `query` asks for every matching record (a list, a count or an ordering), so Jaccard
/// diversity suppression must not drop repeated matches (`SRC-07`, `MmrMode::Auto`).
pub(crate) fn query_has_aggregation_cue(query: &str) -> bool {
    let normalized = query
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let padded = format!(" {normalized} ");
    AGGREGATION_CUES
        .iter()
        .any(|cue| padded.contains(&format!(" {cue} ")))
}

/// Apply greedy lexical MMR diversification (`SRC-04` step 2).
pub(crate) fn select_mmr(
    candidates: &[ScoredCandidate],
    limit: usize,
    lambda: f64,
) -> Vec<ScoredCandidate> {
    select_mmr_indices(
        candidates.len(),
        limit,
        lambda,
        |i| MmrKey {
            score: candidates[i].hit.score,
            scope_depth: candidates[i].hit.scope_depth,
            id: &candidates[i].hit.id,
        },
        |i, j| jaccard_similarity(&candidates[i].word_set, &candidates[j].word_set),
    )
    .into_iter()
    .map(|i| candidates[i].clone())
    .collect()
}

#[cfg(test)]
mod tests {
    use super::query_has_aggregation_cue;

    #[test]
    fn aggregation_cues_match_whole_word_phrases_case_insensitively() {
        for q in [
            "List all migrations",
            "please LIST EVERY decision",
            "how many deploys happened?",
            "count of failed builds",
            "count all rollbacks",
            "every release",
            "what happened, in order",
            "chronological summary",
            "describe chronologically",
            "build timeline",
            "all decisions about auth",
            "all migrations",
            "all events today",
            "all items tagged x",
            "List-all the things",
        ] {
            assert!(query_has_aggregation_cue(q), "{q}");
        }
    }

    #[test]
    fn non_aggregation_queries_do_not_match() {
        for q in [
            "",
            "release checklist",
            "everything about auth",
            "everyone shipped",
            "recount of votes",
            "ordering service",
            "in orders table",
            "timelines",
            "list the decisions",
            "how much memory",
        ] {
            assert!(!query_has_aggregation_cue(q), "{q}");
        }
    }
}
