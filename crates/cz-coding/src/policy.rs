//! Coding-vertical policy injected into `cz-core` through `KernelConfig` seams (`PRV-07`).

use std::path::PathBuf;

use cz_core::{EchoMarker, KernelConfig, ScoringProfile};

/// Kind bonuses that rank curated coding knowledge (`anti_pattern`, `warning`, `rule`) and
/// high-signal Events (`file_change`, `contract`, `outcome`) above generic hits (`SRC-03`).
pub fn coding_scoring_profile() -> ScoringProfile {
    ScoringProfile {
        item_base_bonus: 0.10,
        item_kind_bonuses: ["anti_pattern", "warning", "rule"]
            .into_iter()
            .map(|kind| (kind.to_owned(), 0.08))
            .collect(),
        event_base_bonus: 0.0,
        event_kind_bonuses: ["file_change", "contract", "outcome"]
            .into_iter()
            .map(|kind| (kind.to_owned(), 0.04))
            .collect(),
        mmr_lambda: 0.70,
        min_semantic_similarity: 0.55,
        use_scope_local_idf: false,
    }
}

/// Echo markers for every block this vertical (and its predecessors) injects into a transcript,
/// in strip order: Recall Card wrappers first, then the paired and legacy single-comment TOC forms
/// (`ING-02`).
pub fn coding_echo_markers() -> Vec<EchoMarker> {
    vec![
        EchoMarker::XmlTag {
            tag: "mem-recall".to_owned(),
        },
        EchoMarker::XmlTag {
            tag: "cozilla-recall".to_owned(),
        },
        EchoMarker::XmlTag {
            tag: "memkernel-recall".to_owned(),
        },
        EchoMarker::XmlTag {
            tag: "debrief-recall".to_owned(),
        },
        EchoMarker::HtmlCommentBlock {
            label: "MEM L0 TOC".to_owned(),
        },
        EchoMarker::HtmlCommentSingle {
            label: "MEMKERNEL L0 TOC".to_owned(),
        },
    ]
}

/// Install the coding `ScoringProfile` and echo markers on an existing `KernelConfig`.
pub fn apply_coding_policy(mut config: KernelConfig) -> KernelConfig {
    config.scoring_profile = coding_scoring_profile();
    config.echo_markers = coding_echo_markers();
    config
}

/// `KernelConfig::for_db` with the coding policy applied.
pub fn coding_kernel_config(db_path: impl Into<PathBuf>) -> KernelConfig {
    apply_coding_policy(KernelConfig::for_db(db_path))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::BTreeMap;

    #[test]
    #[allow(clippy::unwrap_used)]
    fn coding_policy_matches_v3_defaults() {
        let config = coding_kernel_config("unused.db");
        assert_eq!(coding_scoring_profile(), config.scoring_profile);
        assert_eq!(coding_echo_markers(), config.echo_markers);
        assert_eq!(
            config.echo_markers,
            [
                EchoMarker::xml_tag("mem-recall").unwrap(),
                EchoMarker::xml_tag("cozilla-recall").unwrap(),
                EchoMarker::xml_tag("memkernel-recall").unwrap(),
                EchoMarker::xml_tag("debrief-recall").unwrap(),
                EchoMarker::html_comment_block("MEM L0 TOC").unwrap(),
                EchoMarker::html_comment_single("MEMKERNEL L0 TOC").unwrap(),
            ]
        );
        let profile = &config.scoring_profile;
        assert_eq!(profile.item_base_bonus, 0.10);
        assert_eq!(profile.event_base_bonus, 0.0);
        assert_eq!(profile.mmr_lambda, crate::GatePolicy::default().mmr_lambda);
        assert_eq!(
            profile.item_kind_bonuses,
            BTreeMap::from([
                ("anti_pattern".to_owned(), 0.08),
                ("rule".to_owned(), 0.08),
                ("warning".to_owned(), 0.08),
            ])
        );
        assert_eq!(
            profile.event_kind_bonuses,
            BTreeMap::from([
                ("contract".to_owned(), 0.04),
                ("file_change".to_owned(), 0.04),
                ("outcome".to_owned(), 0.04),
            ])
        );
        profile.validate().unwrap();
        assert_eq!(config.echo_markers.len(), 6);
    }
}
