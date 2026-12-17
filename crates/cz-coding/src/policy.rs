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

    /// Until core flips `for_db` to neutral defaults, the coding policy must equal what core
    /// currently bakes in, value for value and marker for marker.
    #[test]
    fn coding_policy_equals_current_core_defaults() {
        let core = KernelConfig::for_db("unused.db");
        assert_eq!(coding_scoring_profile(), core.scoring_profile);
        assert_eq!(coding_echo_markers(), core.echo_markers);
        for marker in coding_echo_markers() {
            assert!(marker.validate().is_ok(), "{marker:?}");
        }
        let applied = coding_kernel_config("unused.db");
        assert_eq!(applied.scoring_profile, core.scoring_profile);
        assert_eq!(applied.echo_markers, core.echo_markers);
        assert!(applied.scoring_profile.validate().is_ok());
    }
}
