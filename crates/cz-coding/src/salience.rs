//! Opt-in `item_utility` salience: a bounded ACT-R/FSRS-style ranking multiplier derived from
//! `$0` outcome counters (`SRC-08b`, `TRC-02b`, `CUR-05`).
//!
//! Pure and deterministic over `EpochMs`: no I/O, no randomness, no clock reads. Callers fetch the
//! counters through `Kernel::get_item_utility` and pass `kernel.clock().now_ms()`.
//!
//! The multiplier is `1 + boost - demotion`, clamped to `[min_mult, max_mult]`:
//!
//! - **Boost** (proven useful Items): `(max_mult - 1) * strength * retrievability`, where
//!   `strength = 1 - exp(-uses / use_saturation)` over `uses = cited + helped`, and
//!   `retrievability` is the FSRS power forgetting curve `(1 + 19/81 * t / S)^-0.5` over the time
//!   `t` since `last_useful_at` (`R(S) = 0.9`). Stability `S = base_stability_ms *
//!   (1 + stability_growth)^(uses - 1)` grows monotonically with every useful outcome, so
//!   repeatedly useful Items decay much more slowly (spaced repetition).
//! - **Demotion** (repeatedly ignored or `hurt` Items), scaled by trust (provisional `1.0`, trusted
//!   `trusted_demotion_scale`):
//!   - `hurt`: `hurt_weight * hurt / (hurt + uses) * (1 - exp(-hurt / hurt_saturation))`;
//!   - shown-but-ignored, once `shown >= min_shown_for_decay`:
//!     `ignored_weight * (1 - min(1, uses / shown)) * (1 - exp(-(shown - min_shown + 1) /
//!     ignore_saturation)) * 2^(-t_shown / ignored_half_life_ms)`, so stale ignore evidence fades.
//!
//! An unobserved Item (all counters zero) maps to exactly `1.0`, so enabling salience on a store
//! with no outcome history changes no score bit.

use cz_core::{EpochMs, ItemUtility, KernelError, TrustTier};

/// FSRS forgetting-curve factor: `R(t, S) = (1 + FACTOR * t / S)^DECAY`, with `R(S, S) = 0.9`.
const FSRS_FACTOR: f64 = 19.0 / 81.0;
/// FSRS forgetting-curve exponent.
const FSRS_DECAY: f64 = -0.5;
/// Stability stops growing after this many useful outcomes (keeps `S` finite for any `u64`).
const MAX_STABILITY_USES: u64 = 32;

const DAY_MS: u64 = 86_400_000;

/// Opt-in utility salience parameters (`SRC-08b`, `CUR-05`). Validate with [`Self::validate`];
/// [`utility_salience_multiplier`] treats an invalid configuration as neutral (`1.0`).
#[derive(Clone, Debug, PartialEq)]
pub struct SalienceConfig {
    /// Lower multiplier bound, in `(0.0, 1.0]`.
    pub min_mult: f64,
    /// Upper multiplier bound, finite and `>= 1.0`.
    pub max_mult: f64,
    /// FSRS stability of an Item with one useful outcome, in ms (`> 0`).
    pub base_stability_ms: u64,
    /// Multiplicative stability growth per additional useful outcome (finite, `>= 0.0`).
    pub stability_growth: f64,
    /// Useful outcomes at which boost strength reaches `1 - 1/e` (finite, `> 0.0`).
    pub use_saturation: f64,
    /// Minimum `shown_count` before shown-but-ignored demotion applies (`>= 1`).
    pub min_shown_for_decay: u64,
    /// Ignored shows past the threshold at which ignore strength reaches `1 - 1/e`
    /// (finite, `> 0.0`).
    pub ignore_saturation: f64,
    /// Half-life of shown-but-ignored evidence since `last_shown_at`, in ms (`> 0`).
    pub ignored_half_life_ms: u64,
    /// Maximum shown-but-ignored demotion, in `[0.0, 1.0]`.
    pub ignored_weight: f64,
    /// Maximum `hurt` demotion, in `[0.0, 1.0]`.
    pub hurt_weight: f64,
    /// `hurt` outcomes at which hurt strength reaches `1 - 1/e` (finite, `> 0.0`).
    pub hurt_saturation: f64,
    /// Demotion scale for `trusted` Items relative to `provisional` ones, in `[0.0, 1.0]`.
    pub trusted_demotion_scale: f64,
}

impl Default for SalienceConfig {
    fn default() -> Self {
        Self {
            min_mult: 0.50,
            max_mult: 1.25,
            base_stability_ms: 7 * DAY_MS,
            stability_growth: 1.0,
            use_saturation: 2.0,
            min_shown_for_decay: 3,
            ignore_saturation: 3.0,
            ignored_half_life_ms: 14 * DAY_MS,
            ignored_weight: 0.30,
            hurt_weight: 0.50,
            hurt_saturation: 1.0,
            trusted_demotion_scale: 0.50,
        }
    }
}

fn invalid(message: String) -> KernelError {
    KernelError::InvalidInput(message)
}

fn check_unit(name: &str, value: f64) -> Result<(), KernelError> {
    if value.is_finite() && (0.0..=1.0).contains(&value) {
        Ok(())
    } else {
        Err(invalid(format!(
            "salience {name} must be finite and in 0.0..=1.0, got {value}"
        )))
    }
}

fn check_positive(name: &str, value: f64) -> Result<(), KernelError> {
    if value.is_finite() && value > 0.0 {
        Ok(())
    } else {
        Err(invalid(format!(
            "salience {name} must be finite and > 0.0, got {value}"
        )))
    }
}

impl SalienceConfig {
    /// Reject non-finite or out-of-range knobs.
    ///
    /// # Errors
    ///
    /// `InvalidInput` naming the first offending field.
    pub fn validate(&self) -> Result<(), KernelError> {
        if !(self.min_mult.is_finite() && self.min_mult > 0.0 && self.min_mult <= 1.0) {
            return Err(invalid(format!(
                "salience min_mult must be finite and in (0.0, 1.0], got {}",
                self.min_mult
            )));
        }
        if !(self.max_mult.is_finite() && self.max_mult >= 1.0) {
            return Err(invalid(format!(
                "salience max_mult must be finite and >= 1.0, got {}",
                self.max_mult
            )));
        }
        if self.base_stability_ms == 0 {
            return Err(invalid("salience base_stability_ms must be > 0".to_owned()));
        }
        if self.ignored_half_life_ms == 0 {
            return Err(invalid(
                "salience ignored_half_life_ms must be > 0".to_owned(),
            ));
        }
        if self.min_shown_for_decay == 0 {
            return Err(invalid(
                "salience min_shown_for_decay must be >= 1".to_owned(),
            ));
        }
        if !(self.stability_growth.is_finite() && self.stability_growth >= 0.0) {
            return Err(invalid(format!(
                "salience stability_growth must be finite and >= 0.0, got {}",
                self.stability_growth
            )));
        }
        check_positive("use_saturation", self.use_saturation)?;
        check_positive("ignore_saturation", self.ignore_saturation)?;
        check_positive("hurt_saturation", self.hurt_saturation)?;
        check_unit("ignored_weight", self.ignored_weight)?;
        check_unit("hurt_weight", self.hurt_weight)?;
        check_unit("trusted_demotion_scale", self.trusted_demotion_scale)
    }
}

/// Non-negative milliseconds from `since` to `now`; a future `since` (clock skew) saturates to `0`.
fn elapsed_ms(now: EpochMs, since: EpochMs) -> f64 {
    now.0.saturating_sub(since.0).max(0) as f64
}

/// `1 - exp(-x / saturation)`: `0` at `x = 0`, strictly increasing, `< 1`.
fn saturate(x: f64, saturation: f64) -> f64 {
    1.0 - (-x / saturation).exp()
}

/// FSRS stability after `uses >= 1` useful outcomes (capped exponent keeps it finite).
fn stability_ms(uses: u64, config: &SalienceConfig) -> f64 {
    let reviews = uses.clamp(1, MAX_STABILITY_USES) - 1;
    let growth = (1.0 + config.stability_growth).powi(i32::try_from(reviews).unwrap_or(0));
    config.base_stability_ms as f64 * growth
}

/// FSRS retrievability `(1 + FACTOR * t / S)^DECAY` in `(0.0, 1.0]`.
fn retrievability(elapsed: f64, stability: f64) -> f64 {
    (1.0 + FSRS_FACTOR * elapsed / stability).powf(FSRS_DECAY)
}

/// Bounded salience multiplier for one Item's outcome counters (`SRC-08b`, `TRC-02b`, `CUR-05`).
///
/// Returns exactly `1.0` for an unobserved Item or an invalid `config`; otherwise a finite value
/// in `[config.min_mult, config.max_mult]`. `trust` scales only the demotion: `Trusted` Items are
/// demoted by `trusted_demotion_scale` of what an equally ignored or `hurt` `Provisional` Item is.
pub fn utility_salience_multiplier(
    utility: &ItemUtility,
    trust: TrustTier,
    now_ms: EpochMs,
    config: &SalienceConfig,
) -> f64 {
    if config.validate().is_err() {
        return 1.0;
    }
    let uses_count = utility.cited_count.saturating_add(utility.helped_count);
    let uses = uses_count as f64;
    let shown = utility.shown_count as f64;
    let hurt = utility.hurt_count as f64;

    let mut boost = 0.0;
    if uses_count > 0
        && let Some(last_useful) = utility.last_useful_at
    {
        let strength = saturate(uses, config.use_saturation);
        let recall = retrievability(
            elapsed_ms(now_ms, last_useful),
            stability_ms(uses_count, config),
        );
        boost = (config.max_mult - 1.0) * strength * recall;
    }

    let mut demotion = 0.0;
    if utility.hurt_count > 0 {
        demotion +=
            config.hurt_weight * (hurt / (hurt + uses)) * saturate(hurt, config.hurt_saturation);
    }
    if utility.shown_count >= config.min_shown_for_decay {
        let ignored_share = 1.0 - (uses / shown).min(1.0);
        let excess = (utility.shown_count - config.min_shown_for_decay) as f64 + 1.0;
        let recency = utility.last_shown_at.map_or(1.0, |last_shown| {
            0.5_f64.powf(elapsed_ms(now_ms, last_shown) / config.ignored_half_life_ms as f64)
        });
        demotion += config.ignored_weight
            * ignored_share
            * saturate(excess, config.ignore_saturation)
            * recency;
    }
    if trust == TrustTier::Trusted {
        demotion *= config.trusted_demotion_scale;
    }

    if boost == 0.0 && demotion == 0.0 {
        return 1.0;
    }
    let mult = 1.0 + boost - demotion;
    if mult.is_finite() {
        mult.clamp(config.min_mult, config.max_mult)
    } else {
        1.0
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use cz_core::ItemId;

    use super::*;

    const NOW: i64 = 1_765_000_000_000;
    const DAY: i64 = 86_400_000;

    fn utility(shown: u64, cited: u64, helped: u64, hurt: u64) -> ItemUtility {
        ItemUtility {
            item_id: ItemId::parse("it_01JFZ0000000000000000000AA").unwrap(),
            shown_count: shown,
            cited_count: cited,
            helped_count: helped,
            hurt_count: hurt,
            last_shown_at: (shown > 0).then_some(EpochMs(NOW)),
            last_useful_at: (cited > 0 || helped > 0).then_some(EpochMs(NOW)),
        }
    }

    fn mult(u: &ItemUtility, trust: TrustTier, now: i64) -> f64 {
        utility_salience_multiplier(u, trust, EpochMs(now), &SalienceConfig::default())
    }

    #[test]
    fn default_config_is_valid() {
        SalienceConfig::default().validate().unwrap();
    }

    #[test]
    fn unobserved_items_are_exactly_neutral() {
        for trust in [TrustTier::Trusted, TrustTier::Provisional] {
            let u = utility(0, 0, 0, 0);
            assert_eq!(mult(&u, trust, NOW).to_bits(), 1.0_f64.to_bits());
            assert_eq!(
                mult(&u, trust, NOW + 400 * DAY).to_bits(),
                1.0_f64.to_bits()
            );
            // Shown fewer times than the decay threshold, never used: still neutral.
            let barely = utility(2, 0, 0, 0);
            assert_eq!(mult(&barely, trust, NOW).to_bits(), 1.0_f64.to_bits());
        }
    }

    #[test]
    fn useful_items_get_a_bounded_monotonic_boost() {
        let mut prev = 1.0;
        for uses in 1..=12u64 {
            let m = mult(&utility(uses, uses, 0, 0), TrustTier::Trusted, NOW);
            assert!(m > prev, "uses={uses}: {m} <= {prev}");
            assert!(m <= 1.25);
            prev = m;
        }
        // `helped` counts like `cited`.
        let cited = mult(&utility(2, 2, 0, 0), TrustTier::Trusted, NOW);
        let helped = mult(&utility(2, 0, 2, 0), TrustTier::Trusted, NOW);
        let both = mult(&utility(2, 2, 2, 0), TrustTier::Trusted, NOW);
        assert_eq!(cited.to_bits(), helped.to_bits());
        assert!(both > cited);
        // Saturates at, and never exceeds, `max_mult`.
        let saturated = mult(&utility(1_000, 1_000, 1_000, 0), TrustTier::Trusted, NOW);
        assert!((saturated - 1.25).abs() < 1e-9, "{saturated}");
    }

    #[test]
    fn boost_decays_over_time_and_repeated_use_decays_slower() {
        let once = utility(1, 1, 0, 0);
        let often = utility(6, 3, 3, 0);
        let mut prev_once = f64::INFINITY;
        for days in [0, 1, 7, 30, 180, 3_650] {
            let m = mult(&once, TrustTier::Trusted, NOW + days * DAY);
            assert!(m < prev_once || days == 0, "day {days}");
            assert!(m > 1.0, "boost stays positive, only fades: {m}");
            prev_once = m;
        }
        // FSRS: one useful outcome retains 90% of its boost after `base_stability_ms` (7 days).
        let fresh = mult(&once, TrustTier::Trusted, NOW) - 1.0;
        let week = mult(&once, TrustTier::Trusted, NOW + 7 * DAY) - 1.0;
        assert!((week / fresh - 0.9).abs() < 1e-9, "{}", week / fresh);

        // Stability grows with uses: the frequently useful Item keeps a larger share of its boost.
        let share = |u: &ItemUtility, days: i64| {
            (mult(u, TrustTier::Trusted, NOW + days * DAY) - 1.0)
                / (mult(u, TrustTier::Trusted, NOW) - 1.0)
        };
        for days in [7, 30, 180] {
            assert!(share(&often, days) > share(&once, days), "day {days}");
        }
        assert!(
            stability_ms(6, &SalienceConfig::default())
                > stability_ms(1, &SalienceConfig::default())
        );
    }

    #[test]
    fn shown_but_ignored_items_are_demoted_and_recover_slowly() {
        let ignored = utility(8, 0, 0, 0);
        let m = mult(&ignored, TrustTier::Provisional, NOW);
        assert!((0.5..1.0).contains(&m), "{m}");
        // More ignored shows demote further.
        let more = mult(&utility(20, 0, 0, 0), TrustTier::Provisional, NOW);
        assert!(more < m);
        // A mostly useful Item shown as often is not demoted below neutral.
        let useful = mult(&utility(8, 8, 0, 0), TrustTier::Provisional, NOW);
        assert!(useful > 1.0);
        // Ignore evidence fades as the Item goes unshown (half-life 14 days).
        let later = mult(&ignored, TrustTier::Provisional, NOW + 14 * DAY);
        assert!(later > m && later < 1.0);
        assert!(((1.0 - later) / (1.0 - m) - 0.5).abs() < 1e-9);
    }

    #[test]
    fn hurt_items_are_demoted_and_useful_outcomes_offset_it() {
        let hurt = mult(&utility(1, 0, 0, 1), TrustTier::Provisional, NOW);
        assert!((0.5..1.0).contains(&hurt), "{hurt}");
        let hurt_more = mult(&utility(1, 0, 0, 3), TrustTier::Provisional, NOW);
        assert!(hurt_more < hurt);
        let mixed = mult(&utility(1, 0, 3, 1), TrustTier::Provisional, NOW);
        assert!(mixed > hurt);
        // Hurt demotion does not fade with time: it is explicit negative feedback.
        let later = mult(
            &utility(1, 0, 0, 1),
            TrustTier::Provisional,
            NOW + 365 * DAY,
        );
        assert!(later <= hurt + 1e-12);
    }

    #[test]
    fn provisional_items_are_demoted_harder_than_trusted_ones() {
        for u in [
            utility(8, 0, 0, 0),
            utility(1, 0, 0, 2),
            utility(4, 0, 0, 1),
        ] {
            let trusted = mult(&u, TrustTier::Trusted, NOW);
            let provisional = mult(&u, TrustTier::Provisional, NOW);
            assert!(provisional < trusted, "{u:?}");
            assert!(trusted < 1.0);
            assert!((1.0 - trusted - 0.5 * (1.0 - provisional)).abs() < 1e-9);
        }
        // Trust never scales the boost.
        let u = utility(3, 3, 0, 0);
        assert_eq!(
            mult(&u, TrustTier::Trusted, NOW).to_bits(),
            mult(&u, TrustTier::Provisional, NOW).to_bits()
        );
    }

    #[test]
    fn extreme_inputs_stay_finite_and_clamped() {
        let config = SalienceConfig::default();
        let extremes = [
            utility(u64::MAX, u64::MAX, u64::MAX, u64::MAX),
            utility(u64::MAX, 0, 0, 0),
            utility(0, 0, 0, u64::MAX),
            utility(0, u64::MAX, 0, 0),
            ItemUtility {
                last_useful_at: Some(EpochMs(i64::MAX)),
                last_shown_at: Some(EpochMs(i64::MIN)),
                ..utility(5, 5, 5, 5)
            },
            ItemUtility {
                last_useful_at: None,
                last_shown_at: None,
                ..utility(7, 3, 0, 0)
            },
        ];
        for u in &extremes {
            for trust in [
                TrustTier::Trusted,
                TrustTier::Provisional,
                TrustTier::Tainted,
            ] {
                for now in [i64::MIN, -1, 0, NOW, i64::MAX] {
                    let m = utility_salience_multiplier(u, trust, EpochMs(now), &config);
                    assert!(m.is_finite(), "{u:?} {now}");
                    assert!((0.5..=1.25).contains(&m), "{u:?} {now}: {m}");
                }
            }
        }
        // A future `last_useful_at` (clock skew) saturates elapsed time to zero: full boost.
        let skewed = ItemUtility {
            last_useful_at: Some(EpochMs(NOW + 30 * DAY)),
            ..utility(1, 1, 0, 0)
        };
        assert_eq!(
            mult(&skewed, TrustTier::Trusted, NOW).to_bits(),
            mult(&utility(1, 1, 0, 0), TrustTier::Trusted, NOW).to_bits()
        );
    }

    #[test]
    fn invalid_configs_are_rejected_and_treated_as_neutral() {
        let base = SalienceConfig::default();
        let bad = [
            SalienceConfig {
                min_mult: 0.0,
                ..base.clone()
            },
            SalienceConfig {
                min_mult: 1.5,
                ..base.clone()
            },
            SalienceConfig {
                min_mult: f64::NAN,
                ..base.clone()
            },
            SalienceConfig {
                max_mult: 0.9,
                ..base.clone()
            },
            SalienceConfig {
                max_mult: f64::INFINITY,
                ..base.clone()
            },
            SalienceConfig {
                base_stability_ms: 0,
                ..base.clone()
            },
            SalienceConfig {
                ignored_half_life_ms: 0,
                ..base.clone()
            },
            SalienceConfig {
                min_shown_for_decay: 0,
                ..base.clone()
            },
            SalienceConfig {
                stability_growth: -0.1,
                ..base.clone()
            },
            SalienceConfig {
                use_saturation: 0.0,
                ..base.clone()
            },
            SalienceConfig {
                ignore_saturation: f64::NAN,
                ..base.clone()
            },
            SalienceConfig {
                hurt_saturation: -1.0,
                ..base.clone()
            },
            SalienceConfig {
                ignored_weight: 1.1,
                ..base.clone()
            },
            SalienceConfig {
                hurt_weight: f64::NAN,
                ..base.clone()
            },
            SalienceConfig {
                trusted_demotion_scale: -0.5,
                ..base.clone()
            },
        ];
        for config in &bad {
            let err = config.validate().unwrap_err();
            assert!(matches!(err, KernelError::InvalidInput(_)), "{config:?}");
            let m = utility_salience_multiplier(
                &utility(9, 0, 0, 4),
                TrustTier::Provisional,
                EpochMs(NOW),
                config,
            );
            assert_eq!(m.to_bits(), 1.0_f64.to_bits(), "{config:?}");
        }
        // Boundary values are accepted.
        SalienceConfig {
            min_mult: 1.0,
            max_mult: 1.0,
            ..base.clone()
        }
        .validate()
        .unwrap();
        SalienceConfig {
            stability_growth: 0.0,
            ignored_weight: 0.0,
            ..base
        }
        .validate()
        .unwrap();
    }
}
