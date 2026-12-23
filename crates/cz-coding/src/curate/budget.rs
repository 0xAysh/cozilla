//! Checked micro-dollar estimates (`CUR-04`). Admission itself belongs to the Kernel.

use cz_core::{CurationTier, CurationUsage, KernelError};

/// Default rolling 24-hour dollar cap (`$5.00` in micro-dollars, `CUR-04`, `CON-13`).
pub const DEFAULT_ROLLING_CAP_MICROS: u64 = 5_000_000;
/// Default per-run cap for `Digest`, `DeepDream`, and `PostMortem` (`$0.50`, `CUR-04`).
pub const DEFAULT_SESSION_RUN_CAP_MICROS: u64 = 500_000;
/// Default per-run cap for `RemSynthesis` (`$2.50`, `CUR-04`).
pub const DEFAULT_REM_RUN_CAP_MICROS: u64 = 2_500_000;

const MILLION: u64 = 1_000_000;

/// Default per-run cost ceiling in micro-dollars for `tier` (`CUR-04`, `CON-13`).
pub const fn default_run_cap_micros(tier: CurationTier) -> u64 {
    match tier {
        CurationTier::RemSynthesis => DEFAULT_REM_RUN_CAP_MICROS,
        CurationTier::Digest | CurationTier::DeepDream | CurationTier::PostMortem => {
            DEFAULT_SESSION_RUN_CAP_MICROS
        }
    }
}

/// Default `(max_output_tokens, reasoning_tokens)` headroom per tier (`CUR-02`, `CON-13`).
pub const fn default_tier_token_headroom(tier: CurationTier) -> (u64, u64) {
    match tier {
        CurationTier::Digest => (4_096, 0),
        CurationTier::DeepDream | CurationTier::PostMortem => (4_096, 4_096),
        CurationTier::RemSynthesis => (8_192, 8_192),
    }
}

/// Default reasoning effort requested per tier (`CUR-02`, `CON-13`).
pub const fn default_reasoning_effort(tier: CurationTier) -> Option<&'static str> {
    match tier {
        CurationTier::Digest => None,
        CurationTier::DeepDream | CurationTier::PostMortem => Some("medium"),
        CurationTier::RemSynthesis => Some("high"),
    }
}

fn exceeded() -> KernelError {
    KernelError::BudgetExceeded("invalid or overflowing curation cost".into())
}

/// Operator caps round down. SQLite stores signed integers.
pub fn budget_micros(usd: f64) -> Result<u64, KernelError> {
    if !usd.is_finite() || usd < 0.0 {
        return Err(exceeded());
    }
    let micros = usd * MILLION as f64;
    if !(0.0..(i64::MAX as f64)).contains(&micros) {
        return Err(exceeded());
    }
    Ok(micros.floor() as u64)
}

/// Resolve the effective per-run cap in micro-dollars (`CUR-04`, `CON-11`).
///
/// `--budget-usd` (`budget_usd_override`) overrides only the per-run cap and remains bounded by
/// `rolling_24h_cap_micros`. Non-finite, negative, or unrepresentable caps fail closed with
/// `ERR_BUDGET_EXCEEDED`.
pub fn effective_run_cap_micros(
    tier: CurationTier,
    configured_tier_cap_micros: Option<u64>,
    budget_usd_override: Option<f64>,
    rolling_24h_cap_micros: u64,
) -> Result<u64, KernelError> {
    if i64::try_from(rolling_24h_cap_micros).is_err() {
        return Err(exceeded());
    }
    let run_cap = match budget_usd_override {
        Some(usd) => budget_micros(usd)?,
        None => configured_tier_cap_micros.unwrap_or_else(|| default_run_cap_micros(tier)),
    };
    if i64::try_from(run_cap).is_err() {
        return Err(exceeded());
    }
    Ok(run_cap.min(rolling_24h_cap_micros))
}

/// Checked `$0.00` token accounting strictly for verified local loopback Ollama runs (`CUR-04`).
pub fn loopback_zero_usage(
    input: u64,
    cached: u64,
    output: u64,
) -> Result<CurationUsage, KernelError> {
    if cached > input
        || [input, cached, output]
            .into_iter()
            .any(|v| i64::try_from(v).is_err())
    {
        return Err(exceeded());
    }
    Ok(CurationUsage {
        input_tokens: input,
        cached_input_tokens: cached,
        output_tokens: output,
        estimated_cost_micros: 0,
    })
}

/// Prices in micro-dollars per million tokens, with no implicit free model.
/// The transport handles verified loopback separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CurationPrices {
    input: u64,
    cached: u64,
    output: u64,
}

impl CurationPrices {
    /// Construct checked per-million-token rates in USD, rounding individual rates up to whole
    /// micro-dollars so pre-call estimates never under-charge.
    pub fn per_million_usd(input: f64, cached: f64, output: f64) -> Result<Self, KernelError> {
        let price = |usd: f64| {
            if !usd.is_finite() || usd < 0.0 {
                return Err(exceeded());
            }
            let micros = usd * MILLION as f64;
            if !(0.0..(i64::MAX as f64)).contains(&micros) {
                return Err(exceeded());
            }
            Ok(micros.ceil() as u64)
        };
        if !input.is_finite()
            || !cached.is_finite()
            || !output.is_finite()
            || input <= 0.0
            || cached < 0.0
            || output <= 0.0
            || cached > input
        {
            return Err(exceeded());
        }
        Ok(Self {
            input: price(input)?,
            cached: price(cached)?,
            output: price(output)?,
        })
    }

    /// Count all input as uncached and reserve the entire output and reasoning allowance.
    pub fn upper_bound(
        self,
        prompt_tokens: u64,
        max_output_tokens: u64,
        reasoning_tokens: u64,
        batch: bool,
    ) -> Result<CurationUsage, KernelError> {
        let output = max_output_tokens
            .checked_add(reasoning_tokens)
            .ok_or_else(exceeded)?;
        self.usage(prompt_tokens, 0, output, batch)
    }

    /// Cached tokens are a subset of total input. Apply the Batch discount before
    /// rounding the combined charge up to a whole micro-dollar.
    pub fn usage(
        self,
        input: u64,
        cached: u64,
        output: u64,
        batch: bool,
    ) -> Result<CurationUsage, KernelError> {
        let uncached = input.checked_sub(cached).ok_or_else(exceeded)?;
        let mut total = 0u128;
        for (tokens, rate) in [
            (uncached, self.input),
            (cached, self.cached),
            (output, self.output),
        ] {
            total = total
                .checked_add(u128::from(tokens) * u128::from(rate))
                .ok_or_else(exceeded)?;
        }
        let cost = total.div_ceil(u128::from(MILLION) * if batch { 2 } else { 1 });
        let cost = u64::try_from(cost).map_err(|_| exceeded())?;
        if [input, output, cost]
            .into_iter()
            .any(|v| i64::try_from(v).is_err())
        {
            return Err(exceeded());
        }
        Ok(CurationUsage {
            input_tokens: input,
            cached_input_tokens: cached,
            output_tokens: output,
            estimated_cost_micros: cost,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conservative_rounding_cache_and_overflow() -> Result<(), KernelError> {
        let prices = CurationPrices::per_million_usd(1.5, 0.25, 10.)?;
        assert_eq!(
            prices.upper_bound(3, 1, 2, false)?.estimated_cost_micros,
            35
        );
        assert_eq!(prices.usage(3, 2, 3, true)?.estimated_cost_micros, 16);
        assert!(prices.usage(3, 4, 0, false).is_err());
        assert!(prices.upper_bound(1, u64::MAX, 1, false).is_err());
        assert!(prices.usage(1, 0, i64::MAX as u64 + 1, false).is_err());
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1., f64::MAX] {
            assert!(budget_micros(bad).is_err());
            assert!(CurationPrices::per_million_usd(bad, 0., 1.).is_err());
            assert!(CurationPrices::per_million_usd(1., bad, 1.).is_err());
            assert!(CurationPrices::per_million_usd(1., 0., bad).is_err());
        }
        assert!(CurationPrices::per_million_usd(0., 0., 0.).is_err());
        assert!(CurationPrices::per_million_usd(1., 2., 5.).is_err());
        assert_eq!(budget_micros(0.5000009)?, 500_000);
        assert_eq!(
            effective_run_cap_micros(
                CurationTier::DeepDream,
                None,
                Some(9.0),
                DEFAULT_ROLLING_CAP_MICROS
            )?,
            DEFAULT_ROLLING_CAP_MICROS
        );
        assert_eq!(
            effective_run_cap_micros(
                CurationTier::DeepDream,
                None,
                Some(0.25),
                DEFAULT_ROLLING_CAP_MICROS
            )?,
            250_000
        );
        assert!(
            effective_run_cap_micros(
                CurationTier::DeepDream,
                None,
                Some(-0.01),
                DEFAULT_ROLLING_CAP_MICROS
            )
            .is_err()
        );
        assert_eq!(
            loopback_zero_usage(1_000, 400, 512)?.estimated_cost_micros,
            0
        );
        assert!(loopback_zero_usage(10, 11, 0).is_err());
        Ok(())
    }
}
