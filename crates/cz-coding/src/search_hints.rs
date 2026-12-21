//! Deterministic `$0` date-range hints for `memory_search` (`SRC-07` step 3).

use cz_core::EpochMs;

/// Inclusive `[since, until]` bounds detected in a query; at least one side is `Some`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DateRangeHint {
    /// Inclusive lower bound (epoch ms, UTC).
    pub since: Option<EpochMs>,
    /// Inclusive upper bound (epoch ms, UTC).
    pub until: Option<EpochMs>,
}

const DAY_MS: i64 = 86_400_000;
const HOUR_MS: i64 = 3_600_000;
const MAX_RELATIVE_DAYS: i64 = 3_650;
const MAX_RELATIVE_HOURS: i64 = 87_600;
const MIN_YEAR: i64 = 1970;
const MAX_YEAR: i64 = 9999;

/// Detect an explicit date range in `query`, relative to `now_ms` for relative windows.
///
/// Pure UTC calendar arithmetic with zero dependencies. Recognized, leftmost match wins:
/// `between <date> and <date>`, `from <date> to <date>`, `since|after|before|until <date>`, a bare
/// `YYYY-MM-DD` / `YYYY-MM` / `<month> YYYY` / `in YYYY`, `today`, `yesterday`, `last|past
/// week|month`, and `last|past N days|hours`. A bare four-digit number (`port 2025`) is never a
/// date. An ISO-shaped token that is not a real calendar date, an inverted range, or a window
/// before the epoch yields `None` for the whole query.
pub fn parse_date_range_hint(query: &str, now_ms: EpochMs) -> Option<DateRangeHint> {
    let words: Vec<String> = query
        .split_whitespace()
        .map(|w| {
            let w = w.trim_matches(is_edge_punctuation).to_lowercase();
            // "yesterday's deploys", "last week’s notes".
            let stem = w
                .strip_suffix("'s")
                .or_else(|| w.strip_suffix("\u{2019}s"))
                .unwrap_or(&w);
            stem.to_owned()
        })
        .filter(|w| !w.is_empty())
        .collect();
    for (i, w) in words.iter().enumerate() {
        let found = match w.as_str() {
            "between" => range_between(&words, i + 1, "and"),
            "from" => range_between(&words, i + 1, "to"),
            "since" => open_bound(&words, i + 1, Bound::Since),
            "after" => open_bound(&words, i + 1, Bound::After),
            "before" => open_bound(&words, i + 1, Bound::Before),
            "until" => open_bound(&words, i + 1, Bound::Until),
            "today" => day_window(now_ms.0, 0),
            "yesterday" => day_window(now_ms.0, -1),
            "last" | "past" => relative_window(&words, i + 1, now_ms.0),
            _ => match period_at(&words, i) {
                Period::Hit(p) => Match::Hit((Some(p.start), Some(p.end_exclusive - 1))),
                Period::Invalid => Match::Invalid,
                Period::None => Match::None,
            },
        };
        match found {
            Match::None => {}
            Match::Invalid => return None,
            Match::Hit((since, until)) => return finish(since, until),
        }
    }
    None
}

/// Sentence punctuation stripped from a word's edges; `-` is kept so `-3` is never `3`.
fn is_edge_punctuation(c: char) -> bool {
    matches!(
        c,
        '.' | ','
            | ';'
            | ':'
            | '!'
            | '?'
            | '('
            | ')'
            | '['
            | ']'
            | '{'
            | '}'
            | '"'
            | '\''
            | '`'
            | '\u{2018}'
            | '\u{2019}'
            | '\u{201c}'
            | '\u{201d}'
    )
}

/// Validate bounds (`>= 0`, `since <= until`) and wrap them.
fn finish(since: Option<i64>, until: Option<i64>) -> Option<DateRangeHint> {
    if since.is_none() && until.is_none() {
        return None;
    }
    if since.is_some_and(|s| s < 0) || until.is_some_and(|u| u < 0) {
        return None;
    }
    if let (Some(s), Some(u)) = (since, until)
        && s > u
    {
        return None;
    }
    Some(DateRangeHint {
        since: since.map(EpochMs),
        until: until.map(EpochMs),
    })
}

enum Match {
    None,
    Invalid,
    Hit((Option<i64>, Option<i64>)),
}

/// A calendar period `[start, end_exclusive)` in epoch ms plus the words it consumed.
struct Hit {
    start: i64,
    end_exclusive: i64,
    consumed: usize,
}

enum Period {
    None,
    Invalid,
    Hit(Hit),
}

enum Bound {
    Since,
    After,
    Before,
    Until,
}

fn range_between(words: &[String], first: usize, joiner: &str) -> Match {
    let a = match period_at(words, first) {
        Period::Hit(a) => a,
        Period::Invalid => return Match::Invalid,
        Period::None => return Match::None,
    };
    let joiner_at = first + a.consumed;
    if words.get(joiner_at).map(String::as_str) != Some(joiner) {
        return Match::None;
    }
    match period_at(words, joiner_at + 1) {
        Period::Hit(b) => Match::Hit((Some(a.start), Some(b.end_exclusive - 1))),
        Period::Invalid => Match::Invalid,
        Period::None => Match::None,
    }
}

fn open_bound(words: &[String], first: usize, bound: Bound) -> Match {
    let p = match period_at(words, first) {
        Period::Hit(p) => p,
        Period::Invalid => return Match::Invalid,
        Period::None => return Match::None,
    };
    Match::Hit(match bound {
        Bound::Since => (Some(p.start), None),
        Bound::After => (Some(p.end_exclusive), None),
        Bound::Before => (None, Some(p.start - 1)),
        Bound::Until => (None, Some(p.end_exclusive - 1)),
    })
}

/// `today` (`offset = 0`) / `yesterday` (`-1`): the whole UTC day.
fn day_window(now_ms: i64, offset: i64) -> Match {
    let Some(base) = now_ms.div_euclid(DAY_MS).checked_mul(DAY_MS) else {
        return Match::Invalid;
    };
    let Some(delta) = offset.checked_mul(DAY_MS) else {
        return Match::Invalid;
    };
    let Some(start) = base.checked_add(delta) else {
        return Match::Invalid;
    };
    let Some(end) = start.checked_add(DAY_MS - 1) else {
        return Match::Invalid;
    };
    Match::Hit((Some(start), Some(end)))
}

/// `last|past week|month` and `last|past N days|hours`: a rolling window ending at `now_ms`.
fn relative_window(words: &[String], first: usize, now_ms: i64) -> Match {
    let window = |ms: i64| -> Match {
        let Some(since) = now_ms.checked_sub(ms) else {
            return Match::Invalid;
        };
        Match::Hit((Some(since.max(0)), Some(now_ms)))
    };
    let unit = |n: Option<&str>, i: usize| -> Option<(i64, &str)> {
        let n: i64 = digits(n?)?.parse().ok()?;
        Some((n, words.get(i)?.as_str()))
    };
    match words.get(first).map(String::as_str) {
        Some("week") => window(7 * DAY_MS),
        Some("month") => window(30 * DAY_MS),
        Some(n) => match unit(Some(n), first + 1) {
            Some((n, "day" | "days")) if (1..=MAX_RELATIVE_DAYS).contains(&n) => window(n * DAY_MS),
            Some((n, "hour" | "hours")) if (1..=MAX_RELATIVE_HOURS).contains(&n) => {
                window(n * HOUR_MS)
            }
            _ => Match::None,
        },
        None => Match::None,
    }
}

/// `Some(s)` iff `s` is non-empty ASCII digits.
fn digits(s: &str) -> Option<&str> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then_some(s)
}

/// A calendar period starting at word `i`: `YYYY-MM-DD`, `YYYY-MM`, `<month> YYYY`, `in YYYY`.
fn period_at(words: &[String], i: usize) -> Period {
    let Some(w) = words.get(i).map(String::as_str) else {
        return Period::None;
    };
    let b = w.as_bytes();
    let num =
        |range: std::ops::Range<usize>| -> Option<i64> { digits(w.get(range)?)?.parse().ok() };
    if b.len() == 10 && b[4] == b'-' && b[7] == b'-' {
        return match (num(0..4), num(5..7), num(8..10)) {
            (Some(y), Some(m), Some(d)) => day_period(y, m, d),
            _ => Period::None,
        };
    }
    if b.len() == 7 && b[4] == b'-' {
        return match (num(0..4), num(5..7)) {
            (Some(y), Some(m)) => month_period(y, m, 1),
            _ => Period::None,
        };
    }
    if let Some(month) = month_number(w)
        && let Some(year) = words.get(i + 1).and_then(|y| four_digit_year(y))
    {
        return month_period(year, month, 2);
    }
    if w == "in"
        && let Some(year) = words.get(i + 1).and_then(|y| four_digit_year(y))
    {
        return year_period(year);
    }
    Period::None
}

fn four_digit_year(w: &str) -> Option<i64> {
    if w.len() == 4 {
        digits(w)?.parse().ok()
    } else {
        None
    }
}

fn month_number(w: &str) -> Option<i64> {
    Some(match w {
        "january" | "jan" => 1,
        "february" | "feb" => 2,
        "march" | "mar" => 3,
        "april" | "apr" => 4,
        "may" => 5,
        "june" | "jun" => 6,
        "july" | "jul" => 7,
        "august" | "aug" => 8,
        "september" | "sep" | "sept" => 9,
        "october" | "oct" => 10,
        "november" | "nov" => 11,
        "december" | "dec" => 12,
        _ => return None,
    })
}

fn day_period(y: i64, m: i64, d: i64) -> Period {
    if !(MIN_YEAR..=MAX_YEAR).contains(&y) || !(1..=12).contains(&m) {
        return Period::Invalid;
    }
    if !(1..=days_in_month(y, m)).contains(&d) {
        return Period::Invalid;
    }
    let start = days_from_civil(y, m, d) * DAY_MS;
    Period::Hit(Hit {
        start,
        end_exclusive: start + DAY_MS,
        consumed: 1,
    })
}

/// `consumed` words: `1` for `YYYY-MM`, `2` for `<month> YYYY`.
fn month_period(y: i64, m: i64, consumed: usize) -> Period {
    if !(MIN_YEAR..=MAX_YEAR).contains(&y) || !(1..=12).contains(&m) {
        return Period::Invalid;
    }
    let (next_y, next_m) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
    Period::Hit(Hit {
        start: days_from_civil(y, m, 1) * DAY_MS,
        end_exclusive: days_from_civil(next_y, next_m, 1) * DAY_MS,
        consumed,
    })
}

fn year_period(y: i64) -> Period {
    if !(MIN_YEAR..=MAX_YEAR).contains(&y) {
        return Period::None;
    }
    Period::Hit(Hit {
        start: days_from_civil(y, 1, 1) * DAY_MS,
        end_exclusive: days_from_civil(y + 1, 1, 1) * DAY_MS,
        consumed: 2,
    })
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if is_leap_year(y) => 29,
        _ => 28,
    }
}

/// Days since `1970-01-01` of the proleptic Gregorian date (Howard Hinnant's `days_from_civil`).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const NOW: i64 = 1_749_995_110_000; // 2025-06-15T13:45:10Z
    const DAY: i64 = 86_400_000;

    fn hint(q: &str) -> Option<(Option<i64>, Option<i64>)> {
        parse_date_range_hint(q, EpochMs(NOW)).map(|h| (h.since.map(|t| t.0), h.until.map(|t| t.0)))
    }

    const MAR_1: i64 = 1_740_787_200_000;
    const APR_1: i64 = 1_743_465_600_000;

    #[test]
    fn iso_day_month_and_named_month_windows() {
        let day = (Some(1_741_132_800_000), Some(1_741_219_200_000 - 1));
        assert_eq!(hint("deploys on 2025-03-05"), Some(day));
        assert_eq!(hint("what happened 2025-03-05?"), Some(day));
        let march = (Some(MAR_1), Some(APR_1 - 1));
        assert_eq!(hint("decisions 2025-03"), Some(march));
        assert_eq!(hint("decisions in March 2025"), Some(march));
        assert_eq!(hint("decisions Mar 2025"), Some(march));
        assert_eq!(hint("decisions IN MARCH 2025."), Some(march));
        assert_eq!(
            hint("sept 2025").map(|h| h.0),
            Some(Some(1_756_684_800_000))
        );
        let year = (Some(1_735_689_600_000), Some(1_767_225_600_000 - 1));
        assert_eq!(hint("what did we ship in 2025"), Some(year));
    }

    #[test]
    fn leap_days_and_year_end_roll_over() {
        assert_eq!(
            hint("2024-02-29"),
            Some((Some(1_709_164_800_000), Some(1_709_251_200_000 - 1)))
        );
        assert_eq!(
            hint("2025-12-31"),
            Some((Some(1_767_139_200_000), Some(1_767_225_600_000 - 1)))
        );
        assert_eq!(
            hint("december 2025"),
            Some((Some(1_764_547_200_000), Some(1_767_225_600_000 - 1)))
        );
    }

    #[test]
    fn explicit_ranges_and_open_bounds() {
        assert_eq!(
            hint("between 2025-03-10 and 2025-03-20"),
            Some((Some(1_741_564_800_000), Some(1_742_515_200_000 - 1)))
        );
        assert_eq!(
            hint("from March 2025 to April 2025 deploys"),
            Some((Some(MAR_1), Some(1_746_057_600_000 - 1)))
        );
        assert_eq!(
            hint("since 2025-03-10"),
            Some((Some(1_741_564_800_000), None))
        );
        assert_eq!(hint("since March 2025"), Some((Some(MAR_1), None)));
        assert_eq!(
            hint("after 2025-03-10"),
            Some((Some(1_741_651_200_000), None))
        );
        assert_eq!(
            hint("before 2025-03-10"),
            Some((None, Some(1_741_564_800_000 - 1)))
        );
        assert_eq!(
            hint("until 2025-03-10"),
            Some((None, Some(1_741_651_200_000 - 1)))
        );
        assert_eq!(hint("before March 2025"), Some((None, Some(MAR_1 - 1))));
    }

    #[test]
    fn relative_windows_use_utc_and_now() {
        let start_today = 1_749_945_600_000;
        assert_eq!(
            hint("what did I do today"),
            Some((Some(start_today), Some(start_today + DAY - 1)))
        );
        assert_eq!(
            hint("yesterday's deploys"),
            Some((Some(start_today - DAY), Some(start_today - 1)))
        );
        assert_eq!(hint("last week"), Some((Some(NOW - 7 * DAY), Some(NOW))));
        assert_eq!(hint("last week's notes"), hint("last week"));
        assert_eq!(
            hint("in the past week"),
            Some((Some(NOW - 7 * DAY), Some(NOW)))
        );
        assert_eq!(hint("last month"), Some((Some(NOW - 30 * DAY), Some(NOW))));
        assert_eq!(hint("past month"), Some((Some(NOW - 30 * DAY), Some(NOW))));
        assert_eq!(hint("last 3 days"), Some((Some(NOW - 3 * DAY), Some(NOW))));
        assert_eq!(hint("past 1 day"), Some((Some(NOW - DAY), Some(NOW))));
        assert_eq!(
            hint("last 12 hours"),
            Some((Some(NOW - 12 * 3_600_000), Some(NOW)))
        );
        assert_eq!(
            hint("past 1 hour"),
            Some((Some(NOW - 3_600_000), Some(NOW)))
        );
        assert_eq!(
            hint("last 3650 days").map(|h| h.0),
            Some(Some(NOW - 3650 * DAY))
        );
        assert_eq!(
            hint("last 87600 hours").map(|h| h.0),
            Some(Some(NOW - 87_600 * 3_600_000))
        );
    }

    #[test]
    fn relative_windows_never_go_negative() {
        let young = parse_date_range_hint("last 100 days", EpochMs(DAY)).unwrap();
        assert_eq!(young.since, Some(EpochMs(0)));
        assert_eq!(young.until, Some(EpochMs(DAY)));
    }

    #[test]
    fn bare_numbers_and_prose_are_not_dates() {
        for q in [
            "",
            "   ",
            "port 2025",
            "listen on 2025",
            "error 2025 in module",
            "mar the may",
            "may 2",
            "last time",
            "since",
            "between and",
            "last 0 days",
            "last 3651 days",
            "last 87601 hours",
            "last -3 days",
            "last x days",
            "yesterdays",
            "todays plan",
            "2025/03/05",
            "20250305",
            "2025-3-5",
            "in 20255",
            "in 1969",
            "in 10000",
        ] {
            assert_eq!(hint(q), None, "{q:?}");
        }
    }

    #[test]
    fn invalid_calendar_dates_reject_the_whole_hint() {
        for q in [
            "2025-02-30",
            "2025-02-29",
            "2025-13-01",
            "2025-00-10",
            "2025-04-31",
            "2025-13",
            "2025-00",
            "2025-03-00",
            "since 2025-02-30",
            "between 2025-02-30 and 2025-03-01",
            // A valid hint later in the query does not rescue an invalid one.
            "2025-02-30 then yesterday",
        ] {
            assert_eq!(hint(q), None, "{q:?}");
        }
    }

    #[test]
    fn inverted_and_pre_epoch_ranges_are_rejected() {
        assert_eq!(hint("between 2025-03-20 and 2025-03-10"), None);
        assert_eq!(hint("from March 2025 to February 2025"), None);
        assert_eq!(hint("before 1970-01-01"), None);
        assert_eq!(hint("1969-12-31"), None);
        // A half-formed range falls through to the date it does contain.
        assert_eq!(hint("between 2025-03-10 and"), hint("2025-03-10"));
    }

    #[test]
    fn leftmost_hint_wins_and_range_words_need_dates() {
        assert_eq!(hint("yesterday vs 2025-03"), hint("yesterday"));
        assert_eq!(hint("2025-03 vs yesterday"), hint("2025-03"));
        // "from" / "to" without two dates fall through to the next hint.
        assert_eq!(hint("from the repo in March 2025"), hint("March 2025"));
    }

    #[test]
    fn extreme_clock_values_never_overflow_or_panic() {
        for now in [EpochMs(i64::MIN), EpochMs(i64::MIN + 1)] {
            for q in [
                "today",
                "yesterday",
                "last week",
                "past 30 days",
                "last 1 hour",
            ] {
                assert_eq!(parse_date_range_hint(q, now), None, "{q:?} at {now:?}");
            }
        }
        // At `i64::MAX`, today's end-of-day overflows and fails closed, while yesterday / rolling
        // windows before `i64::MAX` stay representable without panicking.
        assert_eq!(parse_date_range_hint("today", EpochMs(i64::MAX)), None);
        for q in ["yesterday", "last week", "past 30 days", "last 1 hour"] {
            assert!(
                matches!(
                    parse_date_range_hint(q, EpochMs(i64::MAX)),
                    Some(DateRangeHint {
                        since: Some(s),
                        until: Some(u),
                    }) if s.0 <= u.0
                ),
                "{q:?} should produce a valid range before i64::MAX"
            );
        }
    }
}
