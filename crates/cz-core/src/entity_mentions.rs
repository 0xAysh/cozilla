//! Deterministic `$0` entity-mention keys for untainted ingest (`ING-06`, `SRC-08a`, `M4b`).
//!
//! Pure function of an Event's (echo-stripped, redacted, pre-enrichment) `entities`, `title`, and
//! `body` — never `raw`. Fields are scanned in that order and keys deduplicated in first-seen
//! order, at most [`MAX_ENTITY_MENTIONS`]. Every key is `entity:<norm>` with `<norm>` lowercased
//! (`\` folded to `/`), `<= 128` bytes, and control-free. A token is a maximal run of Unicode
//! alphanumerics and `_ . / \ : -`, with leading/trailing `_ . / \ : -` trimmed. Kinds of key:
//!
//! - **ISO dates** `YYYY-MM-DD` / `YYYY-MM` with a valid month (and day `01..=31`).
//! - **Code compounds**: a token with an ASCII letter and either an internal lower→upper
//!   transition (`PgBouncer`, `verifySession`) or `/ \ . : _` separators splitting it into `>= 2`
//!   non-empty parts, one of them `>= 2` chars, `>= 4` chars in all (`src/auth/session.ts`,
//!   `refresh_token_v2`; not `e.g`, `U.S.A`, `10:30`).
//! - **Proper-noun phrases**: runs of `2..=4` capitalized words or acronyms separated only by
//!   spaces/tabs (`Project Helios` → `project_helios`). Capitalized stopwords (`The`, `We`, ...)
//!   break runs; runs longer than 4 words (title case) yield nothing.
//! - **Single proper nouns**: an acronym (`>= 3` chars, `>= 2` uppercase letters: `JWT`, `EC2`)
//!   anywhere, or a capitalized word (`>= 3` chars) that does not start a sentence (`moved to
//!   Brooklyn`). Sentence-initial capitalization is ambiguous, so it counts only in `entities`.
//! - **Explicit entities**: in the `entities` field every other word with a letter, `>= 3` chars,
//!   and not a stopword is also a key (`postgres, redis`).
//!
//! Redaction markers (`[REDACTED:TOKEN]`) never become keys.

/// At most this many `entity:` keys per Event (`CON-13`).
pub(crate) const MAX_ENTITY_MENTIONS: usize = 16;
/// Upper bound on a normalized key body; `entity:` + 128 stays under the 256-byte endpoint cap.
const MAX_NORM_BYTES: usize = 128;
/// Longest proper-noun phrase kept as one key.
const MAX_PHRASE_WORDS: usize = 4;
/// Prefix of every automatically extracted entity key.
pub(crate) const ENTITY_PREFIX: &str = "entity:";

const STOPWORDS: &[&str] = &[
    "a", "after", "all", "an", "and", "any", "are", "as", "at", "be", "before", "but", "by", "do",
    "during", "each", "every", "for", "from", "had", "has", "have", "he", "her", "his", "how", "i",
    "if", "in", "into", "is", "it", "its", "my", "no", "not", "of", "on", "or", "our", "she",
    "since", "so", "some", "that", "the", "their", "then", "these", "they", "this", "those", "to",
    "until", "was", "we", "were", "what", "when", "where", "which", "while", "who", "why", "will",
    "with", "you", "your",
];

fn is_stopword(word: &str) -> bool {
    let lower = word.to_lowercase();
    STOPWORDS.contains(&lower.as_str())
}

const fn is_separator_char(c: char) -> bool {
    matches!(c, '_' | '.' | '/' | '\\' | ':' | '-')
}

fn is_token_char(c: char) -> bool {
    c.is_alphanumeric() || is_separator_char(c)
}

/// One trimmed token plus the context the classifier needs.
struct Token<'a> {
    text: &'a str,
    /// A sentence terminator (`. ! ?`, newline, or start of field) precedes this token.
    sentence_start: bool,
    /// Only spaces/tabs separate this token from the previous one, and the previous token carried
    /// no trimmed trailing punctuation.
    adjacent: bool,
}

fn tokenize(field: &str) -> Vec<Token<'_>> {
    let mut out = Vec::new();
    let mut sentence_start = true;
    let mut adjacent = false;
    let mut rest = field;
    while !rest.is_empty() {
        let gap_end = rest.find(is_token_char).unwrap_or(rest.len());
        let gap = &rest[..gap_end];
        if gap.chars().any(|c| matches!(c, '.' | '!' | '?' | '\n')) {
            sentence_start = true;
        }
        if !gap.chars().all(|c| c == ' ' || c == '\t') {
            adjacent = false;
        }
        rest = &rest[gap_end..];
        let tok_end = rest.find(|c| !is_token_char(c)).unwrap_or(rest.len());
        let raw = &rest[..tok_end];
        rest = &rest[tok_end..];
        let text = raw.trim_matches(is_separator_char);
        if text.is_empty() {
            // A run of pure punctuation (`...`, ` - `) separates like a gap.
            if raw.contains(['.', ':']) {
                sentence_start = true;
            }
            adjacent = false;
            continue;
        }
        out.push(Token {
            text,
            sentence_start,
            adjacent,
        });
        // `Helios.` ends a sentence; `Helios,` (a gap char) or `Helios-` breaks a phrase.
        sentence_start = raw.ends_with(['.', ':']);
        adjacent = !raw.ends_with(is_separator_char);
    }
    out
}

fn is_iso_date(t: &str) -> bool {
    let b = t.as_bytes();
    let digits =
        |r: std::ops::Range<usize>| b.get(r).is_some_and(|s| s.iter().all(u8::is_ascii_digit));
    let two = |i: usize| u32::from(b[i] - b'0') * 10 + u32::from(b[i + 1] - b'0');
    match b.len() {
        7 | 10 if digits(0..4) && b[4] == b'-' && digits(5..7) => {
            let month_ok = (1..=12).contains(&two(5));
            if b.len() == 7 {
                month_ok
            } else {
                month_ok && b[7] == b'-' && digits(8..10) && (1..=31).contains(&two(8))
            }
        }
        _ => false,
    }
}

fn has_camel_transition(t: &str) -> bool {
    let mut prev_lower = false;
    for c in t.chars() {
        if prev_lower && c.is_uppercase() {
            return true;
        }
        prev_lower = c.is_lowercase();
    }
    false
}

fn is_code_compound(t: &str) -> bool {
    if !t.chars().any(|c| c.is_ascii_alphabetic()) || t.chars().count() < 3 {
        return false;
    }
    if has_camel_transition(t) {
        return true;
    }
    let parts: Vec<&str> = t
        .split(['_', '.', '/', '\\', ':'])
        .filter(|p| !p.is_empty())
        .collect();
    parts.len() >= 2 && parts.iter().any(|p| p.chars().count() >= 2) && t.chars().count() >= 4
}

fn is_acronym(t: &str) -> bool {
    t.chars().count() >= 3
        && t.chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        && t.chars().filter(char::is_ascii_uppercase).count() >= 2
}

/// `Helios`, `Jean-Luc`: an uppercase initial and no further uppercase letter.
fn is_capitalized(t: &str) -> bool {
    let mut chars = t.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_uppercase()
        && chars.clone().any(char::is_lowercase)
        && chars.all(|c| (c.is_alphanumeric() && !c.is_uppercase()) || c == '-')
}

fn normalize(text: &str) -> Option<String> {
    let norm: String = text.to_lowercase().replace('\\', "/");
    (!norm.is_empty() && norm.len() <= MAX_NORM_BYTES && !norm.chars().any(char::is_control))
        .then_some(norm)
}

struct Collector {
    keys: Vec<String>,
}

impl Collector {
    fn full(&self) -> bool {
        self.keys.len() >= MAX_ENTITY_MENTIONS
    }

    fn push(&mut self, norm: Option<String>) {
        let Some(norm) = norm else { return };
        let key = format!("{ENTITY_PREFIX}{norm}");
        if !self.full() && !self.keys.contains(&key) {
            self.keys.push(key);
        }
    }

    fn flush_run(&mut self, run: &mut Vec<&Token<'_>>, explicit: bool) {
        match run.len() {
            0 => {}
            1 => {
                let tok = run[0];
                let single = is_acronym(tok.text)
                    || (tok.text.chars().count() >= 3 && (explicit || !tok.sentence_start));
                if single {
                    self.push(normalize(tok.text));
                }
            }
            n if n <= MAX_PHRASE_WORDS => {
                let words: Vec<&str> = run.iter().map(|t| t.text).collect();
                self.push(normalize(&words.join("_")));
            }
            _ => {
                // Title-cased run: keep only its unambiguous acronyms.
                for tok in run.iter().filter(|t| is_acronym(t.text)) {
                    self.push(normalize(tok.text));
                }
            }
        }
        run.clear();
    }

    fn scan(&mut self, field: &str, explicit: bool) {
        let tokens = tokenize(field);
        let mut run: Vec<&Token<'_>> = Vec::new();
        for tok in &tokens {
            if self.full() {
                return;
            }
            if tok.text.starts_with("REDACTED:") {
                self.flush_run(&mut run, explicit);
                continue;
            }
            let proper =
                (is_capitalized(tok.text) || is_acronym(tok.text)) && !is_stopword(tok.text);
            if proper && !has_camel_transition(tok.text) {
                if !run.is_empty() && !tok.adjacent {
                    self.flush_run(&mut run, explicit);
                }
                run.push(tok);
                continue;
            }
            self.flush_run(&mut run, explicit);
            let explicit_word = explicit
                && tok.text.chars().count() >= 3
                && tok.text.chars().any(char::is_alphabetic)
                && !is_stopword(tok.text);
            if explicit_word || is_iso_date(tok.text) || is_code_compound(tok.text) {
                self.push(normalize(tok.text));
            }
        }
        self.flush_run(&mut run, explicit);
    }
}

/// Up to [`MAX_ENTITY_MENTIONS`] deterministic `entity:<norm>` keys from `entities`, `title`, and
/// `body` (in that order), deduplicated in first-seen order (`ING-06`, `SRC-08a`).
pub(crate) fn extract_entity_keys(entities: &str, title: &str, body: &str) -> Vec<String> {
    let mut collector = Collector { keys: Vec::new() };
    collector.scan(entities, true);
    collector.scan(title, false);
    collector.scan(body, false);
    collector.keys
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(entities: &str, title: &str, body: &str) -> Vec<String> {
        extract_entity_keys(entities, title, body)
    }

    #[test]
    fn bridge_entities_phrases_code_symbols_and_dates() {
        assert_eq!(
            keys(
                "",
                "Project Helios connection storm",
                "Since 2025-03 Project Helios routes through PgBouncer; see src/db/pool.rs and \
                 retry_backoff_v2 (fixed 2025-03-14)."
            ),
            [
                "entity:project_helios",
                "entity:2025-03",
                "entity:pgbouncer",
                "entity:src/db/pool.rs",
                "entity:retry_backoff_v2",
                "entity:2025-03-14",
            ]
        );
    }

    #[test]
    fn sentence_initial_words_count_only_in_the_explicit_entities_field() {
        assert_eq!(keys("", "", "Maya moved to Brooklyn."), ["entity:brooklyn"]);
        assert_eq!(
            keys("", "", "Postgres crashed. We moved to Postgres"),
            ["entity:postgres"]
        );
        assert_eq!(
            keys("Maya, postgres, the", "", ""),
            ["entity:maya", "entity:postgres"]
        );
    }

    #[test]
    fn acronyms_count_anywhere_and_title_case_runs_keep_only_acronyms() {
        assert_eq!(keys("", "JWT refresh broke", ""), ["entity:jwt"]);
        assert_eq!(
            keys("", "Fix Login Retry Loop Crash On AWS", ""),
            ["entity:aws"]
        );
    }

    #[test]
    fn noise_is_rejected() {
        assert!(keys("", "", "e.g. U.S.A at 10:30 v1 ok 3.14 - ... I").is_empty());
        assert!(keys("", "", "token [REDACTED:TOKEN] leaked").is_empty());
        assert!(
            !is_iso_date("2025-13-01") && !is_iso_date("2025-02-32") && !is_iso_date("20250301")
        );
        assert!(is_iso_date("2025-12") && is_iso_date("1999-01-31"));
    }

    #[test]
    fn keys_are_capped_deduplicated_and_bounded() {
        let body: String = (0..40).map(|i| format!("mod_{i:02}.rs ")).collect();
        let out = keys("", "", &format!("dup.rs dup.rs {body}"));
        assert_eq!(out.len(), MAX_ENTITY_MENTIONS);
        assert_eq!(out[0], "entity:dup.rs");
        assert_eq!(out[1], "entity:mod_00.rs");
        let long = format!("{}.rs", "a".repeat(200));
        assert!(keys("", "", &long).is_empty());
        assert_eq!(
            keys("", "", r"src\auth\Session.ts"),
            ["entity:src/auth/session.ts"]
        );
    }
}
