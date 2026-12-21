use crate::EmbedError;

/// Default minimum Event text length (in UTF-8 bytes) before passage splitting triggers.
pub const DEFAULT_PASSAGE_THRESHOLD_BYTES: usize = 2048;
/// Default target size (in UTF-8 bytes) of each Event passage chunk.
pub const DEFAULT_PASSAGE_CHUNK_BYTES: usize = 1536;
/// Default overlap (in UTF-8 bytes) between consecutive Event passages.
pub const DEFAULT_PASSAGE_OVERLAP_BYTES: usize = 256;
/// Default maximum number of passage vectors stored for a single Event.
pub const DEFAULT_MAX_PASSAGES: usize = 8;
/// Hard upper bound on `PassageConfig::max_passages` so public callers cannot trigger OOM (`ENG-02`).
pub const MAX_ALLOWED_PASSAGES: usize = 64;

/// Optional sub-record passage indexing configuration for long L2 Events (`SRC-05b`).
///
/// Disabled by default so existing whole-record indexing stays unchanged. Enabling this never
/// mutates L2 `events`; derived passage vectors live strictly in `event_passages` and fold back
/// to the parent `EventId` at query time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassageConfig {
    /// Whether to split and index passages for untainted Events exceeding `threshold_bytes`.
    pub enabled: bool,
    /// Only Events with `text.len() > threshold_bytes` are split into passages.
    pub threshold_bytes: usize,
    /// Target maximum byte length of each passage (clamped back to a UTF-8 char boundary).
    pub chunk_bytes: usize,
    /// Byte overlap between consecutive passages (clamped back to a UTF-8 char boundary).
    pub overlap_bytes: usize,
    /// Maximum number of passages emitted per Event.
    pub max_passages: usize,
}

impl Default for PassageConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            threshold_bytes: DEFAULT_PASSAGE_THRESHOLD_BYTES,
            chunk_bytes: DEFAULT_PASSAGE_CHUNK_BYTES,
            overlap_bytes: DEFAULT_PASSAGE_OVERLAP_BYTES,
            max_passages: DEFAULT_MAX_PASSAGES,
        }
    }
}

impl PassageConfig {
    /// Validate that chunking parameters guarantee forward progress and bounded storage.
    pub fn validate(&self) -> Result<(), EmbedError> {
        if self.chunk_bytes == 0 {
            return Err(EmbedError::Config(
                "passage chunk_bytes must be greater than zero".to_owned(),
            ));
        }
        if self.overlap_bytes >= self.chunk_bytes {
            return Err(EmbedError::Config(
                "passage overlap_bytes must be smaller than chunk_bytes".to_owned(),
            ));
        }
        if self.max_passages == 0 || self.max_passages > MAX_ALLOWED_PASSAGES {
            return Err(EmbedError::Config(format!(
                "passage max_passages must be in 1..={MAX_ALLOWED_PASSAGES}"
            )));
        }
        Ok(())
    }
}

/// Split `text` into deterministic, overlapping UTF-8 char-boundary slices.
///
/// Returns an empty vector when passage indexing is disabled, the config is invalid, the text is
/// empty/whitespace-only, or `text.len() <= config.threshold_bytes`.
pub fn split_passages<'a>(text: &'a str, config: &PassageConfig) -> Vec<&'a str> {
    if !config.enabled
        || config.validate().is_err()
        || text.len() <= config.threshold_bytes
        || text.trim().is_empty()
    {
        return Vec::new();
    }

    let max_passages = config.max_passages.min(MAX_ALLOWED_PASSAGES);
    let mut passages = Vec::with_capacity(max_passages);
    let mut start = 0usize;
    let total = text.len();

    while start < total && passages.len() < max_passages {
        let raw_end = start.saturating_add(config.chunk_bytes).min(total);
        let mut end = floor_char_boundary(text, raw_end);
        if end <= start {
            // Ensure forward progress even when chunk_bytes is smaller than one UTF-8 scalar.
            let Some(ch) = text[start..].chars().next() else {
                break;
            };
            end = start + ch.len_utf8();
        }
        let slice = &text[start..end];
        if !slice.trim().is_empty() {
            passages.push(slice);
        }
        if end >= total {
            break;
        }
        let raw_next = end.saturating_sub(config.overlap_bytes);
        let mut next_start = floor_char_boundary(text, raw_next);
        if next_start <= start {
            let Some(ch) = text[start..].chars().next() else {
                break;
            };
            next_start = start + ch.len_utf8();
        }
        start = next_start;
    }

    passages
}

/// Largest byte index `<= index` that lies on a UTF-8 character boundary in `text`.
fn floor_char_boundary(text: &str, index: usize) -> usize {
    let mut pos = index.min(text.len());
    while pos > 0 && !text.is_char_boundary(pos) {
        pos -= 1;
    }
    pos
}
