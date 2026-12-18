//! Day-1 anchor verifiers (`file_exists`, `code_span`, `markdown_section`), `RT-19` guardrails,
//! racy-clean fast path, O(lines) rolling-hash relocation, and save-time fingerprinting (`ANC-02`, `ANC-03`).

use std::collections::BTreeMap;

use cz_core::{
    AnchorCacheEntry, AnchorInput, AnchorRecord, AnchorStatus, EpochMs, FileMeta, ReadOutcome,
    Sha256Hex, WorkspaceFs, WorkspaceRoot, is_safe_relative_path, is_secret_path,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const MAX_ANCHOR_FILE_BYTES: usize = 1_048_576;
const MAX_ANCHOR_FILE_BYTES_U64: u64 = 1_048_576;
const MAX_RELOCATION_LINES: usize = 5_000;
const RACY_CLEAN_MS: i64 = 2_000;
const ANCHOR_REF_JSON_MAX_BYTES: usize = 4 * 1024;

/// 64-bit FNV-1a parameters for per-line hashing (`CON-06a`).
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
/// Odd polynomial rolling-hash base modulo `2^64` (`CON-06a`).
const ROLLING_BASE: u64 = 0x9e37_79b9_7f4a_7c15;

pub(super) fn is_racy_clean(checked_at: EpochMs, mtime_ms: EpochMs) -> bool {
    checked_at
        .0
        .checked_sub(mtime_ms.0)
        .is_some_and(|delta| delta >= RACY_CLEAN_MS)
}

fn is_racy_clean_hit(entry: &AnchorCacheEntry, meta: &FileMeta) -> bool {
    entry.status == AnchorStatus::Current
        && entry.cached_mtime_ms == Some(meta.mtime_ms)
        && entry.cached_size == Some(meta.size_bytes)
        && is_racy_clean(entry.checked_at, meta.mtime_ms)
}

fn sha256_lines(lines: &[&str]) -> Sha256Hex {
    let mut hasher = Sha256::new();
    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            hasher.update(b"\n");
        }
        hasher.update(line.as_bytes());
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Sha256Hex::from_digest(digest)
}

fn fnv1a_64(line: &str) -> u64 {
    let mut h = FNV_OFFSET_BASIS;
    for &b in line.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

const fn pow_u64(mut base: u64, mut exp: usize) -> u64 {
    let mut result = 1u64;
    while exp > 0 {
        if exp & 1 == 1 {
            result = result.wrapping_mul(base);
        }
        base = base.wrapping_mul(base);
        exp >>= 1;
    }
    result
}

fn rolling_hash_lines(lines: &[&str]) -> u64 {
    let mut acc = 0u64;
    for line in lines {
        acc = acc.wrapping_mul(ROLLING_BASE).wrapping_add(fnv1a_64(line));
    }
    acc
}

fn parse_rolling_hex(val: &Value) -> Option<u64> {
    let s = val.as_str()?;
    if s.len() != 16
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    u64::from_str_radix(s, 16).ok()
}

fn format_rolling_hex(hash: u64) -> String {
    format!("{hash:016x}")
}

enum CachedStat {
    Meta(FileMeta),
    Error,
}

enum CachedRead {
    Text(String),
    NotFound,
    Unknown,
}

/// Per-call workspace FS cache so multiple anchors on one file share `stat` and `read_capped`.
pub(super) struct FsSession<'a, F: WorkspaceFs> {
    fs: &'a F,
    root: &'a WorkspaceRoot,
    stats: BTreeMap<String, CachedStat>,
    reads: BTreeMap<String, CachedRead>,
}

impl<'a, F: WorkspaceFs> FsSession<'a, F> {
    pub(super) fn new(fs: &'a F, root: &'a WorkspaceRoot) -> Self {
        Self {
            fs,
            root,
            stats: BTreeMap::new(),
            reads: BTreeMap::new(),
        }
    }

    fn stat(&mut self, rel_path: &str) -> Option<&FileMeta> {
        let key = rel_path.replace('\\', "/");
        if !self.stats.contains_key(&key) {
            let entry = match self.fs.stat(self.root, &key) {
                Ok(meta) => CachedStat::Meta(meta),
                Err(_) => CachedStat::Error,
            };
            self.stats.insert(key.clone(), entry);
        }
        match self.stats.get(&key) {
            Some(CachedStat::Meta(meta)) => Some(meta),
            _ => None,
        }
    }

    fn read_text(&mut self, rel_path: &str) -> &CachedRead {
        let key = rel_path.replace('\\', "/");
        if !self.reads.contains_key(&key) {
            let entry = match self.fs.read_capped(self.root, &key, MAX_ANCHOR_FILE_BYTES) {
                Ok(ReadOutcome::Bytes(bytes)) => match String::from_utf8(bytes) {
                    Ok(text) => CachedRead::Text(text),
                    Err(_) => CachedRead::Unknown,
                },
                Ok(ReadOutcome::NotFound) => CachedRead::NotFound,
                Ok(ReadOutcome::SecretWithheld | ReadOutcome::TooLarge { .. }) | Err(_) => {
                    CachedRead::Unknown
                }
            };
            self.reads.insert(key.clone(), entry);
        }
        self.reads.get(&key).unwrap_or(&CachedRead::Unknown)
    }
}

pub(super) struct AnchorOutcome {
    pub(super) status: AnchorStatus,
    pub(super) shifted_to: Option<Value>,
    pub(super) cached_mtime_ms: Option<EpochMs>,
    pub(super) cached_size: Option<u64>,
    pub(super) fast_path_hit: bool,
}

impl AnchorOutcome {
    fn unknown() -> Self {
        Self {
            status: AnchorStatus::Unknown,
            shifted_to: None,
            cached_mtime_ms: None,
            cached_size: None,
            fast_path_hit: false,
        }
    }

    fn missing() -> Self {
        Self {
            status: AnchorStatus::Missing,
            shifted_to: None,
            cached_mtime_ms: None,
            cached_size: None,
            fast_path_hit: false,
        }
    }

    fn current(meta: &FileMeta, shifted_to: Option<Value>, fast_path_hit: bool) -> Self {
        Self {
            status: AnchorStatus::Current,
            shifted_to,
            cached_mtime_ms: Some(meta.mtime_ms),
            cached_size: Some(meta.size_bytes),
            fast_path_hit,
        }
    }

    fn drifted(meta: &FileMeta) -> Self {
        Self {
            status: AnchorStatus::Drifted,
            shifted_to: None,
            cached_mtime_ms: Some(meta.mtime_ms),
            cached_size: Some(meta.size_bytes),
            fast_path_hit: false,
        }
    }
}

fn extract_safe_non_secret_path(ref_json: &Value) -> Option<&str> {
    let path = ref_json.as_object()?.get("path")?.as_str()?;
    if !is_safe_relative_path(path) || is_secret_path(path) {
        return None;
    }
    Some(path)
}

struct CodeSpanRef<'a> {
    path: &'a str,
    start_line: usize,
    end_line: usize,
    rolling: Option<u64>,
}

fn parse_code_span_ref(ref_json: &Value) -> Option<CodeSpanRef<'_>> {
    let obj = ref_json.as_object()?;
    let path = extract_safe_non_secret_path(ref_json)?;
    let start_line = usize::try_from(obj.get("start_line")?.as_u64()?).ok()?;
    let end_line = usize::try_from(obj.get("end_line")?.as_u64()?).ok()?;
    if start_line == 0 || end_line < start_line {
        return None;
    }
    let rolling = match obj.get("rolling") {
        None => None,
        Some(v) => Some(parse_rolling_hex(v)?),
    };
    Some(CodeSpanRef {
        path,
        start_line,
        end_line,
        rolling,
    })
}

fn parse_shifted_span(
    shifted_ref: &Value,
    expected_path: &str,
    expected_len: usize,
) -> Option<(usize, usize)> {
    let obj = shifted_ref.as_object()?;
    let path = obj.get("path")?.as_str()?;
    if path.replace('\\', "/") != expected_path.replace('\\', "/") {
        return None;
    }
    let start_line = usize::try_from(obj.get("start_line")?.as_u64()?).ok()?;
    let end_line = usize::try_from(obj.get("end_line")?.as_u64()?).ok()?;
    if start_line == 0 || end_line < start_line {
        return None;
    }
    if end_line.saturating_sub(start_line).saturating_add(1) != expected_len {
        return None;
    }
    Some((start_line, end_line))
}

fn shifted_ref_value(path: &str, start_line: usize, end_line: usize) -> Value {
    json!({
        "path": path,
        "start_line": start_line,
        "end_line": end_line,
    })
}

/// Parse an ATX Markdown heading line (`#`..`######` followed by space/tab or end-of-line).
fn parse_markdown_heading_level(line: &str) -> Option<usize> {
    let trimmed = line.trim();
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    match trimmed.as_bytes().get(hashes) {
        None | Some(b' ' | b'\t') => Some(hashes),
        Some(_) => None,
    }
}

struct MarkdownSectionRef<'a> {
    path: &'a str,
    trimmed_heading: &'a str,
    level: usize,
}

fn parse_markdown_section_ref(ref_json: &Value) -> Option<MarkdownSectionRef<'_>> {
    let obj = ref_json.as_object()?;
    let path = extract_safe_non_secret_path(ref_json)?;
    let heading = obj.get("heading")?.as_str()?;
    let trimmed_heading = heading.trim();
    let level = parse_markdown_heading_level(trimmed_heading)?;
    let title_part = trimmed_heading.get(level..)?.trim();
    if title_part.is_empty() {
        return None;
    }
    Some(MarkdownSectionRef {
        path,
        trimmed_heading,
        level,
    })
}

/// Code fence marker `(char, run length)` when `line` opens with `>= 3` backticks or tildes.
fn fence_marker(line: &str) -> Option<(u8, usize)> {
    let trimmed = line.trim_start();
    let c = *trimmed.as_bytes().first()?;
    if c != b'`' && c != b'~' {
        return None;
    }
    let run = trimmed.bytes().take_while(|&b| b == c).count();
    (run >= 3).then_some((c, run))
}

/// Per-line flag: `true` for lines outside fenced code blocks (fence delimiters count as inside).
/// A fence closes on a line of only the opening character, at least as long as the opening run.
fn outside_fences(lines: &[&str]) -> Vec<bool> {
    let mut open: Option<(u8, usize)> = None;
    lines
        .iter()
        .map(|line| match (open, fence_marker(line)) {
            (None, None) => true,
            (None, Some(marker)) => {
                open = Some(marker);
                false
            }
            (Some((c, n)), Some((mc, mn))) if mc == c && mn >= n && line.trim().len() == mn => {
                open = None;
                false
            }
            (Some(_), _) => false,
        })
        .collect()
}

/// Extract lines forming the body of `trimmed_heading` until the next heading of level `<= level`
/// or EOF, ignoring heading-like lines inside fenced code blocks.
fn extract_markdown_section<'a>(
    lines: &'a [&'a str],
    trimmed_heading: &str,
    level: usize,
) -> Option<&'a [&'a str]> {
    let outside = outside_fences(lines);
    let start_idx = (0..lines.len()).find(|&i| outside[i] && lines[i].trim() == trimmed_heading)?;
    let body_start = start_idx + 1;
    let body_end = (body_start..lines.len())
        .find(|&i| {
            outside[i] && parse_markdown_heading_level(lines[i]).is_some_and(|lvl| lvl <= level)
        })
        .unwrap_or(lines.len());
    Some(&lines[body_start..body_end])
}

/// O(lines) rolling-hash relocation over at most `MAX_RELOCATION_LINES` lines (`ANC-03`).
///
/// Collects rolling-hash hits in one pass, then confirms them nearest-first (distance from
/// `orig_start`, tie → lower 1-based start line) and stops at the first hit `confirm` accepts,
/// so repeated spans cost one full SHA-256 confirmation instead of one per hit.
fn relocate_code_span(
    lines: &[&str],
    span_len: usize,
    orig_start: usize,
    target_rolling: u64,
    mut confirm: impl FnMut(usize) -> bool,
) -> Option<usize> {
    let scan_len = lines.len().min(MAX_RELOCATION_LINES);
    if span_len == 0 || span_len > scan_len {
        return None;
    }

    let line_hashes: Vec<u64> = lines[..scan_len].iter().map(|l| fnv1a_64(l)).collect();
    let b_pow = pow_u64(ROLLING_BASE, span_len - 1);

    let mut acc = 0u64;
    for &h in &line_hashes[..span_len] {
        acc = acc.wrapping_mul(ROLLING_BASE).wrapping_add(h);
    }

    let mut hits: Vec<usize> = Vec::new();
    let last_start = scan_len - span_len;
    for i in 0..=last_start {
        if acc == target_rolling {
            hits.push(i + 1);
        }
        if i < last_start {
            acc = acc
                .wrapping_sub(line_hashes[i].wrapping_mul(b_pow))
                .wrapping_mul(ROLLING_BASE)
                .wrapping_add(line_hashes[i + span_len]);
        }
    }

    hits.sort_unstable_by_key(|&start| (start.abs_diff(orig_start), start));
    hits.into_iter().find(|&start| confirm(start - 1))
}

pub(super) fn verify_one_anchor<F: WorkspaceFs>(
    anchor: &AnchorRecord,
    prior: Option<&AnchorCacheEntry>,
    fs: &mut FsSession<'_, F>,
) -> AnchorOutcome {
    match anchor.verifier.as_str() {
        "file_exists" => verify_file_exists(anchor, fs),
        "code_span" => verify_code_span(anchor, prior, fs),
        "markdown_section" => verify_markdown_section(anchor, prior, fs),
        _ => AnchorOutcome::unknown(),
    }
}

fn verify_file_exists<F: WorkspaceFs>(
    anchor: &AnchorRecord,
    fs: &mut FsSession<'_, F>,
) -> AnchorOutcome {
    let Some(path) = extract_safe_non_secret_path(&anchor.ref_json) else {
        return AnchorOutcome::unknown();
    };
    let Some(meta) = fs.stat(path).cloned() else {
        return AnchorOutcome::unknown();
    };
    if meta.is_secret_path || meta.size_bytes > MAX_ANCHOR_FILE_BYTES_U64 {
        return AnchorOutcome::unknown();
    }
    if !meta.exists {
        return AnchorOutcome::missing();
    }
    AnchorOutcome::current(&meta, None, false)
}

fn verify_code_span<F: WorkspaceFs>(
    anchor: &AnchorRecord,
    prior: Option<&AnchorCacheEntry>,
    fs: &mut FsSession<'_, F>,
) -> AnchorOutcome {
    let Some(fingerprint) = &anchor.fingerprint else {
        return AnchorOutcome::unknown();
    };
    let Some(spec) = parse_code_span_ref(&anchor.ref_json) else {
        return AnchorOutcome::unknown();
    };
    let Some(meta) = fs.stat(spec.path).cloned() else {
        return AnchorOutcome::unknown();
    };
    if meta.is_secret_path || meta.size_bytes > MAX_ANCHOR_FILE_BYTES_U64 {
        return AnchorOutcome::unknown();
    }
    if !meta.exists {
        return AnchorOutcome::missing();
    }

    if let Some(entry) = prior
        && is_racy_clean_hit(entry, &meta)
    {
        return AnchorOutcome::current(&meta, entry.shifted_ref_json.clone(), true);
    }

    let text = match fs.read_text(spec.path) {
        CachedRead::Text(t) => t,
        CachedRead::NotFound => return AnchorOutcome::missing(),
        CachedRead::Unknown => return AnchorOutcome::unknown(),
    };

    let lines: Vec<&str> = text.lines().collect();
    let span_len = spec.end_line - spec.start_line + 1;

    // 1. Check cached shifted_ref_json span first.
    if let Some(entry) = prior
        && let Some(ref shifted_ref) = entry.shifted_ref_json
        && let Some((s, e)) = parse_shifted_span(shifted_ref, spec.path, span_len)
        && e <= lines.len()
        && sha256_lines(&lines[(s - 1)..e]) == *fingerprint
    {
        let shifted_to = if s == spec.start_line && e == spec.end_line {
            None
        } else {
            Some(shifted_ref_value(spec.path, s, e))
        };
        return AnchorOutcome::current(&meta, shifted_to, false);
    }

    // 2. Check original span [start_line..=end_line].
    if spec.end_line <= lines.len()
        && sha256_lines(&lines[(spec.start_line - 1)..spec.end_line]) == *fingerprint
    {
        return AnchorOutcome::current(&meta, None, false);
    }

    // 3. Relocate with O(lines) rolling hash when `"rolling"` is present.
    if let Some(target_rolling) = spec.rolling
        && let Some(new_start) =
            relocate_code_span(&lines, span_len, spec.start_line, target_rolling, |i| {
                sha256_lines(&lines[i..(i + span_len)]) == *fingerprint
            })
    {
        let new_end = new_start + span_len - 1;
        let shifted_to = if new_start == spec.start_line && new_end == spec.end_line {
            None
        } else {
            Some(shifted_ref_value(spec.path, new_start, new_end))
        };
        return AnchorOutcome::current(&meta, shifted_to, false);
    }

    AnchorOutcome::drifted(&meta)
}

fn verify_markdown_section<F: WorkspaceFs>(
    anchor: &AnchorRecord,
    prior: Option<&AnchorCacheEntry>,
    fs: &mut FsSession<'_, F>,
) -> AnchorOutcome {
    let Some(fingerprint) = &anchor.fingerprint else {
        return AnchorOutcome::unknown();
    };
    let Some(spec) = parse_markdown_section_ref(&anchor.ref_json) else {
        return AnchorOutcome::unknown();
    };
    let Some(meta) = fs.stat(spec.path).cloned() else {
        return AnchorOutcome::unknown();
    };
    if meta.is_secret_path || meta.size_bytes > MAX_ANCHOR_FILE_BYTES_U64 {
        return AnchorOutcome::unknown();
    }
    if !meta.exists {
        return AnchorOutcome::missing();
    }

    if let Some(entry) = prior
        && is_racy_clean_hit(entry, &meta)
    {
        return AnchorOutcome::current(&meta, None, true);
    }

    let text = match fs.read_text(spec.path) {
        CachedRead::Text(t) => t,
        CachedRead::NotFound => return AnchorOutcome::missing(),
        CachedRead::Unknown => return AnchorOutcome::unknown(),
    };

    let lines: Vec<&str> = text.lines().collect();
    if let Some(body) = extract_markdown_section(&lines, spec.trimmed_heading, spec.level)
        && sha256_lines(body) == *fingerprint
    {
        return AnchorOutcome::current(&meta, None, false);
    }

    AnchorOutcome::drifted(&meta)
}

fn read_guarded_text<'a, F: WorkspaceFs>(
    path: &str,
    fs: &'a mut FsSession<'_, F>,
) -> Option<&'a str> {
    let meta = fs.stat(path)?.clone();
    if meta.is_secret_path || !meta.exists || meta.size_bytes > MAX_ANCHOR_FILE_BYTES_U64 {
        return None;
    }
    match fs.read_text(path) {
        CachedRead::Text(text) => Some(text.as_str()),
        CachedRead::NotFound | CachedRead::Unknown => None,
    }
}

pub(super) fn fingerprint_code_span<F: WorkspaceFs>(
    anchor: &mut AnchorInput,
    fs: &mut FsSession<'_, F>,
) {
    let Some(spec) = parse_code_span_ref(&anchor.ref_json) else {
        return;
    };
    let path = spec.path.to_owned();
    let start_line = spec.start_line;
    let end_line = spec.end_line;

    let Some(text) = read_guarded_text(&path, fs) else {
        return;
    };
    let lines: Vec<&str> = text.lines().collect();
    if end_line > lines.len() {
        return;
    }

    let span = &lines[(start_line - 1)..end_line];
    let fp = sha256_lines(span);
    let rolling_hex = format_rolling_hex(rolling_hash_lines(span));

    let mut updated_ref = anchor.ref_json.clone();
    if let Some(obj) = updated_ref.as_object_mut() {
        obj.insert("rolling".to_owned(), Value::String(rolling_hex));
        if serde_json::to_string(&updated_ref)
            .is_ok_and(|serialized| serialized.len() <= ANCHOR_REF_JSON_MAX_BYTES)
        {
            anchor.ref_json = updated_ref;
        }
    }
    anchor.fingerprint = Some(fp);
}

pub(super) fn fingerprint_markdown_section<F: WorkspaceFs>(
    anchor: &mut AnchorInput,
    fs: &mut FsSession<'_, F>,
) {
    let Some(spec) = parse_markdown_section_ref(&anchor.ref_json) else {
        return;
    };
    let path = spec.path.to_owned();
    let trimmed_heading = spec.trimmed_heading.to_owned();
    let level = spec.level;

    let Some(text) = read_guarded_text(&path, fs) else {
        return;
    };
    let lines: Vec<&str> = text.lines().collect();
    let Some(body) = extract_markdown_section(&lines, &trimmed_heading, level) else {
        return;
    };
    anchor.fingerprint = Some(sha256_lines(body));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relocation_confirms_nearest_hit_first_and_stops_at_first_match() {
        let lines = vec!["dup"; 5_000];
        let target = rolling_hash_lines(&lines[..3]);
        let mut confirmations = Vec::new();
        let found = relocate_code_span(&lines, 3, 2_500, target, |i| {
            confirmations.push(i);
            i + 1 != 2_500
        });
        // The exact original start is rejected; 2,499 and 2,501 tie and the lower line wins.
        assert_eq!(found, Some(2_499));
        assert_eq!(confirmations, vec![2_499, 2_498]);
    }
}
