use std::collections::HashMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use cz_core::ScopeId;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use crate::embedder::{normalize, remaining, validate_model, validate_vector};
use crate::index::{Neighbor, has_event_passages};
#[cfg(unix)]
use crate::quantized_codec::libc_o_nofollow;
use crate::quantized_codec::{decode_cache, encode_cache};
use crate::{EmbedError, VectorFault, VectorIndex, VectorReader};

pub(crate) const CACHE_MAGIC: &[u8; 8] = b"CZQCACHE";
pub(crate) const CACHE_VERSION: u32 = 1;
const INT8_CHUNK_LEN: usize = 65_536;
const MAX_CACHE_BYTES: u64 = 512 * 1024 * 1024;
pub(crate) const MAX_ENTRIES: usize = 2_000_000;
pub(crate) const MAX_SCOPES_IN_CACHE: usize = 200_000;
pub(crate) const MAX_STRING_BYTES: usize = 4096;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Vector storage and scan precision mode for [`QuantizedScanCache`] (`SRC-05b`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuantizationMode {
    /// Full 32-bit IEEE-754 floating-point scan (exact baseline).
    #[default]
    None,
    /// Symmetric per-vector int8 quantization (`scale = max(|v_i|) / 127.0`).
    Int8,
    /// Pure-Rust IEEE-754 binary16 (`f16`) quantization.
    F16,
}

impl QuantizationMode {
    pub(crate) fn tag(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Int8 => 1,
            Self::F16 => 2,
        }
    }

    pub(crate) fn from_tag(tag: u8) -> Result<Self, EmbedError> {
        match tag {
            0 => Ok(Self::None),
            1 => Ok(Self::Int8),
            2 => Ok(Self::F16),
            _ => Err(EmbedError::Storage(format!(
                "unknown quantization mode tag {tag}"
            ))),
        }
    }
}

/// Convert an `f32` value to IEEE-754 binary16 (`f16`) bits in pure safe Rust.
///
/// Uses round-to-nearest-even for normal and subnormal values, saturates overflows to `±inf`,
/// and canonicalizes NaNs.
pub fn f32_to_f16_bits(value: f32) -> u16 {
    let bits = value.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp = ((bits >> 23) & 0xff) as i32;
    let frac = bits & 0x007f_ffff;

    if exp == 0xff {
        if frac != 0 {
            return sign | 0x7e00;
        }
        return sign | 0x7c00;
    }

    let unbiased = exp - 127;
    if unbiased > 15 {
        return sign | 0x7c00;
    }
    if unbiased >= -14 {
        let half_exp = ((unbiased + 15) as u16) << 10;
        let round_bit = 0x0000_1000;
        let rounded = frac + round_bit - 1 + ((frac >> 13) & 1);
        if rounded >= 0x0080_0000 {
            let next_exp = (unbiased + 16) as u16;
            if next_exp > 30 {
                return sign | 0x7c00;
            }
            return sign | (next_exp << 10);
        }
        return sign | half_exp | ((rounded >> 13) as u16);
    }

    // Smallest nonzero f16 subnormal is 2^-24, so halfway to zero is 2^-25 (unbiased == -25,
    // frac == 0 -> rounds to even 0; unbiased == -25, frac > 0 -> rounds up to 0x0001).
    if unbiased < -25 {
        return sign;
    }

    // Subnormal half: implicit leading 1 bit shifted right into the 10-bit significand.
    let mant = frac | 0x0080_0000;
    let shift = (-14 - unbiased + 13) as u32;
    let half_shift = 1u32 << (shift - 1);
    let lsb = (mant >> shift) & 1;
    let rounded = mant + half_shift - 1 + lsb;
    let half_frac = (rounded >> shift) as u16;
    sign | half_frac
}

/// Convert IEEE-754 binary16 (`f16`) bits back to `f32` in pure safe Rust.
pub fn f16_bits_to_f32(bits: u16) -> f32 {
    let sign = u32::from(bits & 0x8000) << 16;
    let exp = u32::from((bits >> 10) & 0x1f);
    let frac = u32::from(bits & 0x03ff);

    if exp == 0 {
        if frac == 0 {
            return f32::from_bits(sign);
        }
        let mut norm_frac = frac;
        let mut shift = 0u32;
        while (norm_frac & 0x0400) == 0 {
            norm_frac <<= 1;
            shift += 1;
        }
        norm_frac &= 0x03ff;
        let f32_exp = (127 - 14 - shift) << 23;
        return f32::from_bits(sign | f32_exp | (norm_frac << 13));
    }
    if exp == 0x1f {
        let f32_frac = if frac != 0 { 0x0040_0000 } else { 0 };
        return f32::from_bits(sign | 0x7f80_0000 | f32_frac);
    }
    let f32_exp = (exp + 127 - 15) << 23;
    f32::from_bits(sign | f32_exp | (frac << 13))
}

/// Symmetric per-vector int8 quantization: returns `(scale, quantized)`.
fn quantize_int8_into(vector: &[f32], out: &mut Vec<i8>) -> f32 {
    let max_abs = vector
        .iter()
        .map(|value| value.abs())
        .fold(0.0_f32, f32::max);
    if max_abs == 0.0 || !max_abs.is_finite() {
        out.resize(out.len() + vector.len(), 0);
        return 0.0;
    }
    let scale = max_abs / 127.0;
    let inv_scale = 1.0 / scale;
    out.extend(
        vector
            .iter()
            .map(|&value| (value * inv_scale).round().clamp(-127.0, 127.0) as i8),
    );
    scale
}

/// Symmetric per-vector int8 quantization helper for a single vector.
pub(crate) fn quantize_int8(vector: &[f32]) -> (f32, Vec<i8>) {
    let mut out = Vec::with_capacity(vector.len());
    let scale = quantize_int8_into(vector, &mut out);
    (scale, out)
}

/// Chunked `i32`-accumulated dot product between two quantized `i8` vectors.
fn dot_int8(a: &[i8], a_scale: f32, b: &[i8], b_scale: f32) -> f64 {
    let mut total = 0_i64;
    for (chunk_a, chunk_b) in a.chunks(INT8_CHUNK_LEN).zip(b.chunks(INT8_CHUNK_LEN)) {
        let mut acc = 0_i32;
        for (&x, &y) in chunk_a.iter().zip(chunk_b.iter()) {
            acc += i32::from(x) * i32::from(y);
        }
        total += i64::from(acc);
    }
    (total as f64 * f64::from(a_scale) * f64::from(b_scale)).clamp(0.0, 1.0)
}

fn dot_f16(query: &[f32], stored: &[u16]) -> f64 {
    let mut sum = 0.0_f64;
    for (&q, &s) in query.iter().zip(stored.iter()) {
        sum += f64::from(q) * f64::from(f16_bits_to_f32(s));
    }
    sum.clamp(0.0, 1.0)
}

fn dot_f32(query: &[f32], stored: &[f32]) -> f64 {
    let mut sum = 0.0_f64;
    for (&q, &s) in query.iter().zip(stored.iter()) {
        sum += f64::from(q) * f64::from(s);
    }
    sum.clamp(0.0, 1.0)
}

#[derive(Debug)]
pub(crate) struct CacheEntry {
    /// Whole-record ID for `vectors` rows, or `parent_id` for `event_passages` rows.
    pub(crate) id: String,
    pub(crate) scope_idx: u32,
}

#[derive(Debug)]
pub(crate) enum PayloadBuffer {
    F32(Vec<f32>),
    Int8 { data: Vec<i8>, scales: Vec<f32> },
    F16(Vec<u16>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CacheSignature {
    pub(crate) model_id: String,
    pub(crate) dims: usize,
    pub(crate) last_seq: u64,
    pub(crate) store_path: Option<Vec<u8>>,
    pub(crate) store_file: Option<String>,
    pub(crate) vector_count: u64,
    pub(crate) passage_count: u64,
}

/// Warm, contiguous vector table for sub-10 ms quantized cosine scanning (`SRC-05b`).
///
/// Includes both whole-record vectors (`vectors`) and optional Event passages (`event_passages`),
/// folding passage similarities back to their parent `EventId` (`max(whole_sim, max_passage_sim)`).
#[derive(Debug)]
pub struct QuantizedScanCache {
    pub(crate) mode: QuantizationMode,
    pub(crate) sig: CacheSignature,
    pub(crate) scopes: Vec<String>,
    pub(crate) scope_index: HashMap<String, u32>,
    pub(crate) entries: Vec<CacheEntry>,
    pub(crate) has_duplicate_ids: bool,
    pub(crate) payload: PayloadBuffer,
}

impl QuantizedScanCache {
    /// Sibling `.qcache` path for a given vector database file.
    pub fn cache_path(index_path: &Path) -> PathBuf {
        let mut name = index_path.as_os_str().to_owned();
        name.push(".qcache");
        PathBuf::from(name)
    }

    /// Precision mode stored in this cache.
    pub fn mode(&self) -> QuantizationMode {
        self.mode
    }

    /// Model ID recorded in this cache.
    pub fn model_id(&self) -> &str {
        &self.sig.model_id
    }

    /// Embedding vector dimension recorded in this cache.
    pub fn dims(&self) -> usize {
        self.sig.dims
    }

    /// Change-log watermark recorded when this cache was built.
    pub fn last_seq(&self) -> u64 {
        self.sig.last_seq
    }

    /// Total number of cached vectors (whole-record + passages).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the cache holds zero vectors.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Build a quantized scan cache directly from an open [`VectorIndex`].
    pub fn build_from_index(
        index: &VectorIndex,
        mode: QuantizationMode,
    ) -> Result<Self, EmbedError> {
        Self::build_from_conn(index.conn(), mode, None)
    }

    /// Build a quantized scan cache directly from an open [`VectorReader`].
    pub fn build_from_reader(
        reader: &VectorReader,
        mode: QuantizationMode,
    ) -> Result<Self, EmbedError> {
        Self::build_from_conn(reader.conn(), mode, None)
    }

    pub(crate) fn build_from_conn(
        conn: &Connection,
        mode: QuantizationMode,
        deadline: Option<Instant>,
    ) -> Result<Self, EmbedError> {
        remaining(deadline)?;
        let sig = read_signature(conn)?.ok_or_else(|| {
            EmbedError::Storage("vector index has no initialized model".to_owned())
        })?;
        validate_model(&sig.model_id, sig.dims)?;

        let mut payload = match mode {
            QuantizationMode::None => PayloadBuffer::F32(Vec::with_capacity(
                ((sig.vector_count + sig.passage_count) as usize).saturating_mul(sig.dims),
            )),
            QuantizationMode::Int8 => PayloadBuffer::Int8 {
                data: Vec::with_capacity(
                    ((sig.vector_count + sig.passage_count) as usize).saturating_mul(sig.dims),
                ),
                scales: Vec::with_capacity((sig.vector_count + sig.passage_count) as usize),
            },
            QuantizationMode::F16 => PayloadBuffer::F16(Vec::with_capacity(
                ((sig.vector_count + sig.passage_count) as usize).saturating_mul(sig.dims),
            )),
        };

        let mut scopes: Vec<String> = Vec::new();
        let mut scope_index: HashMap<String, u32> = HashMap::new();
        let mut entries: Vec<CacheEntry> =
            Vec::with_capacity((sig.vector_count + sig.passage_count) as usize);
        let mut seen_ids: HashMap<String, ()> = HashMap::new();
        let mut has_duplicate_ids = false;
        let mut scratch = vec![0.0_f32; sig.dims];

        let mut ingest_row = |id: String, scope: String, blob: &[u8]| -> Result<(), EmbedError> {
            if !blob.len().is_multiple_of(4) || blob.len() / 4 != sig.dims {
                return Err(EmbedError::InvalidVector(VectorFault::Malformed(
                    "invalid stored vector length".to_owned(),
                )));
            }
            for (dst, &bytes) in scratch.iter_mut().zip(blob.as_chunks::<4>().0) {
                let value = f32::from_le_bytes(bytes);
                if !value.is_finite() {
                    return Err(EmbedError::InvalidVector(VectorFault::NonFinite));
                }
                *dst = value;
            }
            let scope_idx = match scope_index.get(&scope) {
                Some(&idx) => idx,
                None => {
                    let idx = u32::try_from(scopes.len()).map_err(|_| {
                        EmbedError::Storage("too many distinct scopes in cache".to_owned())
                    })?;
                    scope_index.insert(scope.clone(), idx);
                    scopes.push(scope);
                    idx
                }
            };
            if seen_ids.insert(id.clone(), ()).is_some() {
                has_duplicate_ids = true;
            }
            match &mut payload {
                PayloadBuffer::F32(data) => data.extend_from_slice(&scratch),
                PayloadBuffer::Int8 { data, scales } => {
                    let scale = quantize_int8_into(&scratch, data);
                    scales.push(scale);
                }
                PayloadBuffer::F16(data) => {
                    data.extend(scratch.iter().map(|&value| f32_to_f16_bits(value)));
                }
            }
            entries.push(CacheEntry { id, scope_idx });
            Ok(())
        };

        let sql_dims = i64::try_from(sig.dims)
            .map_err(|_| EmbedError::Storage("dims out of SQLite range".to_owned()))?;
        let mut stmt = conn.prepare(
            "SELECT id, scope_id, vec FROM vectors WHERE model_id = ?1 AND dims = ?2 ORDER BY id ASC",
        )?;
        let mut rows = stmt.query(rusqlite::params![sig.model_id, sql_dims])?;
        let mut row_idx = 0usize;
        while let Some(row) = rows.next()? {
            if row_idx & 63 == 0 {
                remaining(deadline)?;
            }
            row_idx += 1;
            let id: String = row.get(0)?;
            let scope: String = row.get(1)?;
            let blob = row
                .get_ref(2)?
                .as_blob()
                .map_err(|error| EmbedError::Storage(error.to_string()))?;
            ingest_row(id, scope, blob)?;
        }

        if has_event_passages(conn)? {
            let mut stmt = conn.prepare(
                "SELECT parent_id, scope_id, vec FROM event_passages
                 WHERE model_id = ?1 AND dims = ?2
                 ORDER BY parent_id ASC, passage_idx ASC",
            )?;
            let mut rows = stmt.query(rusqlite::params![sig.model_id, sql_dims])?;
            while let Some(row) = rows.next()? {
                if row_idx & 63 == 0 {
                    remaining(deadline)?;
                }
                row_idx += 1;
                let id: String = row.get(0)?;
                let scope: String = row.get(1)?;
                let blob = row
                    .get_ref(2)?
                    .as_blob()
                    .map_err(|error| EmbedError::Storage(error.to_string()))?;
                ingest_row(id, scope, blob)?;
            }
        }

        Ok(Self {
            mode,
            sig,
            scopes,
            scope_index,
            entries,
            has_duplicate_ids,
            payload,
        })
    }

    /// Persist this cache atomically to the sibling `.qcache` file (Unix mode `0600`).
    #[allow(clippy::disallowed_methods)]
    pub fn save(&self, index_path: &Path) -> Result<PathBuf, EmbedError> {
        use std::fs::{self, OpenOptions};
        use std::io::Write;

        let target = Self::cache_path(index_path);
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        if let Ok(meta) = fs::symlink_metadata(&target)
            && !meta.is_file()
        {
            return Err(EmbedError::Storage(
                "expected a regular quantized cache file".to_owned(),
            ));
        }

        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".qcache.{}.{}.tmp", std::process::id(), seq);
        let tmp_path = parent.join(tmp_name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp_path)?;
        let write_result = self.encode_into(&mut file).and_then(|()| {
            file.flush()?;
            file.sync_all()?;
            Ok(())
        });
        drop(file);
        if let Err(error) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(error);
        }
        if let Err(error) = fs::rename(&tmp_path, &target) {
            let _ = fs::remove_file(&tmp_path);
            return Err(error.into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;
        }
        Ok(target)
    }

    /// Load a quantized cache from the sibling `.qcache` file if it exists.
    pub fn load(index_path: &Path) -> Result<Option<Self>, EmbedError> {
        Self::load_with_deadline(index_path, None)
    }

    /// Load a quantized cache from the sibling `.qcache` file while honoring `deadline` (`CON-13`).
    #[allow(clippy::disallowed_methods)]
    pub fn load_with_deadline(
        index_path: &Path,
        deadline: Option<Instant>,
    ) -> Result<Option<Self>, EmbedError> {
        use std::fs::{self, OpenOptions};
        use std::io::Read;

        remaining(deadline)?;
        let path = Self::cache_path(index_path);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if !metadata.is_file() {
            return Err(EmbedError::Storage(
                "expected a regular quantized cache file".to_owned(),
            ));
        }
        if metadata.len() > MAX_CACHE_BYTES {
            return Err(EmbedError::Storage(
                "quantized cache exceeds maximum allowed size".to_owned(),
            ));
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            if let Some(flags) = libc_o_nofollow() {
                options.custom_flags(flags);
            }
        }
        let mut file = options.open(&path)?;
        let opened_meta = file.metadata()?;
        if !opened_meta.is_file() {
            return Err(EmbedError::Storage(
                "expected a regular quantized cache file".to_owned(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if opened_meta.dev() != metadata.dev() || opened_meta.ino() != metadata.ino() {
                return Err(EmbedError::Storage(
                    "quantized cache file changed during open".to_owned(),
                ));
            }
        }
        if opened_meta.len() > MAX_CACHE_BYTES {
            return Err(EmbedError::Storage(
                "quantized cache exceeds maximum allowed size".to_owned(),
            ));
        }
        // Read in bounded 256 KiB chunks so an expired deadline aborts immediately rather than
        // blocking for up to MAX_CACHE_BYTES.
        const READ_CHUNK_BYTES: usize = 256 * 1024;
        let mut bytes = Vec::with_capacity((opened_meta.len() as usize).min(READ_CHUNK_BYTES));
        let mut buf = [0u8; READ_CHUNK_BYTES];
        loop {
            remaining(deadline)?;
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if (bytes.len() as u64).saturating_add(n as u64) > MAX_CACHE_BYTES {
                return Err(EmbedError::Storage(
                    "quantized cache exceeds maximum allowed size".to_owned(),
                ));
            }
            bytes.extend_from_slice(&buf[..n]);
        }
        decode_cache(&bytes, deadline).map(Some)
    }

    /// Remove a sibling `.qcache` file if present and NOT matching the live DB signature (`STO-09`).
    ///
    /// Called by `VectorIndex::sync` when no new `change_log` entries are pending so a retry after
    /// an earlier `.qcache` unlink failure still cleans up any stale or unreadable cache file.
    pub(crate) fn remove_if_stale_for_conn(
        index_path: &Path,
        conn: &Connection,
    ) -> Result<(), EmbedError> {
        let cache_path = Self::cache_path(index_path);
        match std::fs::symlink_metadata(&cache_path) {
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        }
        let fresh = match Self::load(index_path) {
            Ok(Some(cache)) => match read_signature(conn)? {
                Some(live) => cache.sig == live,
                None => false,
            },
            Ok(None) => return Ok(()),
            Err(_) => false,
        };
        if !fresh {
            Self::remove_cache_file(index_path)?;
        }
        Ok(())
    }

    /// Remove a sibling `.qcache` file if present (`US-09`, `STO-09`).
    ///
    /// Returns `Ok(())` if the file was removed or did not exist; propagates non-`NotFound` I/O
    /// errors so `forget`/`Purge` cannot silently leave derived vectors behind on disk.
    #[allow(clippy::disallowed_methods)]
    pub fn remove_cache_file(index_path: &Path) -> Result<(), EmbedError> {
        let path = Self::cache_path(index_path);
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Load a valid sibling `.qcache` matching `reader` and `mode`, or rebuild from `reader`.
    pub fn load_or_build(
        index_path: &Path,
        reader: &VectorReader,
        mode: QuantizationMode,
    ) -> Result<Self, EmbedError> {
        Self::load_or_build_with_deadline(index_path, reader, mode, None)
    }

    /// [`Self::load_or_build`] enforcing `deadline` across file load, decode, and fallback build.
    pub fn load_or_build_with_deadline(
        index_path: &Path,
        reader: &VectorReader,
        mode: QuantizationMode,
        deadline: Option<Instant>,
    ) -> Result<Self, EmbedError> {
        remaining(deadline)?;
        match Self::load_with_deadline(index_path, deadline) {
            Ok(Some(cache)) if cache.matches_conn(reader.conn(), mode)? => return Ok(cache),
            Ok(_) => {}
            Err(EmbedError::Timeout) => return Err(EmbedError::Timeout),
            Err(_) => {}
        }
        Self::build_from_conn(reader.conn(), mode, deadline)
    }

    /// Whether this cache's metadata matches the live index database and precision mode.
    pub(crate) fn matches_conn(
        &self,
        conn: &Connection,
        mode: QuantizationMode,
    ) -> Result<bool, EmbedError> {
        if self.mode != mode {
            return Ok(false);
        }
        let Some(live) = read_signature(conn)? else {
            return Ok(false);
        };
        Ok(self.sig == live)
    }

    /// Scan cached vectors for `scope_ids` and return top-`k` nearest neighbors.
    ///
    /// Event passage vectors fold back to their parent `EventId` (`max(whole_sim, max_passage_sim)`).
    pub fn query(
        &self,
        query_vec: &[f32],
        scope_ids: &[ScopeId],
        k: usize,
        deadline: Option<Instant>,
    ) -> Result<Vec<Neighbor>, EmbedError> {
        self.query_filtered(query_vec, scope_ids, k, false, deadline)
    }

    /// Scan cached vectors for `scope_ids`, optionally restricting to `Item` records (`it_*`)
    /// before top-`k` selection so high-scoring Events never crowd out matching Items.
    pub(crate) fn query_filtered(
        &self,
        query_vec: &[f32],
        scope_ids: &[ScopeId],
        k: usize,
        items_only: bool,
        deadline: Option<Instant>,
    ) -> Result<Vec<Neighbor>, EmbedError> {
        remaining(deadline)?;
        if scope_ids.is_empty() || k == 0 || self.entries.is_empty() {
            return Ok(Vec::new());
        }
        let effective_k = k.min(self.entries.len());
        let mut normalized = query_vec.to_vec();
        validate_vector(&normalized, self.sig.dims)?;
        if normalized.iter().all(|&value| value == 0.0) {
            return Ok(Vec::new());
        }
        normalize(&mut normalized, self.sig.dims)?;

        let mut allowed_scope = vec![false; self.scopes.len()];
        let mut any_scope = false;
        for scope in scope_ids {
            if let Some(&idx) = self.scope_index.get(scope.as_str()) {
                allowed_scope[idx as usize] = true;
                any_scope = true;
            }
        }
        if !any_scope {
            return Ok(Vec::new());
        }

        let dims = self.sig.dims;
        let query_i8 = match self.mode {
            QuantizationMode::Int8 => Some(quantize_int8(&normalized)),
            QuantizationMode::None | QuantizationMode::F16 => None,
        };

        let fold_duplicates = self.has_duplicate_ids && !items_only;
        let mut best_by_id: HashMap<&str, f64> = if fold_duplicates {
            HashMap::with_capacity(self.entries.len().min(4096))
        } else {
            HashMap::new()
        };
        let mut top: Vec<Neighbor> = Vec::with_capacity(effective_k.min(1024));

        for (index, entry) in self.entries.iter().enumerate() {
            if index & 255 == 0 {
                remaining(deadline)?;
            }
            if !allowed_scope[entry.scope_idx as usize] {
                continue;
            }
            if items_only && !entry.id.starts_with("it_") {
                continue;
            }
            let offset = index * dims;
            let similarity = match (&self.payload, &query_i8) {
                (PayloadBuffer::F32(data), _) => dot_f32(&normalized, &data[offset..offset + dims]),
                (PayloadBuffer::Int8 { data, scales }, Some((q_scale, q_vec))) => {
                    dot_int8(q_vec, *q_scale, &data[offset..offset + dims], scales[index])
                }
                (PayloadBuffer::F16(data), _) => dot_f16(&normalized, &data[offset..offset + dims]),
                (PayloadBuffer::Int8 { .. }, None) => continue,
            };
            if fold_duplicates {
                best_by_id
                    .entry(entry.id.as_str())
                    .and_modify(|best| {
                        if similarity > *best {
                            *best = similarity;
                        }
                    })
                    .or_insert(similarity);
            } else {
                insert_top_k(&mut top, &entry.id, similarity, effective_k);
            }
        }

        if fold_duplicates {
            for (id, similarity) in best_by_id {
                remaining(deadline)?;
                insert_top_k(&mut top, id, similarity, effective_k);
            }
        }
        Ok(top)
    }

    fn encode_into(&self, writer: &mut impl std::io::Write) -> Result<(), EmbedError> {
        encode_cache(self, writer)
    }
}

fn read_signature(conn: &Connection) -> Result<Option<CacheSignature>, EmbedError> {
    let has_passages = has_event_passages(conn)?;
    let passage_count_sql = if has_passages {
        "(SELECT count(*) FROM event_passages)"
    } else {
        "0"
    };
    let row = conn
        .query_row(
            &format!(
                "SELECT s.last_seq, s.model_id, s.dims, s.store_path, s.store_file,
                        (SELECT count(*) FROM vectors), {passage_count_sql}
                 FROM sync_state AS s WHERE s.id = 1"
            ),
            [],
            |row| {
                Ok(RawSignature {
                    last_seq: row.get(0)?,
                    model_id: row.get(1)?,
                    dims: row.get(2)?,
                    store_path: row.get(3)?,
                    store_file: row.get(4)?,
                    vector_count: row.get(5)?,
                    passage_count: row.get(6)?,
                })
            },
        )
        .map(Some)
        .or_else(|error| match error {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?;
    let Some(raw) = row else {
        return Ok(None);
    };
    Ok(Some(CacheSignature {
        model_id: raw.model_id,
        dims: usize::try_from(raw.dims)
            .map_err(|_| EmbedError::Storage("invalid stored dims".to_owned()))?,
        last_seq: u64::try_from(raw.last_seq)
            .map_err(|_| EmbedError::Storage("invalid stored last_seq".to_owned()))?,
        store_path: raw.store_path,
        store_file: raw.store_file,
        vector_count: u64::try_from(raw.vector_count)
            .map_err(|_| EmbedError::Storage("invalid vector count".to_owned()))?,
        passage_count: u64::try_from(raw.passage_count)
            .map_err(|_| EmbedError::Storage("invalid passage count".to_owned()))?,
    }))
}

struct RawSignature {
    last_seq: i64,
    model_id: String,
    dims: i64,
    store_path: Option<Vec<u8>>,
    store_file: Option<String>,
    vector_count: i64,
    passage_count: i64,
}

fn insert_top_k(top: &mut Vec<Neighbor>, id: &str, similarity: f64, k: usize) {
    let position = top.partition_point(|other| {
        other.similarity > similarity || (other.similarity == similarity && other.id.as_str() < id)
    });
    if position < k {
        if top.len() == k {
            top.pop();
        }
        top.insert(
            position,
            Neighbor {
                id: id.to_owned(),
                similarity,
            },
        );
    }
}
