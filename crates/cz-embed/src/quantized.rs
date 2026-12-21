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
use crate::{EmbedError, VectorFault, VectorIndex, VectorReader};

const CACHE_MAGIC: &[u8; 8] = b"CZQCACHE";
const CACHE_VERSION: u32 = 1;
const INT8_CHUNK_LEN: usize = 65_536;
const MAX_CACHE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_ENTRIES: usize = 2_000_000;
const MAX_SCOPES_IN_CACHE: usize = 200_000;
const MAX_STRING_BYTES: usize = 4096;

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
    fn tag(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Int8 => 1,
            Self::F16 => 2,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, EmbedError> {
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

    if unbiased < -24 {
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
        let f32_exp = (127 - 15 - shift) << 23;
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
struct CacheEntry {
    /// Whole-record ID for `vectors` rows, or `parent_id` for `event_passages` rows.
    id: String,
    scope_idx: u32,
}

#[derive(Debug)]
enum PayloadBuffer {
    F32(Vec<f32>),
    Int8 { data: Vec<i8>, scales: Vec<f32> },
    F16(Vec<u16>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheSignature {
    model_id: String,
    dims: usize,
    last_seq: u64,
    store_path: Option<Vec<u8>>,
    store_file: Option<String>,
    vector_count: u64,
    passage_count: u64,
}

/// Warm, contiguous vector table for sub-10 ms quantized cosine scanning (`SRC-05b`).
///
/// Includes both whole-record vectors (`vectors`) and optional Event passages (`event_passages`),
/// folding passage similarities back to their parent `EventId` (`max(whole_sim, max_passage_sim)`).
#[derive(Debug)]
pub struct QuantizedScanCache {
    mode: QuantizationMode,
    sig: CacheSignature,
    scopes: Vec<String>,
    scope_index: HashMap<String, u32>,
    entries: Vec<CacheEntry>,
    has_duplicate_ids: bool,
    payload: PayloadBuffer,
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
        Self::build_from_conn(index.conn(), mode)
    }

    /// Build a quantized scan cache directly from an open [`VectorReader`].
    pub fn build_from_reader(
        reader: &VectorReader,
        mode: QuantizationMode,
    ) -> Result<Self, EmbedError> {
        Self::build_from_conn(reader.conn(), mode)
    }

    pub(crate) fn build_from_conn(
        conn: &Connection,
        mode: QuantizationMode,
    ) -> Result<Self, EmbedError> {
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
        while let Some(row) = rows.next()? {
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
    #[allow(clippy::disallowed_methods)]
    pub fn load(index_path: &Path) -> Result<Option<Self>, EmbedError> {
        use std::fs::{self, OpenOptions};
        use std::io::Read;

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
        let mut bytes = Vec::with_capacity(opened_meta.len() as usize);
        file.read_to_end(&mut bytes)?;
        Self::decode(&bytes).map(Some)
    }

    /// Remove a sibling `.qcache` file if present (best-effort invalidation on mutation).
    #[allow(clippy::disallowed_methods)]
    pub fn remove_cache_file(index_path: &Path) {
        let path = Self::cache_path(index_path);
        let _ = std::fs::remove_file(path);
    }

    /// Load a valid sibling `.qcache` matching `reader` and `mode`, or rebuild from `reader`.
    pub fn load_or_build(
        index_path: &Path,
        reader: &VectorReader,
        mode: QuantizationMode,
    ) -> Result<Self, EmbedError> {
        if let Ok(Some(cache)) = Self::load(index_path)
            && cache.matches_conn(reader.conn(), mode)?
        {
            return Ok(cache);
        }
        Self::build_from_reader(reader, mode)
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
        remaining(deadline)?;
        if scope_ids.is_empty() || k == 0 || self.entries.is_empty() {
            return Ok(Vec::new());
        }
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

        let mut best_by_id: HashMap<&str, f64> = if self.has_duplicate_ids {
            HashMap::with_capacity(self.entries.len().min(4096))
        } else {
            HashMap::new()
        };
        let mut top: Vec<Neighbor> = Vec::with_capacity(k);

        for (index, entry) in self.entries.iter().enumerate() {
            if index & 255 == 0 {
                remaining(deadline)?;
            }
            if !allowed_scope[entry.scope_idx as usize] {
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
            if self.has_duplicate_ids {
                best_by_id
                    .entry(entry.id.as_str())
                    .and_modify(|best| {
                        if similarity > *best {
                            *best = similarity;
                        }
                    })
                    .or_insert(similarity);
            } else {
                insert_top_k(&mut top, &entry.id, similarity, k);
            }
        }

        if self.has_duplicate_ids {
            for (id, similarity) in best_by_id {
                remaining(deadline)?;
                insert_top_k(&mut top, id, similarity, k);
            }
        }
        Ok(top)
    }

    fn encode_into(&self, writer: &mut impl std::io::Write) -> Result<(), EmbedError> {
        writer.write_all(CACHE_MAGIC)?;
        write_u32(writer, CACHE_VERSION)?;
        writer.write_all(&[self.mode.tag()])?;
        write_bytes(writer, self.sig.model_id.as_bytes())?;
        write_u64(writer, self.sig.dims as u64)?;
        write_u64(writer, self.sig.last_seq)?;
        write_opt_bytes(writer, self.sig.store_path.as_deref())?;
        write_opt_bytes(writer, self.sig.store_file.as_deref().map(str::as_bytes))?;
        write_u64(writer, self.sig.vector_count)?;
        write_u64(writer, self.sig.passage_count)?;

        write_u32(
            writer,
            u32::try_from(self.scopes.len())
                .map_err(|_| EmbedError::Storage("too many scopes".to_owned()))?,
        )?;
        for scope in &self.scopes {
            write_bytes(writer, scope.as_bytes())?;
        }
        write_u32(
            writer,
            u32::try_from(self.entries.len())
                .map_err(|_| EmbedError::Storage("too many cache entries".to_owned()))?,
        )?;
        for entry in &self.entries {
            write_bytes(writer, entry.id.as_bytes())?;
            write_u32(writer, entry.scope_idx)?;
        }
        writer.write_all(&[u8::from(self.has_duplicate_ids)])?;

        match &self.payload {
            PayloadBuffer::F32(data) => {
                for &value in data {
                    writer.write_all(&value.to_le_bytes())?;
                }
            }
            PayloadBuffer::Int8 { data, scales } => {
                for &scale in scales {
                    writer.write_all(&scale.to_le_bytes())?;
                }
                let raw: Vec<u8> = data.iter().map(|&value| value as u8).collect();
                writer.write_all(&raw)?;
            }
            PayloadBuffer::F16(data) => {
                for &bits in data {
                    writer.write_all(&bits.to_le_bytes())?;
                }
            }
        }
        Ok(())
    }

    fn decode(bytes: &[u8]) -> Result<Self, EmbedError> {
        let mut cursor = Cursor::new(bytes);
        let magic = cursor.read_slice(8)?;
        if magic != CACHE_MAGIC {
            return Err(EmbedError::Storage(
                "invalid quantized cache magic".to_owned(),
            ));
        }
        let version = cursor.read_u32()?;
        if version != CACHE_VERSION {
            return Err(EmbedError::Storage(format!(
                "unsupported quantized cache version {version}"
            )));
        }
        let mode = QuantizationMode::from_tag(cursor.read_u8()?)?;
        let model_id = cursor.read_string(MAX_STRING_BYTES)?;
        let dims = usize::try_from(cursor.read_u64()?)
            .map_err(|_| EmbedError::Storage("cache dims overflow".to_owned()))?;
        validate_model(&model_id, dims)?;
        let last_seq = cursor.read_u64()?;
        let store_path = cursor.read_opt_bytes(MAX_STRING_BYTES)?;
        let store_file = cursor
            .read_opt_bytes(MAX_STRING_BYTES)?
            .map(|b| {
                String::from_utf8(b).map_err(|_| EmbedError::Storage("invalid UTF-8".to_owned()))
            })
            .transpose()?;
        let vector_count = cursor.read_u64()?;
        let passage_count = cursor.read_u64()?;

        let scope_count = cursor.read_u32()? as usize;
        if scope_count > MAX_SCOPES_IN_CACHE {
            return Err(EmbedError::Storage("too many scopes in cache".to_owned()));
        }
        let mut scopes = Vec::with_capacity(scope_count);
        let mut scope_index = HashMap::with_capacity(scope_count);
        for idx in 0..scope_count {
            let scope = cursor.read_string(MAX_STRING_BYTES)?;
            scope_index.insert(scope.clone(), idx as u32);
            scopes.push(scope);
        }

        let entry_count = cursor.read_u32()? as usize;
        if entry_count > MAX_ENTRIES {
            return Err(EmbedError::Storage("too many entries in cache".to_owned()));
        }
        let mut entries = Vec::with_capacity(entry_count);
        for _ in 0..entry_count {
            let id = cursor.read_string(MAX_STRING_BYTES)?;
            let scope_idx = cursor.read_u32()?;
            if (scope_idx as usize) >= scope_count {
                return Err(EmbedError::Storage(
                    "cache scope index out of bounds".to_owned(),
                ));
            }
            entries.push(CacheEntry { id, scope_idx });
        }
        let dup_flag = cursor.read_u8()?;
        if dup_flag > 1 {
            return Err(EmbedError::Storage(
                "invalid cache duplicate flag".to_owned(),
            ));
        }
        let has_duplicate_ids = dup_flag == 1;

        let total_coords = entry_count
            .checked_mul(dims)
            .ok_or_else(|| EmbedError::Storage("cache coordinate count overflow".to_owned()))?;
        let payload = match mode {
            QuantizationMode::None => {
                let raw = cursor.read_slice(total_coords.checked_mul(4).ok_or_else(|| {
                    EmbedError::Storage("cache byte count overflow".to_owned())
                })?)?;
                let mut data = Vec::with_capacity(total_coords);
                for &chunk in raw.as_chunks::<4>().0 {
                    let value = f32::from_le_bytes(chunk);
                    if !value.is_finite() {
                        return Err(EmbedError::Storage(
                            "non-finite cache coordinate".to_owned(),
                        ));
                    }
                    data.push(value);
                }
                PayloadBuffer::F32(data)
            }
            QuantizationMode::Int8 => {
                let raw_scales =
                    cursor.read_slice(entry_count.checked_mul(4).ok_or_else(|| {
                        EmbedError::Storage("cache scale count overflow".to_owned())
                    })?)?;
                let mut scales = Vec::with_capacity(entry_count);
                for &chunk in raw_scales.as_chunks::<4>().0 {
                    let scale = f32::from_le_bytes(chunk);
                    if !scale.is_finite() || scale < 0.0 {
                        return Err(EmbedError::Storage("invalid cache scale".to_owned()));
                    }
                    scales.push(scale);
                }
                let raw = cursor.read_slice(total_coords)?;
                let data = raw.iter().map(|&b| b as i8).collect();
                PayloadBuffer::Int8 { data, scales }
            }
            QuantizationMode::F16 => {
                let raw = cursor.read_slice(total_coords.checked_mul(2).ok_or_else(|| {
                    EmbedError::Storage("cache byte count overflow".to_owned())
                })?)?;
                let data = raw
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&chunk| u16::from_le_bytes(chunk))
                    .collect();
                PayloadBuffer::F16(data)
            }
        };

        if !cursor.is_eof() {
            return Err(EmbedError::Storage(
                "trailing bytes in quantized cache".to_owned(),
            ));
        }

        Ok(Self {
            mode,
            sig: CacheSignature {
                model_id,
                dims,
                last_seq,
                store_path,
                store_file,
                vector_count,
                passage_count,
            },
            scopes,
            scope_index,
            entries,
            has_duplicate_ids,
            payload,
        })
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

fn write_u32(writer: &mut impl std::io::Write, value: u32) -> Result<(), EmbedError> {
    writer.write_all(&value.to_le_bytes()).map_err(Into::into)
}

fn write_u64(writer: &mut impl std::io::Write, value: u64) -> Result<(), EmbedError> {
    writer.write_all(&value.to_le_bytes()).map_err(Into::into)
}

fn write_bytes(writer: &mut impl std::io::Write, bytes: &[u8]) -> Result<(), EmbedError> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| EmbedError::Storage("cache field too large".to_owned()))?;
    write_u32(writer, len)?;
    writer.write_all(bytes).map_err(Into::into)
}

fn write_opt_bytes(
    writer: &mut impl std::io::Write,
    bytes: Option<&[u8]>,
) -> Result<(), EmbedError> {
    match bytes {
        Some(bytes) => {
            writer.write_all(&[1])?;
            write_bytes(writer, bytes)
        }
        None => writer.write_all(&[0]).map_err(Into::into),
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos == self.bytes.len()
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], EmbedError> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&end| end <= self.bytes.len())
            .ok_or_else(|| EmbedError::Storage("truncated quantized cache".to_owned()))?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, EmbedError> {
        Ok(self.read_slice(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32, EmbedError> {
        let bytes = self.read_slice(4)?;
        let arr: [u8; 4] = bytes
            .try_into()
            .map_err(|_| EmbedError::Storage("truncated u32".to_owned()))?;
        Ok(u32::from_le_bytes(arr))
    }

    fn read_u64(&mut self) -> Result<u64, EmbedError> {
        let bytes = self.read_slice(8)?;
        let arr: [u8; 8] = bytes
            .try_into()
            .map_err(|_| EmbedError::Storage("truncated u64".to_owned()))?;
        Ok(u64::from_le_bytes(arr))
    }

    fn read_string(&mut self, max_len: usize) -> Result<String, EmbedError> {
        let len = self.read_u32()? as usize;
        if len > max_len {
            return Err(EmbedError::Storage("cache string too large".to_owned()));
        }
        let bytes = self.read_slice(len)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| EmbedError::Storage("invalid UTF-8 in cache".to_owned()))
    }

    fn read_opt_bytes(&mut self, max_len: usize) -> Result<Option<Vec<u8>>, EmbedError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => {
                let len = self.read_u32()? as usize;
                if len > max_len {
                    return Err(EmbedError::Storage("cache field too large".to_owned()));
                }
                Ok(Some(self.read_slice(len)?.to_vec()))
            }
            _ => Err(EmbedError::Storage(
                "invalid optional flag in cache".to_owned(),
            )),
        }
    }
}

#[cfg(unix)]
fn libc_o_nofollow() -> Option<i32> {
    // O_NOFOLLOW values without pulling in a new libc dependency.
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        Some(0x0100)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    {
        Some(0o100000)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        Some(0o400000)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        None
    }
}
