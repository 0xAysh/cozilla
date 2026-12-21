use std::collections::HashMap;
use std::io::Write;
use std::time::Instant;

use crate::EmbedError;
use crate::embedder::{remaining, validate_model};
use crate::quantized::{
    CACHE_MAGIC, CACHE_VERSION, CacheEntry, CacheSignature, MAX_ENTRIES, MAX_SCOPES_IN_CACHE,
    MAX_STRING_BYTES, PayloadBuffer, QuantizationMode, QuantizedScanCache,
};

pub(crate) fn encode_cache(
    cache: &QuantizedScanCache,
    writer: &mut impl Write,
) -> Result<(), EmbedError> {
    writer.write_all(CACHE_MAGIC)?;
    write_u32(writer, CACHE_VERSION)?;
    writer.write_all(&[cache.mode.tag()])?;
    write_bytes(writer, cache.sig.model_id.as_bytes())?;
    write_u64(writer, cache.sig.dims as u64)?;
    write_u64(writer, cache.sig.last_seq)?;
    write_opt_bytes(writer, cache.sig.store_path.as_deref())?;
    write_opt_bytes(writer, cache.sig.store_file.as_deref().map(str::as_bytes))?;
    write_u64(writer, cache.sig.vector_count)?;
    write_u64(writer, cache.sig.passage_count)?;

    write_u32(
        writer,
        u32::try_from(cache.scopes.len())
            .map_err(|_| EmbedError::Storage("too many scopes".to_owned()))?,
    )?;
    for scope in &cache.scopes {
        write_bytes(writer, scope.as_bytes())?;
    }
    write_u32(
        writer,
        u32::try_from(cache.entries.len())
            .map_err(|_| EmbedError::Storage("too many cache entries".to_owned()))?,
    )?;
    for entry in &cache.entries {
        write_bytes(writer, entry.id.as_bytes())?;
        write_u32(writer, entry.scope_idx)?;
    }
    writer.write_all(&[u8::from(cache.has_duplicate_ids)])?;

    match &cache.payload {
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

pub(crate) fn decode_cache(
    bytes: &[u8],
    deadline: Option<Instant>,
) -> Result<QuantizedScanCache, EmbedError> {
    remaining(deadline)?;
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
        .map(|b| String::from_utf8(b).map_err(|_| EmbedError::Storage("invalid UTF-8".to_owned())))
        .transpose()?;
    let vector_count = cursor.read_u64()?;
    let passage_count = cursor.read_u64()?;

    let scope_count = cursor.read_u32()? as usize;
    if scope_count > MAX_SCOPES_IN_CACHE {
        return Err(EmbedError::Storage("too many scopes in cache".to_owned()));
    }
    let init_scopes = scope_count.min(cursor.remaining_len() / 4);
    let mut scopes = Vec::with_capacity(init_scopes);
    let mut scope_index = HashMap::with_capacity(init_scopes);
    for idx in 0..scope_count {
        if idx & 255 == 0 {
            remaining(deadline)?;
        }
        let scope = cursor.read_string(MAX_STRING_BYTES)?;
        scope_index.insert(scope.clone(), idx as u32);
        scopes.push(scope);
    }

    let entry_count = cursor.read_u32()? as usize;
    if entry_count > MAX_ENTRIES {
        return Err(EmbedError::Storage("too many entries in cache".to_owned()));
    }
    let init_entries = entry_count.min(cursor.remaining_len() / 8);
    let mut entries = Vec::with_capacity(init_entries);
    for idx in 0..entry_count {
        if idx & 255 == 0 {
            remaining(deadline)?;
        }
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

    remaining(deadline)?;
    let total_coords = entry_count
        .checked_mul(dims)
        .ok_or_else(|| EmbedError::Storage("cache coordinate count overflow".to_owned()))?;
    let payload =
        match mode {
            QuantizationMode::None => {
                let raw = cursor.read_slice(total_coords.checked_mul(4).ok_or_else(|| {
                    EmbedError::Storage("cache byte count overflow".to_owned())
                })?)?;
                let mut data = Vec::with_capacity(total_coords);
                for (i, &chunk) in raw.as_chunks::<4>().0.iter().enumerate() {
                    if i & 16_383 == 0 {
                        remaining(deadline)?;
                    }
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
                for (i, &chunk) in raw_scales.as_chunks::<4>().0.iter().enumerate() {
                    if i & 4095 == 0 {
                        remaining(deadline)?;
                    }
                    let scale = f32::from_le_bytes(chunk);
                    if !scale.is_finite() || scale < 0.0 {
                        return Err(EmbedError::Storage("invalid cache scale".to_owned()));
                    }
                    scales.push(scale);
                }
                remaining(deadline)?;
                let raw = cursor.read_slice(total_coords)?;
                let data = raw.iter().map(|&b| b as i8).collect();
                PayloadBuffer::Int8 { data, scales }
            }
            QuantizationMode::F16 => {
                let raw = cursor.read_slice(total_coords.checked_mul(2).ok_or_else(|| {
                    EmbedError::Storage("cache byte count overflow".to_owned())
                })?)?;
                let mut data = Vec::with_capacity(total_coords);
                for (i, &chunk) in raw.as_chunks::<2>().0.iter().enumerate() {
                    if i & 16_383 == 0 {
                        remaining(deadline)?;
                    }
                    data.push(u16::from_le_bytes(chunk));
                }
                PayloadBuffer::F16(data)
            }
        };

    remaining(deadline)?;
    if !cursor.is_eof() {
        return Err(EmbedError::Storage(
            "trailing bytes in quantized cache".to_owned(),
        ));
    }

    Ok(QuantizedScanCache {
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

fn write_u32(writer: &mut impl Write, value: u32) -> Result<(), EmbedError> {
    writer.write_all(&value.to_le_bytes()).map_err(Into::into)
}

fn write_u64(writer: &mut impl Write, value: u64) -> Result<(), EmbedError> {
    writer.write_all(&value.to_le_bytes()).map_err(Into::into)
}

fn write_bytes(writer: &mut impl Write, bytes: &[u8]) -> Result<(), EmbedError> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| EmbedError::Storage("cache field too large".to_owned()))?;
    write_u32(writer, len)?;
    writer.write_all(bytes).map_err(Into::into)
}

fn write_opt_bytes(writer: &mut impl Write, bytes: Option<&[u8]>) -> Result<(), EmbedError> {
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

    fn remaining_len(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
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
pub(crate) fn libc_o_nofollow() -> Option<i32> {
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
