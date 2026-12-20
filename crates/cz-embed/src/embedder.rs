use std::time::Instant;

use crate::{EmbedError, VectorFault};

/// Synchronous whole-text embedding adapter.
pub trait Embedder: Send + Sync {
    /// Model ID recorded in the index; a change requires a rebuild.
    fn model_id(&self) -> &str;
    /// Number of coordinates per vector.
    fn dims(&self) -> usize;

    /// Return one vector per input, in input order. Observe the deadline when supplied.
    fn embed(&self, texts: &[&str], deadline: Option<Instant>)
    -> Result<Vec<Vec<f32>>, EmbedError>;
}

/// Deterministic lexical feature hashing for offline tests and smoke runs.
///
/// It is lexical only: texts that share no words or trigrams get unrelated vectors, so it gives
/// no semantic or paraphrase recall. Use a real model (Ollama) for that.
///
/// Each text is lowercased and split on non-alphanumeric characters. Every token contributes one
/// whole-token feature and one feature per three-character window. Work is bounded linearly and
/// cheaply: only the first [`HASH_MAX_INPUT_BYTES`] bytes of a text (cut back to a character
/// boundary) are read, and only the first [`HASH_MAX_TOKEN_CHARS`] characters of a token are
/// hashed. A text without any alphanumeric token (including an empty one) yields the all-zero
/// vector, which the index treats as not embeddable. `embed` never fails on valid UTF-8 except
/// when a supplied deadline has passed.
pub struct HashEmbedder {
    dims: usize,
    model_id: String,
}

/// Bytes of each text that [`HashEmbedder`] reads.
pub const HASH_MAX_INPUT_BYTES: usize = 32 * 1024;
/// Characters of each token that [`HashEmbedder`] hashes.
pub const HASH_MAX_TOKEN_CHARS: usize = 64;

/// Model ID of the hash adapter: the label `HashEmbedder::default()` and `mem` both use.
pub const HASH_MODEL_ID: &str = "hash-256";
/// Dimensions of the hash adapter.
pub const HASH_DIMS: usize = 256;

impl Default for HashEmbedder {
    /// [`HASH_DIMS`] dimensions labeled [`HASH_MODEL_ID`].
    fn default() -> Self {
        Self {
            dims: HASH_DIMS,
            model_id: HASH_MODEL_ID.to_owned(),
        }
    }
}

impl HashEmbedder {
    /// Label the same deterministic adapter with the caller's configured model ID.
    pub fn with_model_id(model_id: String, dims: usize) -> Result<Self, EmbedError> {
        validate_model(&model_id, dims)?;
        Ok(Self { dims, model_id })
    }
}

impl Embedder for HashEmbedder {
    fn model_id(&self) -> &str {
        &self.model_id
    }

    fn dims(&self) -> usize {
        self.dims
    }

    fn embed(
        &self,
        texts: &[&str],
        deadline: Option<Instant>,
    ) -> Result<Vec<Vec<f32>>, EmbedError> {
        texts
            .iter()
            .map(|text| {
                remaining(deadline)?;
                let mut vector = vec![0.0; self.dims];
                let mut bucket = |bytes: &[u8]| {
                    let hash = fnv1a(bytes.iter().copied());
                    vector[(hash % self.dims as u64) as usize] += 1.0;
                };
                let lowercase = bounded_prefix(text, HASH_MAX_INPUT_BYTES).to_lowercase();
                let mut featureless = true;
                for token in lowercase.split(|ch: char| !ch.is_alphanumeric()) {
                    if token.is_empty() {
                        continue;
                    }
                    featureless = false;
                    let token = bounded_chars(token, HASH_MAX_TOKEN_CHARS);
                    bucket(token.as_bytes());

                    // Keep UTF-8 character offsets so trigrams contain exactly three characters.
                    let offsets = token.char_indices();
                    for ((start, _), (last, ch)) in offsets.clone().zip(offsets.skip(2)) {
                        bucket(&token.as_bytes()[start..last + ch.len_utf8()]);
                    }
                }
                if featureless {
                    // Token-free text has nothing to hash: return the all-zero vector, which the
                    // index treats as not embeddable.
                    remaining(deadline)?;
                    return Ok(vector);
                }
                normalize(&mut vector, self.dims)?;
                remaining(deadline)?;
                Ok(vector)
            })
            .collect()
    }
}

/// Longest prefix of `text` within `max_bytes`, cut back to a character boundary.
fn bounded_prefix(text: &str, max_bytes: usize) -> &str {
    let mut end = text.len().min(max_bytes);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Prefix of `token` holding at most `max_chars` characters.
fn bounded_chars(token: &str, max_chars: usize) -> &str {
    token
        .char_indices()
        .nth(max_chars)
        .map_or(token, |(end, _)| &token[..end])
}

fn fnv1a(bytes: impl Iterator<Item = u8>) -> u64 {
    bytes.fold(0xcbf29ce484222325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3)
    })
}

pub(crate) fn validate_model(model_id: &str, dims: usize) -> Result<(), EmbedError> {
    if model_id.trim().is_empty() || dims == 0 || i64::try_from(dims).is_err() {
        return Err(EmbedError::Config(
            "a model ID and positive dimensions are required".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_vector(vector: &[f32], dims: usize) -> Result<(), EmbedError> {
    if vector.len() != dims {
        return Err(EmbedError::InvalidVector(VectorFault::Dims {
            expected: dims,
            actual: vector.len(),
        }));
    }
    if vector.iter().any(|value| !value.is_finite()) {
        return Err(EmbedError::InvalidVector(VectorFault::NonFinite));
    }
    Ok(())
}

pub(crate) fn normalize(vector: &mut [f32], dims: usize) -> Result<(), EmbedError> {
    validate_vector(vector, dims)?;
    let norm = vector
        .iter()
        .map(|&value| f64::from(value).powi(2))
        .sum::<f64>()
        .sqrt();
    if norm == 0.0 {
        return Err(EmbedError::InvalidVector(VectorFault::ZeroNorm));
    }
    for value in vector {
        *value = (f64::from(*value) / norm) as f32;
    }
    Ok(())
}

pub(crate) fn check_batch(vectors: &[Vec<f32>], count: usize) -> Result<(), EmbedError> {
    if vectors.len() != count {
        return Err(EmbedError::InvalidVector(VectorFault::Count {
            expected: count,
            actual: vectors.len(),
        }));
    }
    Ok(())
}

pub(crate) fn remaining(
    deadline: Option<Instant>,
) -> Result<Option<std::time::Duration>, EmbedError> {
    deadline
        .map(|deadline| {
            let remaining = deadline.saturating_duration_since(now());
            if remaining.is_zero() {
                return Err(EmbedError::Timeout);
            }
            Ok(remaining)
        })
        .transpose()
}

// The sidecar's synchronous request budget uses wall-clock elapsed time.
#[allow(clippy::disallowed_methods)]
pub(crate) fn now() -> Instant {
    Instant::now()
}
