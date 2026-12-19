use std::time::Instant;

use crate::EmbedError;

/// Synchronous whole-text embedding adapter.
pub trait Embedder: Send + Sync {
    fn model_id(&self) -> &str;
    fn dims(&self) -> usize;

    /// Return one vector per input, in input order. Observe the deadline when supplied.
    fn embed(&self, texts: &[&str], deadline: Option<Instant>)
    -> Result<Vec<Vec<f32>>, EmbedError>;
}

/// Deterministic lexical feature hashing for offline tests and smoke runs.
pub struct HashEmbedder {
    dims: usize,
    model_id: String,
}

impl Default for HashEmbedder {
    fn default() -> Self {
        Self {
            dims: 256,
            model_id: "hash-fnv1a-v1".to_owned(),
        }
    }
}

impl HashEmbedder {
    pub fn new(dims: usize) -> Result<Self, EmbedError> {
        Self::with_model_id("hash-fnv1a-v1".to_owned(), dims)
    }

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
                let lowercase = text.to_lowercase();
                for token in lowercase.split(|ch: char| !ch.is_alphanumeric()) {
                    if token.is_empty() {
                        continue;
                    }
                    remaining(deadline)?;
                    let hash = fnv1a(token.bytes());
                    vector[(hash % self.dims as u64) as usize] += 1.0;

                    // Keep UTF-8 character offsets so trigrams contain exactly three characters.
                    let offsets = token.char_indices();
                    for ((start, _), (last, ch)) in offsets.clone().zip(offsets.skip(2)) {
                        let end = last + ch.len_utf8();
                        let hash = fnv1a(token.as_bytes()[start..end].iter().copied());
                        vector[(hash % self.dims as u64) as usize] += 1.0;
                    }
                }
                normalize(&mut vector, self.dims)?;
                remaining(deadline)?;
                Ok(vector)
            })
            .collect()
    }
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
    if vector.len() != dims || vector.iter().any(|value| !value.is_finite()) {
        return Err(EmbedError::InvalidVector(format!(
            "expected {dims} finite coordinates"
        )));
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
        return Err(EmbedError::InvalidVector("zero norm".to_owned()));
    }
    for value in vector {
        *value = (f64::from(*value) / norm) as f32;
    }
    Ok(())
}

pub(crate) fn check_batch(vectors: &[Vec<f32>], count: usize) -> Result<(), EmbedError> {
    if vectors.len() != count {
        return Err(EmbedError::InvalidVector(format!(
            "expected {count} vectors, got {}",
            vectors.len()
        )));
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
