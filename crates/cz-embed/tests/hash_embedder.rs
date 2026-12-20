#![allow(clippy::unwrap_used, clippy::disallowed_methods)]

use std::time::{Duration, Instant};

use cz_embed::{Embedder, HashEmbedder};

fn unit_norm(vector: &[f32]) -> f64 {
    vector
        .iter()
        .map(|&value| f64::from(value).powi(2))
        .sum::<f64>()
        .sqrt()
}

#[test]
fn hash_embedder_never_fails_and_marks_token_free_text_unembeddable() {
    let embedder = HashEmbedder::default();
    let texts = [
        "",
        "\n\n",
        "   ",
        "!!! ??? ...",
        "\u{1F44D}\u{1F44D}",
        "ledger",
    ];
    let vectors = embedder.embed(&texts, None).unwrap();
    assert_eq!(vectors.len(), texts.len());
    // Token-free text yields the all-zero vector, which the index treats as not embeddable.
    for vector in &vectors[..5] {
        assert_eq!(vector, &vec![0.0; embedder.dims()]);
    }
    assert!((unit_norm(&vectors[5]) - 1.0).abs() < 1e-6);
    // Deterministic for identical input.
    assert_eq!(embedder.embed(&texts, None).unwrap(), vectors);
}

#[test]
fn hash_embedder_work_is_bounded_on_huge_input() {
    let embedder = HashEmbedder::default();
    let single_token = "a".repeat(512 * 1024);
    let words = "ledger reconciliation retry ".repeat(20 * 1024);
    for text in [single_token.as_str(), words.as_str()] {
        let started = Instant::now();
        let vectors = embedder.embed(&[text], None).unwrap();
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_millis(50), "took {elapsed:?}");
        assert!((unit_norm(&vectors[0]) - 1.0).abs() < 1e-6);
        assert_eq!(embedder.embed(&[text], None).unwrap(), vectors);
    }
}
