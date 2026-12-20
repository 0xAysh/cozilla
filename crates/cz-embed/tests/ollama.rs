#![allow(clippy::unwrap_used, clippy::disallowed_methods)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use cz_embed::{EmbedError, Embedder, OllamaConfig, OllamaEmbedder};

fn config(base_url: &str) -> OllamaConfig {
    OllamaConfig {
        base_url: base_url.to_owned(),
        model_id: "local-model".to_owned(),
        dims: 2,
    }
}

fn server(response: &'static str, delay: Duration) -> (String, JoinHandle<serde_json::Value>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut reader = BufReader::new(&mut stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim_end(), "POST /api/embed HTTP/1.1");
        let mut len = 0;
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            if name.eq_ignore_ascii_case("content-length") {
                len = value.trim().parse().unwrap();
            }
            if name.eq_ignore_ascii_case("content-type") {
                assert_eq!(value.trim(), "application/json");
            }
        }
        let mut bytes = vec![0; len];
        reader.read_exact(&mut bytes).unwrap();
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            response.len()
        )
        .unwrap();
        thread::sleep(delay);
        // A deadline may close the client before the body is written.
        stream.write_all(response.as_bytes()).ok();
        serde_json::from_slice(&bytes).unwrap()
    });
    (url, server)
}

#[test]
fn posts_batch_to_ollama() {
    let (url, server) = server(
        r#"{"model":"local-model","embeddings":[[0.6,0.8],[1,0]]}"#,
        Duration::ZERO,
    );
    let embedder = OllamaEmbedder::new(config(&url)).unwrap();
    let vectors = embedder
        .embed(
            &["one", "two"],
            Some(Instant::now() + Duration::from_secs(2)),
        )
        .unwrap();
    assert_eq!(vectors, vec![vec![0.6, 0.8], vec![1.0, 0.0]]);
    assert_eq!(
        server.join().unwrap(),
        serde_json::json!({"model": "local-model", "input": ["one", "two"]})
    );
}

#[test]
fn rejects_non_loopback_ollama_urls() {
    for url in [
        "https://127.0.0.1:11434",
        "http://192.168.1.10:11434",
        "http://[::2]:11434",
        "http://localhost.example.com:11434",
        "http://localhost@127.0.0.1:11434",
        "http://127.0.0.1:11434?model=other",
    ] {
        assert!(
            matches!(OllamaEmbedder::new(config(url)), Err(EmbedError::Config(_))),
            "{url}"
        );
    }
    for url in [
        "http://127.255.1.2",
        "http://[::1]:11434",
        "http://localhost:11434",
    ] {
        assert!(OllamaEmbedder::new(config(url)).is_ok(), "{url}");
    }
}

#[test]
fn ollama_deadline_covers_response_body() {
    let (url, server) = server(r#"{"embeddings":[[1,0]]}"#, Duration::from_millis(400));
    let embedder = OllamaEmbedder::new(config(&url)).unwrap();
    let start = Instant::now();
    assert!(matches!(
        embedder.embed(&["one"], Some(start + Duration::from_millis(100))),
        Err(EmbedError::Timeout)
    ));
    assert!(start.elapsed() < Duration::from_millis(350));
    server.join().unwrap();
}

#[test]
fn rejects_invalid_ollama_vectors() {
    for response in [
        r#"{"embeddings":[[1]]}"#,
        r#"{"embeddings":[[1e60,0]]}"#,
        r#"{"embeddings":[]}"#,
    ] {
        let (url, server) = server(response, Duration::ZERO);
        let embedder = OllamaEmbedder::new(config(&url)).unwrap();
        assert!(matches!(
            embedder.embed(&["one"], Some(Instant::now() + Duration::from_secs(2))),
            Err(EmbedError::InvalidVector(_))
        ));
        server.join().unwrap();
    }
}

/// Answer one request with a bare status line and a small error body.
fn status_server(status: &'static str) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut reader = BufReader::new(&mut stream);
        let mut line = String::new();
        let mut len = 0;
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                len = value.trim().parse().unwrap();
            }
        }
        let mut bytes = vec![0; len];
        reader.read_exact(&mut bytes).unwrap();
        let body = r#"{"error":"nope"}"#;
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
    });
    (url, server)
}

#[test]
fn ollama_input_rejections_are_unembeddable_and_other_statuses_transient() {
    for (status, unembeddable) in [
        ("400 Bad Request", true),
        ("413 Payload Too Large", true),
        ("422 Unprocessable Entity", true),
        ("404 Not Found", false),
        ("500 Internal Server Error", false),
        ("503 Service Unavailable", false),
    ] {
        let (url, server) = status_server(status);
        let embedder = OllamaEmbedder::new(config(&url)).unwrap();
        let result = embedder.embed(&["one"], Some(Instant::now() + Duration::from_secs(2)));
        if unembeddable {
            assert!(
                matches!(result, Err(EmbedError::Unembeddable(_))),
                "{status}: {result:?}"
            );
        } else {
            assert!(
                matches!(result, Err(EmbedError::Http(_))),
                "{status}: {result:?}"
            );
        }
        server.join().unwrap();
    }
}

/// Answer every request: inputs containing "Poison" get a coordinate that overflows `f32`
/// (non-finite once parsed); all others get a valid vector of `dims` coordinates.
fn poisoning_server(dims: usize) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            let mut len = 0;
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    len = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; len];
            reader.read_exact(&mut body).unwrap();
            let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let vectors: Vec<String> = request["input"]
                .as_array()
                .unwrap()
                .iter()
                .map(|input| {
                    let first = if input.as_str().unwrap().contains("Poison") {
                        "1e60"
                    } else {
                        "1"
                    };
                    let rest = ",0".repeat(dims - 1);
                    format!("[{first}{rest}]")
                })
                .collect();
            let response = format!("{{\"embeddings\":[{}]}}", vectors.join(","));
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                response.len()
            )
            .unwrap();
        }
    });
    url
}

#[test]
fn non_finite_record_is_skipped_but_wrong_dimensions_stop_sync() {
    use cz_core::KernelConfig;
    use cz_embed::VectorIndex;
    use cz_testkit::kernel_fixtures::{chain, ctx, ensure_scope, item_request, temp_sim_kernel};

    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    let context = ctx(None, chain(scope.as_str(), &[]));
    for title in ["Poison record", "Healthy record"] {
        kernel
            .save_item(item_request(&context, scope.as_str(), title))
            .unwrap();
    }
    let url = poisoning_server(2);
    let mut index = VectorIndex::open(dir.path().join("vectors.db")).unwrap();

    // Embedding the poisoned record alone is still non-finite: no vector, and the page advances.
    let embedder = OllamaEmbedder::new(config(&url)).unwrap();
    let report = index.sync(&kernel, &embedder, 500).unwrap();
    assert_eq!((report.last_seq, report.upserted), (2, 1), "{report:?}");
    assert_eq!(index.status().vector_count, 1);

    // A model that does not produce MEM_EMBED_DIMS coordinates is a configuration error.
    let mut wrong = config(&url);
    wrong.dims = 3;
    let embedder = OllamaEmbedder::new(wrong).unwrap();
    let error = index.rebuild(&kernel, &embedder).unwrap_err();
    assert!(matches!(error, EmbedError::InvalidVector(_)), "{error:?}");
    assert_eq!(index.status().last_seq, 0, "no page advanced");
}
