//! Explicit vector index maintenance (CON-11, SRC-05).

use clap::Subcommand;
use cz_core::{Clock, Entropy, ForgetMode, Kernel, KernelError, WorkspaceFs};
use cz_embed::{
    EmbedError, EmbedStatus, Embedder, PassageConfig, QuantizationMode, SyncReport, VectorIndex,
    VectorReader,
};
use serde_json::json;

use super::{CommandEnv, write_line};
use crate::embedding::embed_error;

/// Subcommands under `mem embed`.
#[derive(Debug, Subcommand)]
pub enum EmbedCommands {
    /// Synchronize the index with the Kernel change log.
    Sync {
        /// Maximum number of change-log entries to process (default: all pending).
        #[arg(long)]
        max: Option<usize>,
    },
    /// Report whether embeddings are enabled and how far the index has caught up.
    Status,
    /// Reset the index and replay the change log with the configured model.
    Rebuild,
}

pub(crate) fn cmd_embed<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    command: EmbedCommands,
) -> Result<i32, KernelError> {
    match command {
        EmbedCommands::Status => status(env),
        EmbedCommands::Sync { max } => {
            if max == Some(0) {
                return Err(KernelError::InvalidInput(
                    "embed sync --max must be positive".to_owned(),
                ));
            }
            update(env, |index, kernel, embedder| {
                index.sync(kernel, embedder, max.unwrap_or(usize::MAX))
            })
        }
        EmbedCommands::Rebuild => update(env, VectorIndex::rebuild),
    }
}

fn status<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
) -> Result<i32, KernelError> {
    let enabled = env.launch.embedding.is_some();
    let status = if enabled {
        // Read-only: never create, migrate, or lock the index, so a running sync cannot fail it.
        let path = env.launch.vector_index_path()?;
        match VectorReader::open_existing(path).map_err(embed_error)? {
            Some(reader) => reader.status_with_kernel(env.kernel),
            None => EmbedStatus::default().with_kernel_lag(env.kernel),
        }
        .map_err(embed_error)?
    } else {
        EmbedStatus::default()
    };
    let output = if env.as_json {
        let mut obj = serde_json::Map::new();
        obj.insert("enabled".to_owned(), json!(enabled));
        obj.insert("model_id".to_owned(), json!(status.model_id));
        obj.insert("dims".to_owned(), json!(status.dims));
        obj.insert("last_seq".to_owned(), json!(status.last_seq));
        obj.insert("vector_count".to_owned(), json!(status.vector_count));
        obj.insert("pending".to_owned(), json!(status.pending));
        // Report reranker status when configured (CON-11) while keeping pre-M4b JSON keys exact when off.
        if let Some(ref rerank) = env.launch.rerank {
            obj.insert(
                "reranker".to_owned(),
                json!({
                    "enabled": true,
                    "backend": rerank.backend_name(),
                    "model_id": rerank.model_id(),
                }),
            );
        }
        serde_json::to_string(&serde_json::Value::Object(obj))?
    } else {
        let embed_part = if enabled {
            format!(
                "Embeddings enabled, {} vectors, cursor {}, {} pending",
                status.vector_count,
                status.last_seq,
                status.pending.unwrap_or_default()
            )
        } else {
            "Embeddings disabled".to_owned()
        };
        match &env.launch.rerank {
            Some(rerank) => format!(
                "{embed_part}; reranker enabled ({}: {})",
                rerank.backend_name(),
                rerank.model_id()
            ),
            None => format!("{embed_part}; reranker disabled"),
        }
    };
    write_line(env.io.stdout, &output)?;
    Ok(0)
}

fn update<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    run: impl FnOnce(
        &mut VectorIndex,
        &Kernel<C, F, E>,
        &dyn Embedder,
    ) -> Result<SyncReport, EmbedError>,
) -> Result<i32, KernelError> {
    let config = env.launch.embedding.as_ref().ok_or_else(|| {
        KernelError::InvalidInput(
            "embeddings are disabled; set MEM_EMBED_BACKEND to hash or ollama".to_owned(),
        )
    })?;
    let embedder = config.embedder()?;
    let mut index = open_index(env)?;
    index.set_sync_timeout(config.sync_timeout);
    if config.passages {
        index
            .set_passage_config(PassageConfig {
                enabled: true,
                ..PassageConfig::default()
            })
            .map_err(embed_error)?;
    }
    let report = run(&mut index, env.kernel, embedder.as_ref()).map_err(embed_error)?;
    if config.quantization != QuantizationMode::None && index.status().model_id.is_some() {
        index
            .write_quantized_cache(config.quantization)
            .map_err(embed_error)?;
    }
    let output = if env.as_json {
        serde_json::to_string(&json!({
            "enabled": true,
            "model_id": embedder.model_id(),
            "dims": embedder.dims(),
            "processed": report.entries,
            "upserted": report.upserted,
            "deleted": report.deleted,
            "last_seq": report.last_seq,
        }))?
    } else {
        format!(
            "Processed {} changes, upserted {}, deleted {}, cursor {}",
            report.entries, report.upserted, report.deleted, report.last_seq
        )
    };
    write_line(env.io.stdout, &output)?;
    Ok(0)
}

/// Delete a forgotten record's vector at once when embeddings are enabled and the store's vector
/// file exists (SRC-05, US-09). Never creates the file; Purge also truncates its WAL.
pub(crate) fn forget_vector<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &CommandEnv<'_, '_, C, F, E>,
    id: &str,
    mode: ForgetMode,
) -> Result<(), KernelError> {
    if env.launch.embedding.is_none() {
        return Ok(());
    }
    let path = env.launch.vector_index_path()?;
    if VectorReader::open_existing(&path)
        .map_err(embed_error)?
        .is_none()
    {
        return Ok(());
    }
    let mut index = VectorIndex::open(path).map_err(embed_error)?;
    index.forget(env.kernel, id, mode).map_err(embed_error)?;
    Ok(())
}

fn open_index<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &CommandEnv<'_, '_, C, F, E>,
) -> Result<VectorIndex, KernelError> {
    let home = &env.launch.mem_home;
    crate::init::ensure_mem_home(home)?;
    VectorIndex::open(env.launch.vector_index_path()?).map_err(embed_error)
}
