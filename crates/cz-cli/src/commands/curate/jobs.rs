//! One private recovery file per batch. The Kernel receipt remains the only spend
//! and apply-once authority. Files contain no prompts, results or caller identity.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use cz_coding::{CodingHarness, CurationBatch, CurationInputSet};
use cz_core::{
    Clock, CurationRunId, CurationTier, Entropy, Kernel, KernelError, RequestContext, ScopeId,
    WorkspaceFs,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::transport::{BatchStatus, Failure, Transport};
use super::{CommandEnv, CurationConfig};
use crate::config::Provider;
use crate::local_files;

const MAX_JOB_BYTES: u64 = 1024 * 1024;
const WINDOW_MS: i64 = 86_400_000;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    provider: Provider,
    endpoint: String,
    model: String,
    provider_job_id: Option<String>,
    run_id: CurationRunId,
    input_set: CurationInputSet,
    rates: [f64; 3],
}

// The first part of the filename identifies just the work, even if the
// receipt becomes unreadable. Do not silently pay again for the same inputs.
fn batch_key<'a>(
    scope: &'a ScopeId,
    tier: CurationTier,
    ids: impl Iterator<Item = &'a str>,
) -> String {
    let mut digest = Sha256::new();
    for field in [scope.as_str(), tier.as_db_str()].into_iter().chain(ids) {
        digest.update((field.len() as u64).to_le_bytes());
        digest.update(field.as_bytes());
    }
    local_files::hex_lower(&digest.finalize())
}

impl Job {
    fn name(&self, custom_id: &str) -> String {
        let input = &self.input_set;
        let scope = &input.scope_chain.primary;
        let key = if input.tier == CurationTier::RemSynthesis {
            batch_key(scope, input.tier, input.item_ids.iter().map(|i| i.as_str()))
        } else {
            batch_key(
                scope,
                input.tier,
                input.event_ids.iter().map(|e| e.as_str()),
            )
        };
        format!("{key}-{custom_id}.json")
    }
}

fn storage(err: impl std::fmt::Display) -> KernelError {
    KernelError::Storage(format!("curation job storage: {err}"))
}

// Serialize the check through publication of the provider ID, including the
// first submission before the job directory exists. Plain calls share the lock.
// No SQLite transaction spans a network request.
#[cfg(unix)]
fn guard(home: &Path, batch: bool) -> Result<Option<File>, KernelError> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let dir = match rustix::fs::open(home, flags, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(rustix::io::Errno::NOENT) if !batch => return Ok(None),
        Err(rustix::io::Errno::NOENT) => {
            local_files::open_private_dir(home, local_files::current_uid(), "MEM_HOME")?
        }
        Err(e) => return Err(storage(e)),
    };
    if batch { dir.lock() } else { dir.lock_shared() }.map_err(storage)?;
    Ok(Some(dir))
}

pub(super) struct Jobs {
    path: PathBuf,
    #[cfg(unix)]
    dir: File,
    store: Sha256,
}

impl Jobs {
    pub(super) fn open(home: &Path, db: &Path) -> Result<Self, KernelError> {
        let path = home.join("curation-jobs");
        #[cfg(unix)]
        let dir =
            local_files::open_private_dir(&path, local_files::current_uid(), "curation jobs")?;
        #[cfg(not(unix))]
        local_files::ensure_private_dir_non_unix(&path, "curation jobs")?;
        let db = db.canonicalize().map_err(storage)?;
        let mut store = Sha256::new();
        store.update(db.as_os_str().as_encoded_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = db.metadata().map_err(storage)?;
            store.update(meta.dev().to_le_bytes());
            store.update(meta.ino().to_le_bytes());
        }
        Ok(Self {
            path,
            #[cfg(unix)]
            dir,
            store,
        })
    }

    // Bind the filename and provider custom_id to this store and the complete
    // immutable submission. A copied or damaged file cannot direct a collection.
    fn custom_id(&self, job: &Job) -> Result<String, KernelError> {
        let mut digest = self.store.clone();
        digest.update(serde_json::to_vec(&(
            job.provider,
            &job.endpoint,
            &job.model,
            &job.run_id,
            &job.input_set,
            job.rates,
        ))?);
        Ok(local_files::hex_lower(&digest.finalize()))
    }

    fn save(&self, name: &str, job: &Job) -> Result<(), KernelError> {
        let bytes = serde_json::to_vec(job)?;
        if bytes.len() as u64 > MAX_JOB_BYTES {
            return Err(KernelError::PayloadTooLarge(
                "curation job too large".into(),
            ));
        }
        let path = self.path.join(name);
        #[cfg(unix)]
        {
            local_files::replace_at(&self.dir, name.as_ref(), &path, &bytes, 0o600)?;
            self.dir.sync_all().map_err(storage)
        }
        #[cfg(not(unix))]
        local_files::replace_path_non_unix(&self.path, name.as_ref(), &path, &bytes)
    }

    fn remove(&self, name: &str) -> Result<(), KernelError> {
        #[cfg(unix)]
        match rustix::fs::unlinkat(&self.dir, name, rustix::fs::AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(e) => Err(storage(e)),
        }
        #[cfg(not(unix))]
        fs::remove_file(self.path.join(name)).map_err(storage)
    }

    fn read(&self, name: &str) -> Option<(Job, i64)> {
        #[cfg(unix)]
        let file = {
            use rustix::fs::{Mode, OFlags};
            use std::os::unix::fs::MetadataExt;
            let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
            let file = File::from(rustix::fs::openat(&self.dir, name, flags, Mode::empty()).ok()?);
            let meta = file.metadata().ok()?;
            if !meta.is_file()
                || meta.uid() != local_files::current_uid()
                || meta.mode() & 0o7777 != 0o600
                || meta.nlink() != 1
            {
                return None;
            }
            file
        };
        #[cfg(not(unix))]
        let file = {
            let path = self.path.join(name);
            if !fs::symlink_metadata(&path).ok()?.is_file() {
                return None;
            }
            #[allow(clippy::disallowed_methods)]
            File::open(path).ok()?
        };
        let modified = file
            .metadata()
            .ok()?
            .modified()
            .ok()?
            .duration_since(UNIX_EPOCH)
            .ok()?;
        let mut bytes = Vec::new();
        file.take(MAX_JOB_BYTES + 1).read_to_end(&mut bytes).ok()?;
        if bytes.len() as u64 > MAX_JOB_BYTES {
            return None;
        }
        let job: Job = serde_json::from_slice(&bytes).ok()?;
        if name != job.name(&self.custom_id(&job).ok()?) {
            return None;
        }
        Some((job, i64::try_from(modified.as_millis()).ok()?))
    }

    fn poll<C: Clock, F: WorkspaceFs, E: Entropy>(
        &self,
        launch: &crate::LaunchConfig,
        kernel: &Kernel<C, F, E>,
        ctx: &RequestContext,
        job: &Job,
        id: &str,
    ) -> Result<BatchStatus, KernelError> {
        kernel.resolve_scope_chain(ctx, &job.input_set.scope_chain)?;
        // Only the current launch supplies the destination and credentials.
        // Prices, on the other hand, belong to the original submission.
        let config =
            CurationConfig::from_launch(launch, job.input_set.tier, None, true, Some(job.rates))?;
        if (config.provider, &config.url, &config.model)
            != (job.provider, &job.endpoint, &job.model)
        {
            return Ok(BatchStatus::Pending);
        }
        Transport::new(&config)?.collect(id, &self.custom_id(job)?)
    }

    pub(super) fn submit(
        &self,
        config: &CurationConfig,
        transport: &Transport<'_>,
        run_id: CurationRunId,
        input_set: CurationInputSet,
        body: &[u8],
    ) -> Result<(), Failure> {
        let mut job = Job {
            provider: config.provider,
            endpoint: config.url.clone(),
            model: config.model.clone(),
            provider_job_id: None,
            run_id,
            input_set,
            rates: config.rates.ok_or_else(|| {
                Failure::Unsent(KernelError::BudgetExceeded("missing batch prices".into()))
            })?,
        };
        let id = self.custom_id(&job).map_err(Failure::Unsent)?;
        let name = job.name(&id);
        self.save(&name, &job).map_err(Failure::Unsent)?;
        match transport.submit(&id, body) {
            Ok(provider_id) => {
                job.provider_job_id = Some(provider_id);
                self.save(&name, &job).map_err(Failure::PossiblyBilled)
            }
            Err(Failure::Unsent(error)) => {
                self.remove(&name).map_err(Failure::Unsent)?;
                Err(Failure::Unsent(error))
            }
            Err(error) => Err(error),
        }
    }
}

#[derive(Default)]
pub(super) struct Pending {
    pub stop: bool,
    unresolved: Vec<String>,
    #[cfg(unix)]
    guard: Option<File>,
}

impl Pending {
    fn remember(&mut self, name: &str) {
        if let Some((key, _)) = name.split_once('-') {
            self.unresolved.push(key.to_owned());
        }
    }

    // A lost creation reply never authorizes a retry of that same batch. It
    // does not prevent other work on this Scope, including a synchronous run.
    pub(super) fn duplicate(&self, scope: &ScopeId, batch: &CurationBatch) -> bool {
        let key = if batch.tier == CurationTier::RemSynthesis {
            batch_key(
                scope,
                batch.tier,
                batch.existing_items.iter().map(|i| i.id.as_str()),
            )
        } else {
            batch_key(
                scope,
                batch.tier,
                batch.events.iter().map(|e| e.id.as_str()),
            )
        };
        self.unresolved.contains(&key)
    }
}

pub(super) fn resume<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    ctx: &RequestContext,
    batch: bool,
    include_children: bool,
    summary: &mut Value,
) -> Result<Pending, KernelError> {
    let home = &env.launch.mem_home;
    let mut pending = Pending {
        #[cfg(unix)]
        guard: guard(home, batch)?,
        ..Default::default()
    };
    let path = home.join("curation-jobs");
    if !path.try_exists().map_err(storage)? {
        return Ok(pending);
    }
    let jobs = Jobs::open(home, &env.launch.db_path)?;
    let now = env.kernel.clock().now_ms().0;
    let harness = CodingHarness::with_default_policy(env.kernel)?;
    let mut error = None;
    for entry in fs::read_dir(path).map_err(storage)? {
        let name = entry.map_err(storage)?.file_name();
        let Some(name) = name.to_str().filter(|s| s.ends_with(".json")) else {
            continue;
        };
        let Some((job, modified)) = jobs.read(name) else {
            pending.remember(name);
            let _ = writeln!(
                env.io.stderr,
                "warning: ignored unsafe, corrupt or foreign curation job"
            );
            continue;
        };
        if job.input_set.scope_chain.primary != ctx.binding().primary {
            continue;
        }
        let Some(id) = job.provider_job_id.as_deref() else {
            let _ = writeln!(
                env.io.stderr,
                "unresolved batch without provider ID; reservation retained"
            );
            pending.remember(name);
            continue;
        };
        // The atomic replacement publishing the ID starts the local hold.
        // SQLite independently ages the charge from reservation time.
        let expired = now.saturating_sub(modified) >= WINDOW_MS;
        if !batch {
            if expired {
                let _ = writeln!(env.io.stderr, "batch past the 24-hour provider window");
                continue;
            }
            let _ = writeln!(
                env.io.stderr,
                "batch pending for this Scope; run mem curate --batch to collect"
            );
            pending.stop = true;
            break;
        }
        if !expired {
            // This invocation cannot submit anything new. Other callers can
            // now see the pending file while we poll. SQLite arbitrates races.
            pending.stop = true;
            #[cfg(unix)]
            drop(pending.guard.take());
        }
        let response = match jobs.poll(env.launch, env.kernel, ctx, &job, id) {
            Err(KernelError::QueryTimeout(_) | KernelError::InvalidInput(_)) if expired => {
                // The provider may no longer retain the job. Keep the file
                // for late collection without preventing unrelated work.
                let _ = writeln!(
                    env.io.stderr,
                    "unresolved batch past the 24-hour provider window"
                );
                pending.remember(name);
                continue;
            }
            Ok(BatchStatus::Pending) => {
                if expired {
                    let _ = writeln!(env.io.stderr, "batch past the 24-hour provider window");
                    pending.remember(name);
                } else {
                    let _ = writeln!(env.io.stderr, "batch pending for this Scope");
                }
                continue;
            }
            Ok(BatchStatus::Failed) => {
                Err(KernelError::InvalidInput("batch failed or expired".into()))
            }
            Ok(BatchStatus::Completed(response)) => Ok(response),
            Err(err) => {
                error.get_or_insert(err);
                continue;
            }
        };
        pending.stop = true;
        summary["tier"] = json!(job.input_set.tier);
        summary["reasoning_effort"] =
            json!(cz_coding::default_reasoning_effort(job.input_set.tier));
        summary["batch_size"] = json!(if job.input_set.tier == CurationTier::RemSynthesis {
            job.input_set.item_ids.len()
        } else {
            job.input_set.event_ids.len()
        });
        let promote = include_children || !job.input_set.scope_chain.extra_roots.is_empty();
        let applied = super::settle(
            &harness,
            env.kernel,
            ctx,
            job.run_id,
            job.input_set,
            response,
            summary,
        );
        match applied {
            Ok(true) => {
                summary["batch_status"] = json!("collected");
                super::reviews(&harness, ctx, promote, summary)?;
            }
            Ok(false) => {
                summary["batch_status"] = json!("already_settled");
                let _ = writeln!(env.io.stderr, "batch already settled; no changes");
            }
            Err(
                err @ (KernelError::Storage(_)
                | KernelError::Busy(_)
                | KernelError::InvariantViolation(_)),
            ) => {
                error.get_or_insert(err);
                continue;
            }
            Err(err) => {
                let _ = writeln!(
                    env.io.stderr,
                    "batch rejected; charge retained, no deltas applied"
                );
                error.get_or_insert(err);
            }
        }
        jobs.remove(name)?;
    }
    if let Some(err) = error {
        return Err(err);
    }
    Ok(pending)
}
