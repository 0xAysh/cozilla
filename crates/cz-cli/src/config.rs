//! Unified CLI launch configuration and Scope/PID bootstrap (`CON-01`, `MCP-05`, `OPEN-06`).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cz_core::{
    AuthorId, BrandConfig, ChannelName, Clock, EnsureScopeRequest, Entropy, ExternalCandidate,
    Kernel, KernelConfig, KernelError, RequestContext, ScopeChainRequest, ScopeId, SessionId,
    WorkspaceFs, WorkspaceRoot,
};
use cz_embed::{EmbedReranker, SemanticQuery};
use sha2::{Digest, Sha256};

use crate::auto_scope::{
    BindingSource, SHARED_LEARNINGS_SCOPE, resolve_workspace_scope, shared_learnings_scope,
};
use crate::embedding::{EmbeddingConfig, RerankConfig};
use crate::pid_session::{
    current_parent_pid, read_pid_session_file, resolve_harness_pid_from, resolve_mem_home_from,
};

/// Top-level CLI flag overrides merged ahead of environment variables.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CliOverrides {
    /// Explicit SQLite DB file path (`--db`).
    pub db: Option<PathBuf>,
    /// Explicit author identifier (`--author`).
    pub author: Option<String>,
    /// Explicit session identifier (`--session`).
    pub session: Option<String>,
    /// Explicit workspace root path (`--workspace-root`).
    pub workspace_root: Option<String>,
    /// Require explicit scope (`--strict-scope`); disables canonical auto-binding.
    pub strict_scope: bool,
    /// Explicit thread identifier for non-Git scratch auto-binding (`--thread-id`).
    pub thread_id: Option<String>,
    /// Opt out of attaching `learnings:global` to auto-bound Scope Chains (`--no-shared-learnings`).
    pub no_shared_learnings: bool,
}

/// Resolved launch `Scope Binding` produced by [`LaunchConfig::resolve_binding`] (`CLI-06b`, `RT-42`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchBinding {
    /// Bound `Scope Chain` (`primary` + `extra_roots`).
    pub chain: ScopeChainRequest,
    /// CoW parent `Scope` attached when ensuring `chain.primary`, if any.
    pub parent: Option<ScopeId>,
    /// Whether `chain.primary` is ephemeral (`true` for non-Git `scratch:*` scopes).
    pub ephemeral: bool,
    /// Provenance of the resolved binding (`explicit`, `repo`, `worktree`, `scratch`, `user_local`).
    pub source: BindingSource,
    /// Canonical workspace root inspected for auto-binding (or configured root for explicit bindings).
    pub workspace_root: Option<PathBuf>,
    /// Canonical Git common directory when resolved inside a repository or linked worktree.
    pub git_common_dir: Option<PathBuf>,
    /// Canonical checkout or linked worktree root containing `.git`.
    pub worktree_root: Option<PathBuf>,
}

/// Unified launch configuration parsed once at the process edge or constructed deterministically in tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchConfig {
    curate: CurateSettings,
    pub(crate) embedding: Option<EmbeddingConfig>,
    pub(crate) rerank: Option<RerankConfig>,
    /// Resolved `$MEM_HOME` directory.
    pub mem_home: PathBuf,
    /// Resolved SQLite database path.
    pub db_path: PathBuf,
    /// Explicitly supplied author (`--author` or `MEM_AUTHOR`); `None` when omitted.
    ///
    /// CLI and hooks default to `"local:human"` via [`Self::author_or_default`], while `mem mcp`
    /// requires `Some` per `MCP-05`.
    pub explicit_author: Option<AuthorId>,
    /// Explicitly bound session ID (`--session` or `MEM_SESSION_ID`), if any.
    pub session_id: Option<SessionId>,
    /// Default primary scope from `MEM_SCOPE`, if set.
    pub env_scope: Option<ScopeId>,
    /// Default extra root scopes from `MEM_EXTRA_ROOTS`, if set.
    pub env_extra_roots: Vec<ScopeId>,
    /// Optional raw CoW parent scope from `MEM_PARENT_SCOPE`, parsed only on explicit bindings (`CLI-06b`).
    pub parent_scope: Option<String>,
    /// Workspace root from `--workspace-root`, `MEM_WORKSPACE_ROOT`, or current directory.
    pub workspace_root: Option<WorkspaceRoot>,
    /// Raw process working directory captured at launch (`std::env::current_dir()` in production,
    /// injectable via [`Self::from_lookup`]). Used to resolve relative destination paths and
    /// discover enclosing Git worktrees even when the cwd cannot parse as a `WorkspaceRoot`.
    pub launch_cwd: Option<PathBuf>,
    /// Default model identifier from `MEM_MODEL_ID`, if set.
    pub model_id: Option<String>,
    /// Harness process ID for `$MEM_HOME/sessions/<pid>.session` fallback (`OPEN-06`).
    pub harness_pid: Option<u32>,
    /// Structured stderr debug diagnostics flag (`MEM_DEBUG=1`).
    pub debug: bool,
    /// Require an explicit scope (`--strict-scope` or `MEM_STRICT_SCOPE=1`).
    pub strict_scope: bool,
    /// Explicit thread ID (`--thread-id` or `MEM_THREAD_ID`) for non-Git scratch auto-binding.
    pub thread_id: Option<String>,
    /// Disable attaching `learnings:global` on auto-bound scopes (`--no-shared-learnings` or `MEM_NO_SHARED_LEARNINGS=1`).
    pub no_shared_learnings: bool,
    /// User home directory from `HOME`, if set (`CLI-06a`).
    pub user_home: Option<PathBuf>,
    /// Claude Code configuration directory override from `CLAUDE_CONFIG_DIR`, if set (`CLI-06a`).
    pub claude_config_dir: Option<PathBuf>,
    /// Codex CLI home directory override from `CODEX_HOME`, if set (`CLI-06a`).
    pub codex_home: Option<PathBuf>,
    /// Canonical path to the running `mem` binary (`std::env::current_exe()` in production, injectable in tests).
    pub mem_binary: Option<PathBuf>,
}

impl LaunchConfig {
    /// Best-effort vector hints for one recall request (`SRC-05`). A noteworthy degradation is
    /// reported as one `warning: semantic recall degraded: <reason>` line on `stderr`; stdout is
    /// never touched.
    pub(crate) fn semantic_candidates<C: Clock, F: WorkspaceFs, E: Entropy>(
        &self,
        kernel: &Kernel<C, F, E>,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
        text: &str,
        stderr: &mut dyn Write,
    ) -> Result<Vec<ExternalCandidate>, KernelError> {
        let Some(query) = self.semantic_query()? else {
            return Ok(Vec::new());
        };
        let outcome = query.candidates(kernel, ctx, scope_chain, text);
        if let Some(reason) = outcome.warning() {
            writeln!(stderr, "warning: semantic recall degraded: {reason}").ok();
        }
        Ok(outcome.candidates)
    }

    pub(crate) fn semantic_query(&self) -> Result<Option<SemanticQuery>, KernelError> {
        self.embedding
            .as_ref()
            .map(|config| {
                Ok(SemanticQuery::new(
                    self.vector_index_path()?,
                    config.embedder()?,
                    config.timeout,
                )
                .with_quantization(config.quantization))
            })
            .transpose()
    }

    /// Build the optional launch-bound local cross-encoder reranker (`SRC-08b`).
    pub(crate) fn reranker(&self) -> Result<Option<Arc<EmbedReranker>>, KernelError> {
        self.rerank.as_ref().map(RerankConfig::reranker).transpose()
    }

    /// Vector sidecar file for the launch store (`SRC-05`).
    ///
    /// The default store (`$MEM_HOME/store.db`) keeps `$MEM_HOME/vectors.db`. Any other store gets
    /// `$MEM_HOME/vectors-<first 12 hex digits of sha256(canonical store path)>.db`, so switching
    /// stores never makes them share, or rebuild, one index.
    pub(crate) fn vector_index_path(&self) -> Result<PathBuf, KernelError> {
        let store = canonical_store_path(&self.db_path);
        let default = canonical_store_path(&self.mem_home.join(BrandConfig::DEFAULT_DB_FILENAME));
        if store == default {
            return Ok(self.mem_home.join("vectors.db"));
        }
        #[cfg(unix)]
        let bytes = {
            use std::os::unix::ffi::OsStrExt;
            store.as_os_str().as_bytes().to_vec()
        };
        #[cfg(not(unix))]
        let bytes = store.to_string_lossy().into_owned().into_bytes();
        let digest = Sha256::digest(&bytes);
        let hex: String = digest[..6]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(self.mem_home.join(format!("vectors-{hex}.db")))
    }

    /// Load launch configuration from CLI overrides and the current process environment.
    ///
    /// This is the ONLY `std::env::var` / `std::env::current_dir` / `std::env::current_exe` call site in `cz-cli`.
    #[allow(clippy::disallowed_methods)]
    pub fn from_env(overrides: &CliOverrides) -> Result<Self, KernelError> {
        let cwd = std::env::current_dir().ok();
        let mut cfg = Self::from_lookup(overrides, cwd.as_deref(), current_parent_pid(), |key| {
            match std::env::var(key) {
                Ok(value) => Some(value),
                // A present non-Unicode curate override historically shadows the shared value.
                Err(std::env::VarError::NotUnicode(_)) if key.starts_with("MEM_CURATE_") => {
                    Some(String::new())
                }
                Err(_) => None,
            }
        })?;
        cfg.mem_binary = std::env::current_exe()
            .ok()
            .map(|exe| std::fs::canonicalize(&exe).unwrap_or(exe));
        Ok(cfg)
    }

    /// Pure, deterministic launch configuration loader using injected `cwd`, `default_ppid`, and env lookup.
    pub fn from_lookup<F: Fn(&str) -> Option<String>>(
        overrides: &CliOverrides,
        cwd: Option<&Path>,
        default_ppid: Option<u32>,
        get_env: F,
    ) -> Result<Self, KernelError> {
        let mem_home_env = get_env("MEM_HOME");
        let user_home_env = get_env("HOME");
        let mem_home = resolve_mem_home_from(mem_home_env.as_deref(), user_home_env.as_deref());

        let db_path = if let Some(ref flag_db) = overrides.db {
            flag_db.clone()
        } else if let Some(env_db) = non_empty(get_env("MEM_DB_PATH")) {
            PathBuf::from(env_db)
        } else {
            mem_home.join(BrandConfig::DEFAULT_DB_FILENAME)
        };

        let explicit_author = match non_empty(overrides.author.clone())
            .or_else(|| non_empty(get_env("MEM_AUTHOR")))
        {
            Some(raw) => Some(AuthorId::parse(raw)?),
            None => None,
        };

        let session_id = match non_empty(overrides.session.clone())
            .or_else(|| non_empty(get_env("MEM_SESSION_ID")))
        {
            Some(raw) => Some(SessionId::parse(raw)?),
            None => None,
        };

        let env_scope = match non_empty(get_env("MEM_SCOPE")) {
            Some(raw) => Some(ScopeId::parse(raw)?),
            None => None,
        };

        let env_extra_roots = match non_empty(get_env("MEM_EXTRA_ROOTS")) {
            Some(raw) => parse_csv_scopes(&raw)?,
            None => Vec::new(),
        };

        let parent_scope = non_empty(get_env("MEM_PARENT_SCOPE"));

        let workspace_root = match non_empty(overrides.workspace_root.clone())
            .or_else(|| non_empty(get_env("MEM_WORKSPACE_ROOT")))
        {
            Some(raw) => Some(WorkspaceRoot::parse(raw)?),
            None => cwd
                .and_then(Path::to_str)
                .and_then(|s| WorkspaceRoot::parse(s).ok()),
        };

        let model_id = non_empty(get_env("MEM_MODEL_ID"));

        let env_pid = non_empty(get_env("MEM_HARNESS_PID"));
        let harness_pid = match env_pid.as_deref() {
            Some(raw) if raw.parse::<u32>().is_ok() => resolve_harness_pid_from(Some(raw)),
            _ => default_ppid,
        };

        let debug = get_env("MEM_DEBUG").as_deref().map(str::trim) == Some("1");
        let strict_scope = overrides.strict_scope
            || get_env("MEM_STRICT_SCOPE").as_deref().map(str::trim) == Some("1");
        let thread_id =
            non_empty(overrides.thread_id.clone()).or_else(|| non_empty(get_env("MEM_THREAD_ID")));
        let no_shared_learnings = overrides.no_shared_learnings
            || get_env("MEM_NO_SHARED_LEARNINGS").as_deref().map(str::trim) == Some("1");
        let user_home = non_empty(user_home_env).map(PathBuf::from);
        let claude_config_dir = non_empty(get_env("CLAUDE_CONFIG_DIR")).map(PathBuf::from);
        let codex_home = non_empty(get_env("CODEX_HOME")).map(PathBuf::from);

        Ok(Self {
            curate: CurateSettings::from_lookup(&get_env),
            embedding: EmbeddingConfig::from_lookup(&get_env)?,
            rerank: RerankConfig::from_lookup(&get_env)?,
            mem_home,
            db_path,
            explicit_author,
            session_id,
            env_scope,
            env_extra_roots,
            parent_scope,
            workspace_root,
            launch_cwd: cwd.map(Path::to_path_buf),
            model_id,
            harness_pid,
            debug,
            strict_scope,
            thread_id,
            no_shared_learnings,
            user_home,
            claude_config_dir,
            codex_home,
            mem_binary: None,
        })
    }

    /// Construct a minimal deterministic `LaunchConfig` for in-process tests.
    pub fn for_test(mem_home: PathBuf, db_path: PathBuf) -> Self {
        Self {
            embedding: None,
            rerank: None,
            curate: CurateSettings::default(),
            mem_home,
            db_path,
            explicit_author: None,
            session_id: None,
            env_scope: None,
            env_extra_roots: Vec::new(),
            parent_scope: None,
            workspace_root: None,
            launch_cwd: None,
            model_id: None,
            harness_pid: None,
            debug: false,
            strict_scope: false,
            thread_id: None,
            no_shared_learnings: false,
            user_home: None,
            claude_config_dir: None,
            codex_home: None,
            mem_binary: None,
        }
    }

    /// Return a copy of this configuration with explicit CLI flag overrides applied.
    pub(crate) fn with_cli_overrides(&self, overrides: &CliOverrides) -> Result<Self, KernelError> {
        let mut next = self.clone();
        if let Some(ref db) = overrides.db {
            next.db_path = db.clone();
        }
        if let Some(raw_author) = non_empty(overrides.author.clone()) {
            next.explicit_author = Some(AuthorId::parse(raw_author)?);
        }
        if let Some(raw_session) = non_empty(overrides.session.clone()) {
            next.session_id = Some(SessionId::parse(raw_session)?);
        }
        if let Some(raw_root) = non_empty(overrides.workspace_root.clone()) {
            next.workspace_root = Some(WorkspaceRoot::parse(raw_root)?);
        }
        if overrides.strict_scope {
            next.strict_scope = true;
        }
        if let Some(raw_thread) = non_empty(overrides.thread_id.clone()) {
            next.thread_id = Some(raw_thread);
        }
        if overrides.no_shared_learnings {
            next.no_shared_learnings = true;
        }
        Ok(next)
    }

    /// Return the explicitly bound author, or `"local:human"` for CLI/hook defaults.
    pub fn author_or_default(&self) -> Result<AuthorId, KernelError> {
        match &self.explicit_author {
            Some(author) => Ok(author.clone()),
            None => AuthorId::parse("local:human"),
        }
    }

    /// Resolve a destination path against `launch_cwd` once into an absolute `PathBuf`.
    ///
    /// Absolute paths are returned as-is. Relative paths require an absolute `launch_cwd`;
    /// fails closed with [`KernelError::InvalidInput`] when `launch_cwd` is missing or relative.
    pub(crate) fn resolve_path_against_launch_cwd(
        &self,
        path: &Path,
    ) -> Result<PathBuf, KernelError> {
        if path.is_absolute() {
            return Ok(path.to_path_buf());
        }
        let cwd = self.launch_cwd.as_deref().ok_or_else(|| {
            KernelError::InvalidInput(format!(
                "cannot resolve relative path '{}' without a known launch working directory",
                path.display()
            ))
        })?;
        if !cwd.is_absolute() {
            return Err(KernelError::InvalidInput(format!(
                "cannot resolve relative path '{}' against non-absolute launch working directory '{}'",
                path.display(),
                cwd.display()
            )));
        }
        Ok(cwd.join(path))
    }

    /// Build a `KernelConfig` for `self.db_path`, applying `MEM_MODEL_ID` and any live `model_override`.
    pub fn kernel_config(&self, model_override: Option<&str>) -> KernelConfig {
        let mut config = KernelConfig::for_db(&self.db_path);
        if let Some(model) = self.model_id.as_deref()
            && !model.trim().is_empty()
        {
            config.default_model_id = model.trim().to_owned();
        }
        if let Some(override_model) = model_override
            && !override_model.trim().is_empty()
        {
            config.default_model_id = override_model.trim().to_owned();
        }
        cz_coding::apply_coding_policy(config)
    }

    /// Resolve `session_id` from launch config or `$MEM_HOME/sessions/<harness_pid>.session`.
    ///
    /// Never invents a shared fallback session such as `"cli_local"` (`OPEN-06`).
    pub fn resolve_session_with_pid_fallback(&self) -> Option<SessionId> {
        if let Some(ref sid) = self.session_id {
            return Some(sid.clone());
        }
        self.harness_pid
            .and_then(|pid| read_pid_session_file(&self.mem_home, pid))
    }

    /// Build a `RequestContext` for CLI or hook operations with optional per-call session/workspace overrides.
    pub fn build_request_context(
        &self,
        scope_chain: ScopeChainRequest,
        channel: ChannelName,
        session_override: Option<SessionId>,
        workspace_override: Option<WorkspaceRoot>,
    ) -> Result<RequestContext, KernelError> {
        let workspace_root = workspace_override.or_else(|| self.workspace_root.clone());
        Ok(RequestContext::new(
            session_override.or_else(|| self.session_id.clone()),
            self.author_or_default()?,
            channel,
            scope_chain,
            canonical_workspace_root(workspace_root.as_ref())?,
        ))
    }

    /// Resolve the effective `Scope Binding` using unified precedence (`CLI-06b`, `RT-42`):
    ///
    /// 1. Explicit `--scope` and/or `MEM_SCOPE` (conflicting primary or widened `extra_roots`
    ///    returns `PrivilegeViolation`; uses `MEM_PARENT_SCOPE` as CoW parent).
    /// 2. Strict mode (`--strict-scope` or `MEM_STRICT_SCOPE=1`) without explicit scope returns
    ///    `InvalidInput`.
    /// 3. Canonical auto-binding from `workspace_root` (zero `git` subprocesses; `MEM_PARENT_SCOPE`
    ///    is ignored; `MEM_EXTRA_ROOTS` / `--extra-roots` still apply).
    pub fn resolve_binding(
        &self,
        cli_scope: Option<&str>,
        cli_extra_roots: &[String],
        thread_hint: Option<&str>,
    ) -> Result<LaunchBinding, KernelError> {
        let cli_primary = cli_scope
            .map(|raw| ScopeId::parse(raw.trim()))
            .transpose()?;
        let mut extra_roots = parse_scope_slice(cli_extra_roots)?;
        if extra_roots.is_empty() {
            extra_roots = self.env_extra_roots.clone();
        }

        let explicit_primary = match (cli_primary, self.env_scope.as_ref()) {
            (Some(cli_id), Some(env_id)) => {
                if &cli_id != env_id {
                    return Err(KernelError::PrivilegeViolation(
                        "scope conflicts with MEM_SCOPE".to_owned(),
                    ));
                }
                Some(cli_id)
            }
            (Some(cli_id), None) => Some(cli_id),
            (None, Some(env_id)) => Some(env_id.clone()),
            (None, None) => None,
        };

        if let Some(primary) = explicit_primary {
            if self.env_scope.is_some()
                && extra_roots
                    .iter()
                    .any(|id| !self.env_extra_roots.contains(id))
            {
                return Err(KernelError::PrivilegeViolation(
                    "scope conflicts with MEM_SCOPE or MEM_EXTRA_ROOTS".to_owned(),
                ));
            }
            let parent = self
                .parent_scope
                .as_deref()
                .map(ScopeId::parse)
                .transpose()?;
            return Ok(LaunchBinding {
                chain: ScopeChainRequest {
                    primary,
                    extra_roots,
                },
                parent,
                ephemeral: false,
                source: BindingSource::Explicit,
                workspace_root: self
                    .workspace_root
                    .as_ref()
                    .map(|root| PathBuf::from(root.as_str())),
                git_common_dir: None,
                worktree_root: None,
            });
        }

        if self.strict_scope {
            return Err(KernelError::InvalidInput(
                "explicit scope required (--scope or MEM_SCOPE) when strict scope mode is enabled"
                    .to_owned(),
            ));
        }

        let workspace_root = self.workspace_root.as_ref().ok_or_else(|| {
            KernelError::InvalidInput(
                "cannot auto-bind scope without a workspace root; set MEM_SCOPE, pass --scope, or pass --workspace-root"
                    .to_owned(),
            )
        })?;

        let effective_thread = self
            .thread_id
            .as_deref()
            .or_else(|| self.session_id.as_ref().map(SessionId::as_str))
            .or_else(|| thread_hint.map(str::trim).filter(|s| !s.is_empty()));

        let resolved =
            resolve_workspace_scope(Path::new(workspace_root.as_str()), effective_thread)?;
        if !self.no_shared_learnings {
            let shared = shared_learnings_scope()?;
            if resolved.primary != shared && !extra_roots.contains(&shared) {
                extra_roots.push(shared);
            }
        }
        Ok(LaunchBinding {
            chain: ScopeChainRequest {
                primary: resolved.primary,
                extra_roots,
            },
            parent: resolved.parent,
            ephemeral: resolved.ephemeral,
            source: resolved.source,
            workspace_root: Some(resolved.workspace_root),
            git_common_dir: resolved.git_common_dir,
            worktree_root: resolved.worktree_root,
        })
    }

    /// Build both the resolved [`LaunchBinding`] and transport-bound [`RequestContext`] for `mem mcp` (`MCP-05`).
    pub(crate) fn build_mcp_binding_and_context(
        &self,
    ) -> Result<(LaunchBinding, RequestContext), KernelError> {
        let author_id = self.explicit_author.clone().ok_or_else(|| {
            KernelError::InvalidInput(
                "MEM_AUTHOR environment variable is required to launch mem mcp (MCP-05)".to_owned(),
            )
        })?;
        let binding = self.resolve_binding(None, &[], None)?;
        let ctx = RequestContext::new(
            self.session_id.clone(),
            author_id,
            ChannelName::parse("mcp-tool")?,
            binding.chain.clone(),
            canonical_workspace_root(self.workspace_root.as_ref())?,
        );
        Ok((binding, ctx))
    }

    /// Build the transport-bound `RequestContext` for `mem mcp` (`MCP-05`, `OPEN-06`).
    ///
    /// Requires `explicit_author` (`MEM_AUTHOR` / `--author`), resolves the binding via
    /// [`Self::resolve_binding`] (explicit `MEM_SCOPE`, else strict error, else canonical
    /// auto-binding), and forces `channel = "mcp-tool"`.
    pub fn build_mcp_context(&self) -> Result<RequestContext, KernelError> {
        self.build_mcp_binding_and_context().map(|(_, ctx)| ctx)
    }

    /// Ensure launch-bound parent, primary, and extra root scopes exist (`CLI-06b`).
    ///
    /// Preserves existing CoW parent lineage only for [`BindingSource::Explicit`] (legacy
    /// `MEM_PARENT_SCOPE` behaviour) and explicitly supplied `extra_roots`. Auto-bound scopes
    /// fail closed with [`KernelError::PrivilegeViolation`] when an existing scope has a
    /// different parent than expected.
    pub fn ensure_launch_scopes<C: Clock, F: WorkspaceFs, E: Entropy>(
        &self,
        kernel: &Kernel<C, F, E>,
        binding: &LaunchBinding,
    ) -> Result<(), KernelError> {
        let allow_lineage_mismatch = binding.source == BindingSource::Explicit;
        if let Some(ref parent_id) = binding.parent {
            ensure_scope_preserving_existing(
                kernel,
                parent_id,
                None,
                false,
                parent_id.as_str() == SHARED_LEARNINGS_SCOPE,
                allow_lineage_mismatch,
            )?;
        }
        ensure_scope_preserving_existing(
            kernel,
            &binding.chain.primary,
            binding.parent.as_ref(),
            binding.ephemeral,
            binding.chain.primary.as_str() == SHARED_LEARNINGS_SCOPE,
            allow_lineage_mismatch,
        )?;
        for extra in &binding.chain.extra_roots {
            ensure_scope_preserving_existing(
                kernel,
                extra,
                None,
                false,
                extra.as_str() == SHARED_LEARNINGS_SCOPE,
                true,
            )?;
        }
        Ok(())
    }
}

fn ensure_scope_preserving_existing<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    id: &ScopeId,
    parent_id: Option<&ScopeId>,
    ephemeral: bool,
    protected: bool,
    allow_lineage_mismatch: bool,
) -> Result<(), KernelError> {
    match kernel.ensure_scope(EnsureScopeRequest {
        id: id.clone(),
        parent_id: parent_id.cloned(),
        ephemeral,
        protected,
    }) {
        Ok(_) => Ok(()),
        // Preserve existing CoW lineage only for explicit bindings (legacy `MEM_PARENT_SCOPE`)
        // and explicitly supplied extra roots; auto-bound scopes fail closed (`CLI-06b`).
        Err(KernelError::InvalidInput(ref msg))
            if msg.contains("already exists with a different parent_id") =>
        {
            if allow_lineage_mismatch {
                Ok(())
            } else {
                let expected_parent = match parent_id {
                    Some(parent) => format!("'{parent}'"),
                    None => "none (root scope)".to_owned(),
                };
                Err(KernelError::PrivilegeViolation(format!(
                    "auto-bound scope '{id}' already exists with a different parent than expected ({expected_parent}); pass `--scope {id}` or set `MEM_SCOPE={id}` to opt into its existing lineage explicitly, or use a fresh store"
                )))
            }
        }
        Err(err) => Err(err),
    }
}

/// Canonicalize the bound workspace root before it enters a `RequestContext` (`CON-04`), so a
/// relative (`.`) or symlinked root never lets two checkouts share `anchor_cache` keys.
fn canonical_workspace_root(
    root: Option<&WorkspaceRoot>,
) -> Result<Option<WorkspaceRoot>, KernelError> {
    let Some(root) = root else {
        return Ok(None);
    };
    let canonical = std::fs::canonicalize(root.as_str()).map_err(|err| {
        KernelError::InvalidInput(format!(
            "cannot canonicalize workspace root '{}': {err}",
            root.as_str()
        ))
    })?;
    let raw = canonical.to_str().ok_or_else(|| {
        KernelError::InvalidInput(format!(
            "canonical workspace root '{}' is not valid UTF-8",
            canonical.display()
        ))
    })?;
    WorkspaceRoot::parse(raw).map(Some)
}

/// Canonical store path, resolving a missing file inside its canonical parent directory, or the
/// path unchanged when neither exists.
fn canonical_store_path(path: &Path) -> PathBuf {
    path.canonicalize()
        .or_else(|_| match (path.parent(), path.file_name()) {
            (Some(parent), Some(name)) => parent.canonicalize().map(|parent| parent.join(name)),
            _ => Err(std::io::ErrorKind::NotFound.into()),
        })
        .unwrap_or_else(|_| path.to_path_buf())
}

fn non_empty(raw: Option<String>) -> Option<String> {
    raw.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

fn parse_csv_scopes(raw: &str) -> Result<Vec<ScopeId>, KernelError> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if !trimmed.is_empty() {
            out.push(ScopeId::parse(trimmed)?);
        }
    }
    Ok(out)
}

pub(crate) fn parse_scope_slice(raw: &[String]) -> Result<Vec<ScopeId>, KernelError> {
    let mut out = Vec::with_capacity(raw.len());
    for s in raw {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            out.push(ScopeId::parse(trimmed)?);
        }
    }
    Ok(out)
}

/// Raw launch settings. Only explicit curation validates the selected tier.
#[derive(Clone, Default, PartialEq, Eq)]
struct CurateSettings {
    values: std::collections::BTreeMap<String, String>,
    rolling_cap: Option<String>,
}

impl std::fmt::Debug for CurateSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CurateSettings").finish_non_exhaustive()
    }
}

impl CurateSettings {
    fn from_lookup(get: &impl Fn(&str) -> Option<String>) -> Self {
        let mut values = std::collections::BTreeMap::new();
        for name in [
            "BACKEND",
            "MODEL",
            "URL",
            "API_KEY",
            "TIMEOUT_MS",
            "BUDGET_USD",
            "INPUT_USD_PER_MILLION",
            "CACHED_INPUT_USD_PER_MILLION",
            "OUTPUT_USD_PER_MILLION",
        ] {
            for prefix in ["", "DIGEST_", "DREAM_", "POST_MORTEM_", "REM_"] {
                let setting = format!("{prefix}{name}");
                if let Some(value) = get(&format!("MEM_CURATE_{setting}")) {
                    values.insert(setting, value);
                }
            }
        }
        Self {
            values,
            rolling_cap: get("MEM_CURATE_24H_BUDGET_USD"),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Provider {
    OpenAi,
    Anthropic,
    Gemini,
    Ollama,
}

pub(crate) struct CurationConfig {
    pub provider: Provider,
    pub model: String,
    pub url: String,
    pub key: Option<String>,
    pub timeout: std::time::Duration,
    pub rates: Option<[f64; 3]>,
    pub prices: Option<cz_coding::CurationPrices>,
    pub cache_write_prices: Option<cz_coding::CurationPrices>,
    pub run_cap: u64,
    pub rolling_cap: u64,
}

impl CurateSettings {
    fn setting(&self, tier: cz_core::CurationTier, name: &str) -> Option<String> {
        use cz_core::CurationTier;

        let prefix = match tier {
            CurationTier::Digest => "DIGEST",
            CurationTier::DeepDream => "DREAM",
            CurationTier::PostMortem => "POST_MORTEM",
            CurationTier::RemSynthesis => "REM",
        };
        self.values
            .get(&format!("{prefix}_{name}"))
            .or_else(|| self.values.get(name))
            .cloned()
    }
}

impl CurationConfig {
    pub(crate) fn provider(
        launch: &LaunchConfig,
        tier: cz_core::CurationTier,
        batch: bool,
    ) -> Result<(Provider, &'static str), KernelError> {
        let settings = match launch.curate.setting(tier, "BACKEND").as_deref() {
            Some("openai") => (Provider::OpenAi, "https://api.openai.com"),
            Some("anthropic") => (Provider::Anthropic, "https://api.anthropic.com"),
            Some("gemini" | "ollama") if batch => {
                return Err(KernelError::InvalidInput(
                    "--batch requires openai or anthropic".into(),
                ));
            }
            Some("gemini") => (
                Provider::Gemini,
                "https://generativelanguage.googleapis.com",
            ),
            Some("ollama") => (Provider::Ollama, "http://127.0.0.1:11434"),
            _ => {
                return Err(KernelError::InvalidInput(
                    "set MEM_CURATE_BACKEND to openai, anthropic, gemini or ollama".into(),
                ));
            }
        };
        Ok(settings)
    }

    /// MEM_CURATE_<tier>_<setting> overrides MEM_CURATE_<setting>. Prices are USD/1M.
    pub(crate) fn from_launch(
        launch: &LaunchConfig,
        tier: cz_core::CurationTier,
        budget: Option<f64>,
        batch: bool,
        submitted_rates: Option<[f64; 3]>,
    ) -> Result<Self, KernelError> {
        use cz_coding::{
            CurationPrices, DEFAULT_ROLLING_CAP_MICROS, budget_micros, effective_run_cap_micros,
        };
        let get = |name: &str| launch.curate.setting(tier, name);
        let (provider, default_url) = Self::provider(launch, tier, batch)?;
        let key = get("API_KEY").filter(|s| !s.is_empty());
        let model = get("MODEL")
            .filter(|id| {
                !id.is_empty()
                    && id.len() <= 256
                    && id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"-._:/".contains(&c))
                    && !id.contains("..")
                    && !key.as_ref().is_some_and(|k| id.contains(k))
            })
            .ok_or_else(|| KernelError::InvalidInput("set a valid MEM_CURATE_MODEL".into()))?;
        let url = get("URL").unwrap_or_else(|| default_url.to_owned());
        if key.as_ref().is_some_and(|k| url.contains(k)) {
            return Err(KernelError::InvalidInput("invalid provider URL".into()));
        }
        let timeout = get("TIMEOUT_MS")
            .map(|v| {
                v.parse::<u64>()
                    .ok()
                    .filter(|n| (1..=300_000).contains(n))
                    .ok_or_else(|| {
                        KernelError::InvalidInput(
                            "MEM_CURATE_TIMEOUT_MS must be in 1..=300000".into(),
                        )
                    })
            })
            .transpose()?
            .unwrap_or(60_000);

        let bad_price =
            || KernelError::BudgetExceeded("missing or invalid curation price or cap".into());
        let number = |s: String| s.parse::<f64>().map_err(|_| bad_price());
        let cap = |s| number(s).and_then(budget_micros);
        // One shared rolling cap, never overridden by a tier or --budget-usd.
        let rolling_cap = launch
            .curate
            .rolling_cap
            .clone()
            .map(cap)
            .transpose()?
            .unwrap_or(DEFAULT_ROLLING_CAP_MICROS);
        let run_cap = effective_run_cap_micros(
            tier,
            get("BUDGET_USD").map(cap).transpose()?,
            budget,
            rolling_cap,
        )?;
        let (rates, prices, cache_write_prices) = if provider == Provider::Ollama {
            (None, None, None)
        } else {
            let rates = match submitted_rates {
                Some(saved) => saved,
                None => [
                    number(get("INPUT_USD_PER_MILLION").ok_or_else(bad_price)?)?,
                    number(get("CACHED_INPUT_USD_PER_MILLION").ok_or_else(bad_price)?)?,
                    number(get("OUTPUT_USD_PER_MILLION").ok_or_else(bad_price)?)?,
                ],
            };
            let [input, cached, output] = rates;
            let prices = CurationPrices::per_million_usd(input, cached, output)?;
            // Anthropic's ephemeral (5-minute) cache writes cost 1.25x base input.
            let writes = (provider == Provider::Anthropic)
                .then(|| CurationPrices::per_million_usd(input * 1.25, cached, output))
                .transpose()?;
            (Some(rates), Some(prices), writes)
        };
        Ok(Self {
            provider,
            model,
            url,
            key,
            timeout: std::time::Duration::from_millis(timeout),
            rates,
            prices,
            cache_write_prices,
            run_cap,
            rolling_cap,
        })
    }
}
