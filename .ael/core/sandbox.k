import ael
import ael.impl
import ael.ref

ael.State(ref.component("read_sandbox"), "scopes") {
    title = "Scope ancestry"
    statement = "Scopes record immutable ancestry, ephemeral status and explicit protection for resolved Scope Chains."
    description = "STO-05 caps depth at 16 and resolved chains at 32. Ephemeral cleanup retains referenced Scopes and never deletes Session state."
    form = "store"
    persistence = "disk"
    access = "shared_write"
    concurrency = "mvcc"
    consistency = "SQLite transaction snapshots"
    preserves = [ref.invariant("scope_ancestry")]
}
impl.Bind(ref.component("read_sandbox").state("scopes")) {
    code = [impl.symbol("ensure_scope_in_tx"), impl.symbol("resolve_scope_chain")]
}

ael.Invariant("scope_ancestry") {
    title = "STO-05 Scope ancestry"
    statement = "Scope creation checks parent existence and refuses cycles before adding a child to the tree."
    category = "consistency"
    scope = [ref.component("read_sandbox")]
}
impl.Bind(ref.invariant("scope_ancestry")) {
    verified_by = [impl.symbol("sto_01_init_doctor_and_scope_cycle_guard")]
}

ael.Invariant("successor_shadow") {
    title = "STO-08 Successor precedence"
    statement = "Only qualifying successors at equal or nearer depth can shadow visible Items under Trust Tier precedence."
    description = "OPEN-04 preserves shadowing by retired tombstoned successors. Quarantined successors cannot shadow. VER-01 additionally runs ver_01_proptest_scoped_visibility_matches_reference_oracle inside proptest!, which AEL cannot index."
    category = "security"
    scope = [ref.component("read_sandbox")]
}
impl.Bind(ref.invariant("successor_shadow")) {
    verified_by = [
        impl.symbol("sto_08_open_04_shadowing_matches_reference_oracle")
        impl.symbol("review_quarantine_cannot_change_forgotten_successor_shadowing")
    ]
}

ael.Operation(ref.component("read_sandbox"), "ensure_scope") {
    title = "Ensure immutable ancestry"
    statement = "Scope creation validates the parent chain before inserting a new Scope in the caller transaction."
    writes = [ref.component("read_sandbox").state("scopes")]
    effects = ["io", "blocking"]
    pre = ["Hold the writer transaction and supply an EnsureScopeRequest."]
    post = ["Return the matching record or create one with the requested ancestry."]
    errors = {
        ScopeCycle = "Reject cycles or excessive ancestry."
        ScopeNotFound = "Reject an absent required parent."
        InvalidInput = "Reject conflicting definitions of an existing Scope."
    }
    preserves = [ref.invariant("scope_ancestry")]
}
impl.Bind(ref.component("read_sandbox").operation("ensure_scope")) {
    code = [impl.symbol("ensure_scope_in_tx")]
}

ael.Operation(ref.component("read_sandbox"), "open_scoped") {
    title = "Open a scoped reader"
    statement = "SandboxedReadHandle validates narrowing and installs a fresh pair of nonce-backed scoped views on a read-only connection."
    description = "SBX-01 disables trusted schema and triggers, limits values to 1 MiB and attachments to zero. TrustedSql restricts input to internal static strings. It cannot verify SQL semantics. Drop the handle after use."
    reads = [ref.component("read_sandbox").state("scopes")]
    effects = ["io", "blocking"]
    pre = ["Supply both Scope Chains, the database path, timeout and Entropy."]
    post = ["Populate _ctx_scopes before query_only. Scoped views exclude tainted and tombstoned records and restrict Items to active, unshadowed rows."]
    errors = {
        PrivilegeViolation = "Reject foreign roots before resolving them and reject widened ancestry."
        Storage = "Discard incomplete handles on setup failure. Never retry against unrestricted SQL."
    }
    preserves = [ref.invariant("scope_wall"), ref.invariant("successor_shadow")]
}
impl.Bind(ref.component("read_sandbox").operation("open_scoped")) {
    code = [
        impl.symbol("SandboxedReadHandle::open_scoped", file="crates/cz-core/src/sandbox.rs")
        impl.symbol("SandboxedReadHandle::open_base", file="crates/cz-core/src/sandbox.rs")
        impl.symbol("SandboxedReadHandle::finalize_with_scopes", file="crates/cz-core/src/sandbox.rs")
        impl.symbol("resolve_and_validate_narrowing")
    ]
}

ael.State(ref.component("read_sandbox"), "claims") {
    title = "Claim sidecar"
    statement = "The v3 schema reserves Claim rows and ephemeral Scope collection removes rows for eligible Scopes."
    description = "No runtime reader, acquisition, renewal or collision handling exists. VS-04 defines the intended Claim behavior."
    form = "store"
    persistence = "disk"
    access = "owner_only"
    concurrency = "mvcc"
    consistency = "SQLite transaction snapshots"
}
impl.Bind(ref.component("read_sandbox").state("claims")) {
    code = [impl.symbol("gc_ephemeral_scopes_in_tx")]
}

ael.Operation(ref.component("read_sandbox"), "collect") {
    title = "Collect ephemeral Scopes"
    statement = "Garbage collection hides old unpinned leaf content and removes Claim and Anchor sidecars in one transaction."
    writes = [ref.component("read_sandbox").state("claims"), ref.component("read_sandbox").state("scopes")]
    effects = ["io", "blocking"]
    pre = ["Hold an immediate transaction and supply the age cutoff."]
    post = ["Retain Session state and any Scope with surviving references. Retire active Items without activating quarantined ones."]
    errors = {
        Storage = "Rollback preserves existing references when cleanup fails."
    }
}
impl.Bind(ref.component("read_sandbox").operation("collect")) {
    code = [impl.symbol("gc_ephemeral_scopes_in_tx")]
}

ael.Operation(ref.component("read_sandbox"), "open_resolved") {
    title = "Open pre-resolved views"
    statement = "Internal callers install scoped TEMP views directly when the permitted Scope Chain has already been resolved."
    reads = [ref.component("read_sandbox").state("scopes")]
    effects = ["io", "blocking"]
    pre = ["Item saves validate the target against Scope Binding first. Doctor supplies an empty chain."]
    post = ["Use the same nonce views and query_only setup as open_scoped."]
    errors = {
        PrivilegeViolation = "Reject a target outside the resolved binding."
        Storage = "Abort if scoped view setup fails."
    }
    preserves = [ref.invariant("scope_wall")]
}
impl.Bind(ref.component("read_sandbox").operation("open_resolved")) {
    code = [
        impl.symbol("SandboxedReadHandle::open", file="crates/cz-core/src/sandbox.rs")
        impl.symbol("validate_scope_in_binding")
    ]
}
