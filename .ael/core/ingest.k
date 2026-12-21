import ael
import ael.impl
import ael.ref

ael.State(ref.component("ingest_pipeline"), "events") {
    title = "L2 Event log"
    statement = "Every new Event receives a unique lamport_ts inside the writer transaction, including audit Events."
    description = "INV-01 and STO-04 preserve appended payloads except approved Purge. The partial unique index on Scope and external_ref retains identity after forgetting. event_resources records valid resource keys in the same transaction."
    form = "log"
    persistence = "disk"
    access = "shared_write"
    concurrency = "append_only"
    consistency = "SQLite transaction snapshots"
    preserves = [ref.invariant("lamport_order"), ref.invariant("echo_retries")]
}
impl.Bind(ref.component("ingest_pipeline").state("events")) {
    code = [impl.symbol("persist_envelopes"), impl.symbol("append_audit_event_in_tx")]
}

ael.Invariant("envelope_trust") {
    title = "ING-01 No caller trust"
    statement = "The JSONL parser refuses caller-supplied trust_tier and any field outside the envelope allowlist."
    category = "security"
    scope = [ref.component("ingest_pipeline")]
}
impl.Bind(ref.invariant("envelope_trust")) {
    verified_by = [impl.symbol("ing_01_rejects_caller_trust_tier_and_unknown_fields")]
}

ael.Invariant("redaction") {
    title = "ING-03 Secret redaction"
    statement = "Secret patterns redact matching content before persistence while preserving identifiers covered by the precision corpus."
    category = "security"
    scope = [ref.component("ingest_pipeline")]
}
impl.Bind(ref.invariant("redaction")) {
    verified_by = [impl.symbol("p2_secret_redaction_completeness_and_p2b_redaction_precision")]
}

ael.Invariant("echo_retries") {
    title = "ING-02 and ING-05 Idempotency"
    statement = "Echo-only content produces no Event and repeated Scope references report mismatches without replacing the original."
    description = "P1 also checks p1_ingest_idempotency_and_echo_immunity under proptest!, outside the AEL symbol index."
    category = "consistency"
    scope = [ref.component("ingest_pipeline")]
}
impl.Bind(ref.invariant("echo_retries")) {
    verified_by = [
        impl.symbol("ing_02_echo_stripping_and_ing_05_content_mismatch")
        impl.symbol("custom_echo_markers_strip_ingest_and_save_item_text_and_default_markers_are_replaceable")
    ]
}

ael.Invariant("identifier_tokens") {
    title = "ING-04 Identifier tokenization"
    statement = "The tokenizer preserves the golden identifier splits that retrieval and Event indexing depend on."
    category = "consistency"
    scope = [ref.component("ingest_pipeline")]
}
impl.Bind(ref.invariant("identifier_tokens")) {
    verified_by = [impl.symbol("ing_04_golden_tokenizer_vectors")]
}

ael.Operation(ref.component("ingest_pipeline"), "validate") {
    title = "Validate Event content"
    statement = "The Ingest Pipeline creates a private ValidatedEnvelope after checking sizes, Session identity and Channel policy."
    effects = { has = ["allocates"], forbids = ["io", "blocking", "unsafe"] }
    pre = ["Parse transport fields first. Reject negative timestamps and invalid content before persistence."]
    post = ["Remove Echo with the markers in KernelConfig before redaction, cap stored raw at 65,536 bytes and enrich entities. Mark Echo-only requests as skipped."]
    errors = {
        PrivilegeViolation = "A supplied Session conflicts with the bound Session."
        PayloadTooLarge = "Reject title over 4 KiB, body over 256 KiB, raw over 1 MiB or oversized stored rows."
        InvalidInput = "Reject invalid references or metadata."
    }
    preserves = [ref.invariant("redaction"), ref.invariant("echo_retries"), ref.invariant("identifier_tokens")]
}
impl.Bind(ref.component("ingest_pipeline").operation("validate")) {
    code = [
        impl.symbol("IngestPipeline::validate", file="crates/cz-core/src/ingest.rs")
        impl.symbol("EchoStripper::strip_str", file="crates/cz-core/src/sanitize.rs")
        impl.symbol("EchoStripper::strip_json", file="crates/cz-core/src/sanitize.rs")
        impl.symbol("redact_secrets_str")
        impl.symbol("truncate_raw")
        impl.symbol("enrich_entities")
    ]
}

ael.Operation(ref.component("ingest_pipeline"), "parse") {
    title = "Parse JSONL input"
    statement = "The parser combines one JSON object with transport defaults and validates the typed envelope fields."
    interface = ref.interface("ingest_jsonl")
    effects = { has = ["allocates"], forbids = ["io", "blocking", "unsafe"] }
    pre = ["Supply a JSON object and parser defaults."]
    post = ["Return an IngestRequest for validation without accepting any caller Trust Tier."]
    errors = {
        PrivilegeViolation = "Reject trust_tier."
        InvalidInput = "Reject unknown keys, invalid field types and missing required values."
    }
    preserves = [ref.invariant("envelope_trust")]
}
impl.Bind(ref.component("ingest_pipeline").operation("parse")) {
    code = [impl.symbol("parse_ingest_envelope_json")]
}

ael.Operation(ref.component("ingest_pipeline"), "persist") {
    title = "Commit validated Events"
    statement = "The writer resolves external references and applies Session Taint before appending new Events and their resource keys."
    calls = [
        ref.component("read_sandbox").operation("ensure_scope")
        ref.component("sessions").operation("mark_taint")
    ]
    writes = [
        ref.component("ingest_pipeline").state("events")
        ref.component("ingest_pipeline").state("events_fts")
    ]
    effects = ["io", "blocking"]
    pre = ["Accept only validated envelopes under the writer mutex."]
    post = ["Allocate max plus one under BEGIN IMMEDIATE, increment within the batch and commit before returning receipts."]
    errors = {
        ScopeNotFound = "Missing Scope with automatic creation disabled aborts the batch."
        Conflict = "Reject mismatched Session reference ownership."
        Storage = "Roll back uncommitted Event, FTS5 and Session changes together."
    }
    preserves = [ref.invariant("echo_retries"), ref.invariant("lamport_order"), ref.invariant("session_contagion")]
}
impl.Bind(ref.component("ingest_pipeline").operation("persist")) {
    code = [impl.symbol("persist_envelopes"), impl.symbol("append_audit_event_in_tx")]
}

ael.State(ref.component("ingest_pipeline"), "events_fts") {
    title = "Event full-text index"
    statement = "The external-content FTS5 index uses porter unicode61 over entities, title, body and raw with matching SQLite rowids."
    form = "cache"
    persistence = "disk"
    access = "shared_write"
    concurrency = "mvcc"
    derived_from = ref.component("ingest_pipeline").state("events")
    consistency = "Same transaction as the source mutation. Doctor compares index terms against external content."
    invalidation = "An insert trigger adds terms. Purge manually deletes original terms and registers the scrubbed row."
}
