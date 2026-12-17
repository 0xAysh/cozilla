# Pre-VS-02: what would make Cozilla worth installing?

**Decision review · December 11, 2026 · non-normative.** Reviewed `main` at `448f5c0` **plus** the local v3 changes and proposed v4 documents. This does not amend [ADR-0009](adr/0009-layered-memory-kernel-sdk-and-verticals.md), close [PRV-00–27](../specs/PRE-VS-02-REVIEW.md), or authorize implementation.

**December 14 follow-up.** The [ADR-0009 amendment](adr/0009-layered-memory-kernel-sdk-and-verticals.md#product-and-sequencing-amendment-2026-12-14-prv-00) records the product decision. The v3 baseline landed in `46f9903`. The observations below describe the earlier build. The updated [CLI probes](#reproduce-the-cli-observations) found two distinct searchable Events for turn `1` across two Sessions. Both same-name clones emitted nothing without a binding. Only explicitly bound A returned its marker. Two invisible Items still changed the score from `0.5100` to `0.6087` and caused the Gate to fire. Missing turns and Freshness still limit what a handoff can claim.

## Decision

**Do not make the universal SDK a prerequisite for VS-02 (high confidence).** The best alternative is not starting with an empty database. A developer can resume a native session, keep a worktree-local note, or use [the earlier Debrief](https://github.com/0xAysh/debrief/blob/c31977d9eeaefcd55708054987e95320d95b5b75/README.md), which already offers local, cited, worktree-scoped recall, code fingerprints and interrupted-session recovery. A Rust rewrite with a cleaner interface is not by itself a reason to switch.

**Test one user outcome (moderate confidence):** when I reopen unfinished work in a different agent, help me take the right next action in *this checkout*, without repeating a failed approach or following a stale instruction. Share reviewed repository knowledge, not the other worktree's unfinished task. Show the evidence, or say what could not be verified.

**Demand for a standalone SDK, adoption of this implementation and willingness to pay are unknown.** Public incident reports support the problem. Experiments support the need to test relevance, freshness and abstention. Neither establishes that people will install Cozilla or that a builder wants its five new primitives together. No interviews, user telemetry, paid commitments or new model trials are claimed here.

| Decision | Evidence that would change it |
|---|---|
| Keep the three-layer direction; separate extraction, data migration and publication. | If the split forces callers to recreate atomicity or SQL semantics, change the interface before moving more code. |
| Start with an explicit handoff and a one-line pointer; compare against a verified Resume Packet. | If the pointer or earlier Debrief ties the packet on successful work, keep the cheaper option. If neither beats native tools, stop the separate product. |
| Keep `cz-core` as a possible reusable module, not yet a supported general SDK. | Independent builders repeatedly use the same scoped evidence operations without private SQL or compensating stores, and choose them over their current stack. |
| Do not run the proposed v3→v4 migration. | A populated upgrade preserves data, behavior and constraints, including retry, erasure, multiple Anchors and concurrent writes. |

## What changed from the original idea

The initial spec (`git show 722ffbe:specs/00-INVARIANTS-AND-NON-GOALS.md`, `US-01`, `US-02`, `US-24`) already covered personal notes, changing facts and explainable recall. Its `09` put VS-02 immediately after VS-01. The December 7 local review (`docs/reviews/2026-12-07-spec-review.md:109`, not tracked) called for testing the benefit of Gate, cache behavior and handoff before more infrastructure. VS-01 now supplies a way to do that.

The new bet is **a different customer**, not the first appearance of non-coding data. [US-25–28](../specs/00-INVARIANTS-AND-NON-GOALS.md#L75) ask workflow, personal-assistant, retrieval and language-adapter builders to depend on Cozilla. [ADR-0009](adr/0009-layered-memory-kernel-sdk-and-verticals.md) accepts the architecture. [PRE](../specs/PRE-VS-02-CORE-SDK-AND-CLEANUP.md#L10) couples a useful extraction to new storage semantics and a public wire contract. The [execution order](../specs/09-WORK-PACKETS.md#L17) postpones Anchors and Resume until after all three, and the comparative evaluation until VS-05. That is the expensive assumption to reverse. [Pi's package layout](https://github.com/badlogic/pi-mono) demonstrates separability, not demand for Cozilla's particular abstractions.

At review time the README described the destination. See the [current availability and roadmap](../README.md#cozilla). The [workspace](../Cargo.toml#L1) has four crates. At `448f5c0` the committed schema was v2, the [working Kernel](../crates/cz-core/src/kernel.rs#L39) was v3, and [01](../specs/01-CONTRACTS.md) described **proposed** v4. The issue-by-issue record used here is [PRE-VS-02-REVIEW](../specs/PRE-VS-02-REVIEW.md#L3).

## What the evidence actually supports

### Audit of the five founding claims

The [problem statement](../specs/00-INVARIANTS-AND-NON-GOALS.md#L3) labels its figures unsourced. Replace broad claims with the narrower ones below. Research results are about the named systems and populations, not performance estimates for this Kernel.

| Claim | Evidence and limits | Product consequence |
|---|---|---|
| Lossy writes; most systems fail to help | [VibeMemBench](https://arxiv.org/abs/2609.23570) used 111 targets from 90 repositories **selected for useful history in a reference setting**. Eleven of 12 solver/system combinations did not beat matched memory-off. Direct verified experience improved resolution by 1.1–4.5 percentage points on four of five held-out solvers. This does not isolate extraction as the cause or establish a universal 10–20× cost. | Preserve exact evidence cheaply. Include a human-selected, relevant evidence arm to distinguish “nothing worth remembering” from poor capture or retrieval. |
| Stale experience hurts | [MemDev-Bench](https://arxiv.org/abs/2610.27524) pairs 555 tasks with 4,869 historical tasks. Memory helped localization and editing but could break otherwise solvable tasks, particularly with unrelated history. Raw trajectories saved steps compared with compressed memories. A matching text span does not establish that an old decision is still applicable. | Show the reason, source and date. Verify the reference in the receiving worktree. Score newly broken tasks separately from net gains. |
| Pull is skipped; always-on context is expensive | [Earlier Debrief experiments](https://github.com/0xAysh/debrief/blob/c31977d9eeaefcd55708054987e95320d95b5b75/docs/benchmarks.md#real-agent-runs): bare general questions scored 12/24 per search mode; every failure skipped recall. Repeating the four failed questions with a memory cue scored 12/12 per mode. Cued code questions scored 30/30 per mode. These are repeated, seeded trials, not a 50% skip rate for coding. [FrontierMemory v1](https://www.frontiermemory.com/blog/v1/) lists 4.4% for Hermes in a harness comparison; this is not evidence for the claimed minimum-reasoning pull rate. [Prompt caching](https://platform.claude.com/docs/en/build-with-claude/prompt-caching) depends on prefix placement and reuse. | Test a cheap cue before injecting content. Remove the 4.4% and 4–10× generalizations absent a matching measurement. Report host cache reads, writes and total cost per successful task. |
| Worktree collisions | One developer describes an active-ticket file overwritten across parallel worktrees in [Claude Code #68593](https://github.com/anthropics/claude-code/issues/68593); another asks not to relearn repository rules in [#24382](https://github.com/anthropics/claude-code/issues/24382). [#39961](https://github.com/anthropics/claude-code/issues/39961) describes repeating completed work; [#11455](https://github.com/anthropics/claude-code/issues/11455) proposes a simple handoff file. Reports establish examples, not prevalence, current defects or demand for a lease system. | Distinguish **what may be shared** from **where work is active**. Test the file alternative. Prove correct Scope selection before building Claims. |
| Persistent poisoning | [MINJA](https://arxiv.org/abs/2503.03704) demonstrates compromised memory through interaction in evaluated agents. It does not establish a general >95% failure rate for README ingestion, all prompt safeguards or SQL isolation here. | Keep Session Taint, Human Approval, redaction, erasure and scoped reads. Verify each separately. Do not sell a universal protection percentage. |

The two coding papers are preprints with different tasks and controls. Their common implication is **test whether retrieved experience changes the work**, not whether memory is universally beneficial or harmful. [LongMemEval](https://arxiv.org/abs/2410.10813) tests updates, time and abstention in chat histories; it is a useful personal-use test, not proof of coding outcomes or SDK adoption.

### The hardest alternatives to beat

| Existing choice | What it already does | What Cozilla would need to prove |
|---|---|---|
| [Native sessions](https://code.claude.com/docs/en/sessions), [auto memory and local instructions](https://code.claude.com/docs/en/memory), Git and a short note | Session picker defaults to the current worktree. Auto memory is repository-wide; local instructions can stay in a single worktree. | Cross-harness recovery of the *right unfinished work* with less manual upkeep. Single-harness users who routinely succeed with resume are poor first users. |
| [Copilot Memory](https://docs.github.com/en/copilot/concepts/prompting-and-context/copilot-memory) | Validates citations against repository code before using remembered facts. | Freshness alone is not new. Test offline use on dirty, uncommitted work and transfer between hosts with inspectable reasons for withholding. |
| [Earlier Debrief](https://github.com/0xAysh/debrief/blob/c31977d9eeaefcd55708054987e95320d95b5b75/README.md), [Entire](https://github.com/entireio/cli), [Engram](https://github.com/Gentleman-Programming/engram) | Respectively: cited recall and recovery; session history alongside commits; a multi-agent single-binary SQLite/FTS5 memory tool with MCP and CLI. | Benchmark against the predecessor with the same inputs. Reuse its distribution and capture if possible. SQLite, MCP, local storage and history search are not differentiators. |
| [Anthropic memory tool](https://platform.claude.com/docs/en/agents-and-tools/tool-use/memory-tool), [Mem0](https://github.com/mem0ai/mem0) | Client-controlled storage with a file interface; an existing memory library and self-hosted option. | Demonstrate that provenance, Scope, deletion and predictable offline behavior remove real integration work. A thin adapter for an existing interface may beat a new protocol. |
| [LangGraph persistence](https://docs.langchain.com/oss/python/langgraph/persistence), [Graphiti](https://github.com/getzep/graphiti) | Thread checkpoints plus durable cross-thread stores; temporal graph facts and invalidation. | Complement rather than rebuild a workflow runtime or graph. Compare against the builder's existing store, not just hand-rolled SQL. |

There **is** evidence for the hard parts of a builder product: [LangGraph #9563](https://github.com/langchain-ai/langgraph/issues/9563) reports partial batch persistence; [LangGraph.js #2040](https://github.com/langchain-ai/langgraphjs/issues/2040) reports cross-thread contamination; [Graphiti #2012](https://github.com/getzep/graphiti/issues/2012) illustrates future validity versus recorded expiry. These historical reports are useful acceptance cases, not claims that current releases are broken. They favor strong atomic operations and isolation over many low-level methods. They do not show that a builder will replace those libraries.

### What to carry forward from Debrief

In the [same pinned benchmark notes](https://github.com/0xAysh/debrief/blob/c31977d9eeaefcd55708054987e95320d95b5b75/docs/benchmarks.md), a compact index plus surrounding evidence found one planted reason in 3/3 trials versus 0/3 with full packs. No spontaneous Checkpoint was written in those six runs. A one-line interruption pointer induced bootstrap in 3/3 separate trials. Tiny, single-scenario results are enough to justify **a control**, not a rollout. The useful combination may be an inexpensive cue, good `memory_slice` and reliable capture, not more automatic text.

## What works and what breaks today

**Scope of review.** Traced the initial spec and previous review through [00](../specs/00-INVARIANTS-AND-NON-GOALS.md), [01](../specs/01-CONTRACTS.md), [02](../specs/02-STORAGE-AND-SANDBOX.md), [03](../specs/03-INGEST-AND-TAINT.md), [04](../specs/04-SEARCH-GATE-AND-ZONES.md), [05](../specs/05-RESUME-AND-SIDECARS.md), [06](../specs/06-SURFACES-AND-DAEMON.md), [07](../specs/07-ENGINEERING-STANDARDS.md), [08](../specs/08-VERIFICATION-AND-EVALS.md), [09](../specs/09-WORK-PACKETS.md), the [SDK walkthrough](pre-vs-02.md) and the review record. Followed the first-party Rust modules, adapters, reference hook, verification code and build checks, not a line-by-line audit of vendored dependencies. Independent reviews covered Kernel persistence and SDK contracts; the coding flow was checked directly.

**Working v3, local checks.** `make check-fast` passed with the optional `ast-grep` check skipped locally. `cargo test --workspace --locked --offline --quiet` passed 73 tests. Built the release CLI and checked `mem doctor` on an isolated store. These establish an executable baseline, not a v4 upgrade test, proof of user value or a host latency result. Preserve the real SQLite tests, deterministic [test adapters](../crates/cz-testkit/src/lib.rs), [MCP identity resolution](../crates/cz-mcp/src/server.rs#L79), [transactional Gate commit](../crates/cz-core/src/gate.rs#L480) and drill-down to source Events.

### Reproduced with the release CLI (high confidence)

1. **Two unrelated repositories can receive the same Recall Card.** In two temporary Git roots `a/project` and `b/project` sharing only a clean `MEM_HOME`, save a `warning` titled and tagged `verifySession` containing an A-only marker in `repo:project`. With `MEM_SCOPE` unset, run the [reference hook](../examples/hooks/claude-code-hook.sh#L65) from each root using separate Sessions and prompt `verifySession`. Both printed the marker. Explicit `MEM_SCOPE=repo:other` in B printed none. The hook derives a Scope from the last directory name; SQL obeyed the wrong Scope Binding. [MCP already requires explicit Scope](../crates/cz-cli/src/config.rs#L237). Require matching bindings in both adapters; on ambiguity, emit no memory and tell the operator how to bind it. Test same-name clones, subdirectories, checkout switches and shared parents.
2. **Two Sessions can silently collapse two completed turns into one Event.** Submit and Stop Sessions `one` and `two` in `repo:test`, each with explicit `turn_id="1"` and different `last_assistant_message` values. Both Stops returned the same `event_id`; only the first text was searchable. The [ledger](../crates/cz-core/src/schema.sql#L189) distinguishes Sessions; the [Stop key](../crates/cz-cli/src/hooks.rs#L304) omits Session and [ingest](../crates/cz-core/src/ingest.rs#L317) deduplicates per Scope and external reference. Stop ignores `content_mismatch`. This applies when adapters supply Session-local turn IDs, not necessarily to generated IDs. Use a bounded, unambiguous composite identity and surface mismatches. Retry of an identical turn must still yield exactly one Event, including after upgrade.
3. **Scope filtering does not isolate ranking.** With only one provisional `fact` titled and tagged `verifySession`, search scored it `0.5100`; Gate stayed silent. Adding two unrelated Items to `repo:elsewhere` in the same store, with the original Scope unchanged, raised the score to `0.6087` and Gate emitted it. One visible candidate throughout. [Scope-local filtering](../crates/cz-core/src/search.rs#L379) and [FTS5 scoring](../crates/cz-core/src/search.rs#L114) do different jobs: [SQLite BM25](https://www.sqlite.org/fts5.html#the_bm25_function) uses table-wide corpus statistics. This is decision dependence, **not** evidence of another Scope's text being returned. Decide whether scores and emission must be invariant to invisible writes; test that property before claiming isolation or tuning thresholds. Consider separated indexes for hard isolation, or scoped statistics with measured cost.

### Does automatic recall help with natural prompts?

Three fresh stores, the same six synthetic targets in each, a separate reading Session, default policy. Asked each exact symbol, six related questions phrased as a person might ask them, and six unrelated controls. Each prompt went to both explicit search and Gate. Counts are **target ID present**, not answer correctness. The [runnable probe](#reproduce-the-cli-observations) includes all inputs.

| How knowledge entered the store | Exact: top 3 / Gate | Natural: top 3 / Gate | Controls: any Gate emission |
|---|---:|---:|---:|
| Stop → trusted `turn` Event | 6/6 · 6/6 | 3/6 · 1/6 | 0/6 |
| Non-interactive `fact` Item | 6/6 · 6/6 | 3/6 · 0/6 | 0/6 |
| Non-interactive `warning` Item | 6/6 · 6/6 | 3/6 · 1/6 | 0/6 |

These are 54 paired probes but only **18 distinct prompts**, not a model evaluation or a population estimate. Extra non-target IDs can accompany a hit. The cold-start result above also shows why the six-record result does not promise first-use success. `Why did sign-in start timing out?` did not retrieve the connection-pool evidence. The cited-result question found its target but changing `fact` to `warning` changed emission. Separate absent evidence, no candidate, low ranking, suppressed candidate and ignored card in any future evaluation. A reranker cannot repair an empty set; lowering Gate thresholds cannot recover an unrecorded fact. [The defaults are explicitly uncalibrated](../specs/04-SEARCH-GATE-AND-ZONES.md#L49).

### Other release risks found by inspection

These are source-path findings, not additional executed exploits or performance results.

| Priority / confidence | Finding | Required check or correction |
|---|---|---|
| Before pilot · high | [Forget preview](../crates/cz-core/src/tombstones.rs#L25) reads original titles by known ID, including hidden or tainted records, and [prints before confirmation](../crates/cz-cli/src/commands.rs#L587). | Resolve preview convenience versus [Human Approval](../CONTEXT.md#L104) in favor of a masked preview. Check both Item and Event dry runs. |
| Before pilot · high | [Approval](../crates/cz-core/src/items.rs#L661) and [taint clearing](../crates/cz-core/src/sessions.rs#L201) incorporate free-text reasons into [direct trusted audit writes](../crates/cz-core/src/ingest.rs#L503), outside normal `ING-03` redaction. | Sanitize both body and metadata at persistence; verify synthetic secret markers never reach persisted or searchable content. |
| Before pilot · high | [Quarantine](../crates/cz-core/src/items.rs#L713) can change a forgotten successor from retired to quarantined. The [shadow predicate](../crates/cz-core/src/sandbox.rs#L108) then no longer hides its predecessor. | Refuse mutation of a tombstoned target. Check A → B → forget B → quarantine B does not resurrect A. |
| Before external SDK · high | [Only the number of `source_ids` is capped](../crates/cz-core/src/items.rs#L94). [Serialized provenance](../crates/cz-core/src/items.rs#L281) can outgrow the [read limit](../crates/cz-core/src/sandbox.rs#L45); [MCP accepts strings](../crates/cz-mcp/src/tools.rs#L138). | Bound typed IDs and total serialized bytes. Require that every accepted Item can be read back through its scoped interface. |
| Before promising recovery · high | [Stop](../crates/cz-cli/src/hooks.rs#L295) takes assistant text or a fallback prompt from the Stop payload, with empty `raw`. A crash before Stop can leave no such Event. [RES-04](../specs/05-RESUME-AND-SIDECARS.md#L44) leaves semantic Checkpoints optional. | Distinguish append-only storage from complete capture. With permission, reconcile missing turns from a host transcript through the Ingest Pipeline; otherwise say “last recorded turn”, never invent a goal or outcome. |
| Before promising worktree Freshness · high | [RES-01](../specs/05-RESUME-AND-SIDECARS.md#L14) proposes reading `<root>/.git/HEAD`. In a temporary linked worktree `.git` was a file, that path did not exist, and `git rev-parse --git-path HEAD` resolved elsewhere, as [Git documents](https://git-scm.com/docs/git-worktree). [Hook `cwd`](https://code.claude.com/docs/en/hooks) can also be a subdirectory. | Resolve identity and collect a timestamped snapshot in the launch adapter, not via shell in `cz-core`. Label reported status, distinguish unknown from clean, and validate paths against the bound worktree root. |

**Verification gaps.** [Replay](../crates/cz-core/src/replay.rs#L82) is useful for retaining cited IDs but treats citation as helpful and an uncited fired trace without feedback as hurt. `hurt_retained <= hurt_baseline` holds by construction because only baseline hurts can increment retained hurts. It cannot count newly harmful emissions or changed candidate generation. All three probe replays passed without positive or negative outcome labels on reading turns. [The differential test](../crates/cz-core/tests/storage_and_tombstones.rs#L1278) skips failed operations, borrows observed status/trust and compares at the end; `web-fetch` is not a default tainted Channel under [TNT-01](../specs/03-INGEST-AND-TAINT.md#L68). Require independent per-step predictions. [The small latency test](../crates/cz-core/tests/search_gate_zones.rs#L1149) checks a median, not [p99 at 1M Events and 50k Items](../specs/01-CONTRACTS.md#L717). [Hook comments](../examples/hooks/claude-code-hook.sh#L50) describe prefix placement; [Fixture 5](../specs/08-VERIFICATION-AND-EVALS.md#L129) tests bytes, not real host cache hits.

## Does the proposed SDK support its own users?

### Counterexamples beyond the existing review

**High confidence in the contract failures below, not claims of shipping v4 bugs.** Exercised the [frozen DDL and scoped views](../specs/01-CONTRACTS.md#L22) in in-memory SQLite with a substituted nonce and one visible Scope. Modeled the described mutations; there is no v4 implementation to run. The concurrency rows are operation schedules, not a throughput benchmark.

| Proposed user flow | Small counterexample | Acceptance requirement |
|---|---|---|
| VS-02: verify every Anchor | Upserting two headings of one Markdown file for one Item retains only the second definition. [Link identity](../specs/01-CONTRACTS.md#L162) ignores verifier and reference. [Worst-wins Freshness](../specs/05-RESUME-AND-SIDECARS.md#L85) cannot detect the missing first section. Saving links after the Item also opens an unverified interval. | Give each Anchor independent identity and commit the whole set with its Item. Preserve [v3 atomicity](../crates/cz-core/src/items.rs#L315). Test two spans, two headings, one missing and a failed attachment write. |
| VS-03: approve an anchored Item | With a trusted active Item and still-tainted `anchored_to` Link, scoped reads returned one Item and **zero** visible Anchors. Promoting just the Item makes required evidence indistinguishable from no evidence. | Define Human Approval for the entire reviewed evidence set atomically, or keep the Item ineligible for proactive recall. Do not implicitly trust unreviewed attachments. |
| VS-04: warn concurrent authors | Under [CLM-02](../specs/05-RESUME-AND-SIDECARS.md#L103), A and B both read no peers, then write distinct author keys. Both can return `granted=true` without a warning. | Serialize peer observation with registration for that resource. Overlap is allowed; the later registration must observe the earlier live Claim. File hashes are observations, not locks on the filesystem. |
| US-25: safe workflow lease | [STA-02](../specs/PRE-VS-02-CORE-SDK-AND-CLEANUP.md#L200) lets A's version 1 expire, B recreate version 1, then A's delayed conditional delete remove B's lease. A child inheriting a parent value also reads a different version domain from the one it writes. | Non-reused generation across expiry, deletion and collection. Define local versus inherited preconditions. Test delayed update/delete after reacquisition; require conflict. Do not advertise advisory Claims as distributed fencing. |
| US-26: historical fact | Brooklyn valid `[1,6)`, SF valid `[6,∞)` superseding it. At `3` the view returned nothing; at `6`, SF. [Shadowing](../specs/01-CONTRACTS.md#L233) removes Brooklyn before time selection. | Define “true at T” versus “known at T.” Filter eligible successors at the requested time within the permitted Scope; apply Correction, Trust Tier and Tombstone rules separately. Test future, gap, overlap, backdated correction and erasure. Never revive forgotten data through historical reads. |
| US-26: forget a person fact | The [recipe](pre-vs-02.md#L165) stores `person:maya → city:sf` without the supporting Item's ID at either endpoint. Endpoint cleanup cannot tell that the Link depends on that Item. | Record provenance for derived Links. On purge, remove unsupported facts and caches without erasing an independent supporting source. Define what happens to external copies. |
| STO-10: upgrade without data loss | The [migration](../specs/PRE-VS-02-CORE-SDK-AND-CLEANUP.md#L178) adds bare integer columns; `10 → 5` was accepted with those ALTERs and rejected by [fresh DDL](../specs/01-CONTRACTS.md#L101). The proposed drops include populated [Anchor definitions](../crates/cz-core/src/items.rs#L330), [resource indexes](../crates/cz-core/src/ingest.rs#L192) and finalized turns. | Compare fresh and upgraded constraints and behavior. Preserve or deterministically backfill data **before** dropping anything. Run restart, failed upgrade, taint, purge, active-turn and [finalized Stop retry](../crates/cz-cli/tests/cli_hooks.rs#L857) fixtures. Separate disposable caches from authoritative evidence. |

### Disposition of the issue spec

The [existing block](../specs/PRE-VS-02-REVIEW.md#L245) stands. These are proposed dispositions, **not resolutions**. Retain the review's requirement for normative edits and named red-team tests. Do not just rename the whole packet `PV2-A`.

| Findings | Decision and rationale |
|---|---|
| [PRV-00](../specs/PRE-VS-02-REVIEW.md#L20) | Agree on sequencing, disagree on the minimum. VS-01 parity does not prove a need for generic State Slots, Links or a new Session blob. Do the extraction without mandatory storage replacement. Finishing VS-02 is not automatic permission to publish `PV2-B`. |
| [PRV-01–03](../specs/PRE-VS-02-REVIEW.md#L43), PRV-16, PRV-22 | Block mutable primitives or the wire surface until tainted writes **and deletes** cannot replace or suppress clean state. Enforce launch-bound `RequestContext` on every reachable operation. No implicit unrestricted mode, shared `sdk:local`, global maintenance, arbitrary Session mutation or privileged inbox. Prove capability isolation, not just absence of a token in one file. Test two clients, rotated Sessions, narrowing and forbidden widening. |
| [PRV-04](../specs/PRE-VS-02-REVIEW.md#L72), PRV-21 | Keep a typed compound commit inside the Kernel. Validate candidate and Pin visibility under the writer, commit Trace, Session revision and turn together or none, and return only committed, allowed IDs for rendering. Bound size and total retry time. A post-commit list of removed IDs is too late. Test concurrent forget, contention and ledger failure. |
| [PRV-05–06](../specs/PRE-VS-02-REVIEW.md#L86) | Defer Bi-Temporal Validity until the semantics above work. Clarification: [diff](../crates/cz-core/src/diff.rs#L56) already materializes full Events in Lamport order. The missing capability is **bounded**, scoped recent/by-ID reads with kind filters, stable tie-breaking and pagination. Preserve [exact Zone 1 statistics](../crates/cz-core/src/zones.rs#L344); change sampling in a separate evaluated decision. |
| [PRV-07–08](../specs/PRE-VS-02-REVIEW.md#L107) | Move scoring policy, formatting, echo-marker definitions and harness PID handling to the owning adapters; keep enforcement inside `cz-core`. Retain `Kernel<C,F,E>` and its real/simulated `WorkspaceFs` seam under the accepted ADR unless explicitly superseded. An accessor alone is not a reason to silently break the interface. |
| [PRV-09–13](../specs/PRE-VS-02-REVIEW.md#L126) | Before Claims/Watchlist: structured bounded keys, expiry cleanup, causal `(lamport_ts, event_id)` pagination, complete resource indexing atomically on **all** ingest paths. Test same-millisecond ties, >500 matches, sibling isolation and purging derived data under [ADR-0007](adr/0007-erasure-hide-vs-purge.md). |
| [PRV-14–15](../specs/PRE-VS-02-REVIEW.md#L159) | `EventHook` is a local notification, not reliable sync. A durable projection needs restartable changes including deletions, replay and reconciliation. `RecallReranker` only rescores candidates. If a builder actually needs fusion, revalidate external IDs against Scope, Trust Tier and Tombstones before selection; match Rust and TS ordering. Defer both promises. |
| [PRV-17–20](../specs/PRE-VS-02-REVIEW.md#L183) | Establish a reproducible v3 baseline separately. Use `cargo tree -p cz-coding --depth 1` for direct dependencies. Measured 11,673 physical Rust lines in `cz-core/src`, including 2,675 in `types.rs`. Even removing all five of `gate`, `sessions`, `traces`, `zones`, `replay` removes 3,089, leaving 8,584 before type moves or additions. Not a proof of impossibility; do not trade away semantics for 6,500 lines. Reject wholesale ledger deletion: finalized turn identity supports retries. |
| [PRV-23–27](../specs/PRE-VS-02-REVIEW.md#L224) | Correct v3 inventory (11 ordinary tables plus two FTS virtual tables), define byte/character units, bounded framing, request ordering, cancellation and minimum TS runtime. `SearchHit` already exposes `raw_bm25` and `pinned`. “Zero dependency” still entails a compatible binary, process lifecycle and upgrades. |

## Product variants and the smallest useful one

| Variant | First user and benefit | Choose it when… |
|---|---|---|
| **A. Native resume + local note** | One developer staying in one harness; records a goal, next step and last test in an untracked file. | It works as well as Cozilla. Ship guidance, not another product. Mandatory control. |
| **B. Evidence pointer in earlier Debrief** | Developers changing agents; a single line points at the last relevant local Event and `memory_slice`. | A cue gets most of the benefit. Prefer extending the existing host integration to requiring a second install. |
| **C. Verified handoff** — recommended challenger | Developers returning to parallel, changing worktrees. Optional, short Resume Packet with relevant evidence and explicit Freshness. | It prevents demonstrable wrong edits or repeated work beyond B and native resume. Start explicit; earn automatic delivery separately. |
| **D. Read-only freshness inspector** | Maintainers already using notes or another memory tool; check cited files and explain stale or suppressed results without injecting anything. | Users reject capture or automatic context but repeatedly act on drift reports. Test as an adapter, not a second platform. |
| **E. Embedded evidence SDK** | Independent local agent builders needing scoped ingest, provenance, retrieval, correction and erasure without running inference. | At least two independent integrations reuse the same interface. Add one requested language binding first. Generic workflow state, graphs and projections need separate evidence. |

**A successful first minute for C (proposed, not implemented).** Bind the two hosts to the same explicit repository and worktree Scope. Work in `ws:jwt` while `ws:payments` has unrelated private work. Stop without writing a Checkpoint. Move `verify.ts` to `session.ts` in `ws:jwt`. Open another host, ask “continue the sign-in fix”. A good result is:

> **jwt · last recorded turn, not a Checkpoint** — The retry experiment exhausted the connection pool. Source: turn 17, view surrounding evidence. `verify.ts` is missing here; its old instructions were withheld. Workspace status reported by the host: `session.ts` modified. Last test result unknown.

The retry observation needs independent visible evidence; do not infer the replacement file, success or next action solely from a missing Anchor. A byte match verifies text, not a recommendation. Offer inspect, correct and forget; require Human Approval where applicable. If neither evidence nor a permitted Checkpoint exists, say so on explicit resume and stay silent on ordinary prompts. Do not promote a sibling's task, turn an unverified model assertion into a shared rule, or require a manual Checkpoint for basic continuity. Keep tracked files untouched. Use the [650-token hard cap](../specs/05-RESUME-AND-SIDECARS.md#L25) as a ceiling, not a target to fill.

### Suggested change to the work packets

1. **Baseline and safety.** Record the v3 baseline separately. Fix Scope selection, Stop identity, preview, redaction, Quarantine and read-after-save defects with regression tests. Label existing versus proposed features in the README. Use synthetic data until these checks pass.
2. **Validate B against A now.** Use the existing search/slice tools and earlier Debrief. Manually supply the cue and a reviewed packet to test the upper bound before implementing a migration. Get real incident examples and measure the cost of creating the evidence.
3. **If justified, narrow `PV2-A`.** Propose an amendment to ADR-0009, then update `01`, PRE, `00`–`08` as affected and `09` together. Split types and move coding policy to `cz-coding`; keep SQLite entirely inside `cz-core`. Add narrowly typed atomic operations, bounded reads and deterministic summaries. Preserve existing storage privately until a replacement passes parity. No compatibility layer, speculative table replacement or public wire freeze. Require `TRC-03` and `VER-05` as applicable, not only unit-count parity.
4. **VS-02 vertical proof.** Implement C for one real handoff across two hosts. Move the necessary safety checks and a small `EVL-01` comparison forward; retain full verification later. Prioritize capture coverage, clear provenance, precise Scope Binding, verified Anchors, absence handling and a bounded Resume Packet. Defer proactive policy changes until paired evidence. Keep Claims separate; `OPEN-05` remains conditional on Fixture 6 only.
5. **Conditional `PV2-B`.** Test the smallest Rust interface with outside builders. Publish `mem rpc` and one thin SDK only after client demand, lifecycle tests and the corresponding PRV resolutions. Revisit individual State Slot, Link and temporal requirements from working integrations, not from the existence of a demo.

## How to earn a validation claim

**These are proposed decision rules, not measured adoption, statistical guarantees or replacements for the normative suite.** Agree on them before collecting results. Use opt-in, local records; retain counts, timings and opaque episode IDs, not source text by default. Record missing data and dropouts. Do not send private history to an external model without the operator's choice.

### 1. Find incidents before pitching the solution

Recruit 12 developers: eight who switch worktrees or coding hosts several times per week and four who mostly stay in one host. Ask: “Show the last task you resumed after a break. What was the first wrong or repeated action? What had changed? What did Git, resume or notes fail to tell you? What did you do next?” Ask for a redacted trace or reenactment and a second recent instance. Record cost, frequency, workaround and whether they will try a local comparison. Do not start by showing the feature list.

**Continue** if at least five of the eight target developers demonstrate two costly incidents in the previous 14 days and at least three agree to supply a replayable case. Otherwise narrow to the pattern actually observed or stop. These are recruitment heuristics. A current workaround that reliably solves the problem counts against the idea.

### 2. Compare actions, not retrieval scores

Start with 24 matched episodes from at least three repositories: four each of interrupted/no Checkpoint, a refactor with shifted or missing evidence, wrong worktree, a previously failed approach, an unrelated prompt and already-completed work. Include clean, dirty and uncommitted states. Mix helpful, misleading and empty histories; do not select only memory winners. Preserve an untouched holdout by repository. Keep a manifest of allowed evidence, expected first action(s), prohibited facts and executable checks before running any arm.

- **First, cheapest comparison:** replay identical snapshots under A, earlier Debrief as shipped, B and a human-selected C. Label curated evidence as an upper bound, not automatic performance. If even curated C cannot improve decisions, stop optimizing retrieval. If only curated C wins, measure how much of its evidence the real hook can capture.
- **Then automate the winner:** use [EVL-01](../specs/08-VERIFICATION-AND-EVALS.md#L143)'s `no_memory`, `raw_l2_fts5`, `always_on_rag` and `cozilla_core` arms alongside the strongest practical baseline and pointer. Compare the same natural prompt with and without an explicit cue. Hold model, effort, tools, budget, transcript cutoff, workspace and available history fixed; reset all stores and host state between arms. Counterbalance order, repeat stochastic runs, and report paired outcomes by episode, host and repository, not repeated runs as independent users.
- **Primary:** executable completion within budget and time to first correct action (first relevant test, inspection or edit from the predeclared set). Report failures and timeouts, not just time among successes. Count `baseline fail → variant pass` and `baseline pass → variant fail`; regression rate is the latter divided by baseline passes. Blind reviewers to the arm when judging repeated work, unsupported claims and false confidence.
- **Diagnostic:** capture coverage → target candidate → emitted or explicitly fetched → inspected → correct action. Track wrong-Scope evidence, stale advice followed, useful abstention, ignored cues, corrections, manual Checkpoint work, tokens and cost per successful task. Measure host prefix hits separately from identical Zone 1 bytes, and end-to-end wait separately from Kernel timings.
- **Safety stop:** any wrong-Scope disclosure, tainted exposure, lost accepted write, failed erasure within the promised store or stale Missing instruction in proactive context blocks pilot expansion. Investigate every newly broken task. Never compensate a privacy failure with a higher average pass rate.

**Pilot decision:** prefer the smallest variant with no new failures against the strongest baseline and either at least three additional completed episodes out of 24 or at least 20% lower median time on paired successes with no worse completion or total cost per success. Report raw pairs and uncertainty. With zero failures in 24 independent trials, even the one-sided 95% binomial upper bound is about 11.7% (`1 − 0.05^(1/24)`); correlated trials justify even less confidence. This screens options, not a “~0% regression” release claim. Confirm on a larger fresh holdout before changing defaults.

### 3. Test repeated use and developer demand separately

**End users:** run the winner for two weeks with eight opt-in target developers. Track eligible switches, not every prompt. Distinguish automatic launches from voluntary use. Continue if at least five users voluntarily reuse it on three different days in week two and can show an avoided mistake or repeated task; count setup failures and disablements in the denominator. If people prefer inspect-only, test D. For paid positioning, ask for a real paid pilot or budget commitment; stated interest is not payment.

**Builders:** recruit one coding integration not maintained here and two non-coding builders with existing storage. Give each a clean environment and observe time to a successful write → restart → scoped read → correction → erasure versus their current approach. Require independent integration, use again after a week, no private SQL or extra correctness store, and concrete evidence of what they replaced. For a **general** SDK require two independent non-coding adopters; for a narrow coding SDK require independent coding clients. A request for one adapter does not validate a graph.

| Proposed builder use | Minimum trial that earns the feature | If it fails |
|---|---|---|
| `US-25` workflow | Two workers contend, crash, expire, reacquire and reject a stale release; a child experiment cannot mutate the parent. Compare to existing checkpoint/store plus a transaction. | Leave workflow state with the runtime. |
| `US-26` personal | Ask “where in March?”, “where now?”, “what was known then?” after a backdated Correction and a purge. Check graph answers and plain recall agree. | Offer current curated facts and historical Events only; no Bi-Temporal Validity claim. |
| `US-27` retrieval/sync | Recover an otherwise absent target, reject inaccessible IDs, crash a projector, replay a purge, reconcile without resurrecting content. | Limit to rescoring or local notifications; do not promise hybrid retrieval or durable sync. |
| `US-28` language binding | An outside client installs, spawns, binds identity, handles errors/restarts and upgrades without understanding Rust internals. Compare to adapting existing CLI/MCP. | Keep the Rust interface and existing adapters; avoid a new versioned protocol. |

**Next decision:** collect three redacted interrupted tasks and run native resume, earlier Debrief, one-line cue and a manually verified packet on the same snapshots. The most valuable result might be that one line suffices.

## Reproduce the CLI observations

Run `cargo build --release --locked --offline -p cz-cli` from this checkout, then run the Python 3 block from the repository root. Uses only the local binary, temporary directories, Git and Bash; no installed agent, existing memory or external model. It prints observations rather than locking current defects into passing tests. Future builds should change some results.

```python
import json
import os
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

binary = Path('target/release/mem').resolve()
hook = Path('examples/hooks/claude-code-hook.sh').resolve()
cases = [
    ('verifySession', 'Retries exhaust the connection pool.', 'Why did sign-in start timing out?'),
    ('compile_zone1', 'Pins must fit inside the prefix budget.', 'How much room can pinned rules take?'),
    ('finalize_turn', 'A repeated Stop must not duplicate an Event.', 'What happens when the hook runs twice?'),
    ('expected_version', 'Stale updates must return a conflict.', 'What should a stale writer get back?'),
    ('anchor_cache', 'Key freshness by workspace root, not just path.', 'Why do two branches disagree about this file?'),
    ('mem_replay', 'Retain every cited ID when tuning thresholds.', 'Can I drop a cited result while tuning thresholds?'),
]
controls = ['Update the logo', 'Write CSS for the sidebar', 'Explain Rust ownership',
            'Format the README', 'Sort imports', 'Fix keyboard navigation']

def environment(root, scope):
    env = dict(PATH=os.environ['PATH'], MEM_HOME=str(root / 'store'),
               MEM_AUTHOR='dev:agent', MEM_BIN=str(binary))
    if scope:
        env['MEM_SCOPE'] = scope
    return env

def call(root, *args, text='', scope='repo:probe'):
    output = subprocess.check_output([binary, '--json', *args], cwd=root, text=True,
                                     input=text, env=environment(root, scope))
    return json.loads(output)

def turn(root, session, turn_id, message, scope='repo:probe'):
    ids = dict(session_id=session, turn_id=turn_id)
    call(root, 'hook', 'user-prompt-submit', '--scope', scope, scope=scope,
         text=json.dumps(dict(ids, prompt='investigate')))
    return call(root, 'hook', 'stop', '--scope', scope, scope=scope,
                text=json.dumps(dict(ids, last_assistant_message=message)))['event_id']

def save(root, kind, symbol, body, scope='repo:probe'):
    return call(root, '--session', 'write', 'save', '--scope', scope, '--kind', kind,
                '--title', symbol, '--body', body, '--tags', symbol, scope=scope)['item']['id']

def ask(root, prompt):
    hits = call(root, '--session', 'read', 'search', '--scope', 'repo:probe', '--limit', '3', prompt)['hits']
    emitted = call(root, '--session', 'read', 'gate', '--scope', 'repo:probe', text=prompt)['emitted_ids']
    return hits, emitted

for kind in ('turn', 'fact', 'warning'):
    with TemporaryDirectory() as directory:
        root = Path(directory)
        targets = []
        for index, (symbol, body, question) in enumerate(cases):
            target = (turn(root, 'write', f'probe{index}', f'{symbol}: {body}') if kind == 'turn'
                      else save(root, kind, symbol, body))
            targets.append(target)
        for label, prompts in [('exact', [case[0] for case in cases]),
                               ('natural', [case[2] for case in cases]), ('control', controls)]:
            retrieved, shown = [], []
            for index, prompt in enumerate(prompts):
                hits, emitted = ask(root, prompt)
                if targets[index] in [hit['id'] for hit in hits]:
                    retrieved.append(index + 1)
                if (bool(emitted) if label == 'control' else targets[index] in emitted):
                    shown.append(index + 1)
            print(kind, label, 'top3 cases', retrieved, 'Gate cases', shown)
        replay = call(root, '--session', 'read', 'replay', '--last', '18')
        print('replay', replay['passed_non_regression'], replay['helped_retained'], replay['hurt_baseline'])

with TemporaryDirectory() as directory:
    root = Path(directory)
    save(root, 'fact', *cases[0][:2])
    for count in range(3):
        if count:
            save(root, 'fact', f'distractor{count}', 'Sample for an unrelated repo.', 'repo:elsewhere')
        hits, emitted = ask(root, 'verifySession')
        print('other Items, visible hits, score, fired', count, len(hits), hits[0]['score'], bool(emitted))

with TemporaryDirectory() as directory:
    root = Path(directory)
    events = [turn(root, session, '1', f'fact from {session} session', 'repo:test') for session in ('one', 'two')]
    hits = call(root, '--session', 'read', 'search', '--scope', 'repo:test', 'fact', scope='repo:test')['hits']
    print('distinct Event IDs', len(set(events)), 'searchable', [hit['body'] for hit in hits])
    assert len(set(events)) == 2 and {hit['id'] for hit in hits} == set(events)

with TemporaryDirectory() as directory:
    root = Path(directory)
    for name in ('a', 'b'):
        subprocess.run(['git', 'init', '-q', str(root / name / 'project')], check=True)
    save(root, 'warning', 'verifySession', 'PROJECT-A marker', 'repo:project')
    for name, scope in [('a', None), ('b', None), ('a', 'repo:project'), ('b', 'repo:other')]:
        cwd = root / name / 'project'
        payload = dict(session_id=f'read-{name}-{bool(scope)}', cwd=str(cwd), prompt='verifySession')
        result = subprocess.run(['bash', hook, 'user-prompt-submit'], cwd=cwd, text=True,
                                input=json.dumps(payload), env=environment(root, scope), capture_output=True)
        if scope is None:
            assert result.returncode == 1 and not result.stdout and 'MEM_SCOPE' in result.stderr
        else:
            result.check_returncode()
        present = 'PROJECT-A marker' in result.stdout
        print(name, scope, 'exit', result.returncode, 'marker present', present)
        assert present == (scope == 'repo:project')
```
