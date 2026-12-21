#![allow(clippy::unwrap_used, clippy::expect_used)]

use cz_core::{
    ChannelName, EnsureScopeRequest, ForgetMode, HumanApproval, SaveItemRequest, ScopeId,
    SessionId, TombstoneTarget,
};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::json;
use tempfile::TempDir;

use super::*;
use crate::policy::coding_kernel_config;

type SimKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;
const SCOPE: &str = "ws:resume-race";

fn open_kernel() -> (TempDir, SimKernel) {
    let dir = TempDir::new().unwrap();
    let kernel = Kernel::open(
        coding_kernel_config(dir.path().join("store.db")),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::new(0x00C0_D1E6),
    )
    .unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: ScopeId::parse(SCOPE).unwrap(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    (dir, kernel)
}

fn request() -> ResumeRequest {
    let chain = ScopeChainRequest::single(ScopeId::parse(SCOPE).unwrap());
    ResumeRequest {
        ctx: RequestContext::new(
            Some(SessionId::parse("sess_resume").unwrap()),
            AuthorId::parse("alice:human").unwrap(),
            ChannelName::parse("cli").unwrap(),
            chain.clone(),
            None,
        ),
        scope_chain: chain,
        workspace_snapshot: None,
    }
}

fn approval() -> HumanApproval {
    HumanApproval::from_explicit_human(AuthorId::parse("alice:human").unwrap(), "race").unwrap()
}

fn save(kernel: &SimKernel, kind: &str, title: &str) -> ItemId {
    kernel.clock().advance_ms(2);
    kernel
        .save_item(SaveItemRequest {
            ctx: request().ctx,
            scope: ScopeId::parse(SCOPE).unwrap(),
            kind: kind.to_owned(),
            title: title.to_owned(),
            body: format!("{title} body"),
            tags: String::new(),
            pinned: false,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta: json!({}),
            approval: None,
            valid_from: None,
            valid_to: None,
        })
        .unwrap()
        .item
        .id
}

fn emitted(req: &RecordOpTraceRequest) -> Vec<String> {
    match &req.payload {
        OpTracePayload::Resume(p) => p.emitted_ids.clone(),
        OpTracePayload::Verify(_) => Vec::new(),
    }
}

#[test]
fn resume_replans_from_fresh_reads_when_an_emitted_record_is_forgotten_mid_compile() {
    let (_dir, kernel) = open_kernel();
    let checkpoint = save(&kernel, "checkpoint", "Fix JWT refresh mutex");
    let raced = save(
        &kernel,
        "anti_pattern",
        "Never retry JWT refresh more than twice",
    );

    let mut attempts = Vec::new();
    let resp = resume_with_hooks(&kernel, &request(), |attempt, req| {
        attempts.push(attempt);
        if attempt == 0 {
            assert!(emitted(req).contains(&raced.as_str().to_owned()));
            kernel
                .forget(
                    TombstoneTarget::Item(raced.clone()),
                    ForgetMode::Hide,
                    "race",
                    approval(),
                )
                .unwrap();
        } else {
            assert!(
                !emitted(req).contains(&raced.as_str().to_owned()),
                "the re-plan must come from fresh reads"
            );
        }
        None
    })
    .unwrap();

    assert_eq!(attempts, vec![0, 1], "one conflict then a clean record");
    assert!(!resp.packet_xml.contains(raced.as_str()));
    assert!(resp.anti_patterns.is_empty());
    assert_eq!(resp.checkpoint.as_ref().map(|c| &c.id), Some(&checkpoint));
    let trace = kernel.get_trace(&resp.trace_id).unwrap();
    assert_eq!(trace.emitted_ids, vec![checkpoint.as_str().to_owned()]);
}

#[test]
fn resume_propagates_conflict_after_four_attempts() {
    let (_dir, kernel) = open_kernel();
    save(&kernel, "checkpoint", "Fix JWT refresh mutex");

    let mut attempts = Vec::new();
    let err = resume_with_hooks(&kernel, &request(), |attempt, _| {
        attempts.push(attempt);
        Some(KernelError::Conflict("racing writer".to_owned()))
    })
    .unwrap_err();

    assert!(matches!(err, KernelError::Conflict(_)), "{err:?}");
    assert_eq!(attempts, vec![0, 1, 2, 3]);
    assert!(
        kernel
            .list_traces(10, None)
            .unwrap()
            .iter()
            .all(|t| t.op_kind != cz_core::TraceOpKind::Resume)
    );
}
