//! Day-1 verifier behavior through `CodingHarness::fingerprint_anchors` / `verify_items`
//! (`ANC-03`, `CON-06a`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use cz_coding::{CodingHarness, VerifyRequest, coding_kernel_config};
use cz_core::{
    AnchorInput, AnchorStatus, AuthorId, ChannelName, Clock, EnsureScopeRequest, HumanApproval,
    Kernel, RequestContext, SaveItemRequest, ScopeChainRequest, ScopeId, SessionId, WorkspaceRoot,
};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::{Value, json};
use tempfile::TempDir;

type SimKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;

const START_MS: i64 = 1_765_000_000_000;
const SCOPE: &str = "ws:verifiers";

struct Fixture {
    _dir: TempDir,
    kernel: SimKernel,
    root: WorkspaceRoot,
    ctx: RequestContext,
}

impl Fixture {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let kernel = Kernel::open(
            coding_kernel_config(dir.path().join("store.db")),
            SimClock::new(START_MS),
            SimWorkspaceFs::new(),
            SimEntropy::new(9),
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
        let root = WorkspaceRoot::parse("/work/repo-verifiers").unwrap();
        let ctx = RequestContext::new(
            Some(SessionId::parse("sess_verifiers").unwrap()),
            AuthorId::parse("alice:human").unwrap(),
            ChannelName::parse("cli").unwrap(),
            chain(),
            Some(root.clone()),
        );
        Self {
            _dir: dir,
            kernel,
            root,
            ctx,
        }
    }

    fn write(&self, path: &str, text: &str) {
        self.kernel.clock().advance_ms(3_000);
        let now = self.kernel.clock().now_ms().0;
        self.kernel
            .fs()
            .write_file(&self.root, path, text.as_bytes(), now);
    }

    /// Fingerprint `anchor` against the current workspace, save it on an Item, and return the
    /// Item's verified `(status, shifted_to)` after `edit` rewrites the workspace.
    fn verify_after(
        &self,
        anchor: AnchorInput,
        edit: impl FnOnce(&Self),
    ) -> (Option<AnchorStatus>, Option<Value>) {
        let harness = CodingHarness::with_default_policy(&self.kernel).unwrap();
        let anchors = harness
            .fingerprint_anchors(&self.ctx, vec![anchor])
            .unwrap();
        assert!(anchors[0].fingerprint.is_some(), "anchor must fingerprint");
        let item_id = self
            .kernel
            .save_item(SaveItemRequest {
                ctx: self.ctx.clone(),
                scope: ScopeId::parse(SCOPE).unwrap(),
                kind: "fact".to_owned(),
                title: "Anchored fact".to_owned(),
                body: "Body.".to_owned(),
                tags: String::new(),
                pinned: false,
                supersedes_id: None,
                corrects_id: None,
                source_ids: Vec::new(),
                relies_on: Vec::new(),
                root_id: None,
                anchors,
                meta: json!({}),
                approval: Some(
                    HumanApproval::from_explicit_human(
                        AuthorId::parse("alice:human").unwrap(),
                        "verifiers",
                    )
                    .unwrap(),
                ),
            })
            .unwrap()
            .item
            .id;
        edit(self);
        let mut resp = harness
            .verify_items(VerifyRequest {
                ctx: self.ctx.clone(),
                scope_chain: chain(),
                item_ids: vec![item_id],
            })
            .unwrap();
        let result = resp.results.remove(0);
        let shifted = result.anchors.into_iter().next().and_then(|a| a.shifted_to);
        (result.status, shifted)
    }
}

fn chain() -> ScopeChainRequest {
    ScopeChainRequest::single(ScopeId::parse(SCOPE).unwrap())
}

fn code_span(path: &str, start_line: u64, end_line: u64) -> AnchorInput {
    AnchorInput {
        verifier: "code_span".to_owned(),
        ref_json: json!({"path": path, "start_line": start_line, "end_line": end_line}),
        fingerprint: None,
    }
}

#[test]
fn code_span_relocation_in_repeated_file_picks_nearest_lower_match() {
    let fx = Fixture::new();
    let original: Vec<&str> = vec!["dup"; 5_000];
    fx.write("src/dup.rs", &original.join("\n"));

    let (status, shifted) = fx.verify_after(code_span("src/dup.rs", 2_500, 2_501), |fx| {
        let mut edited = original.clone();
        edited[2_499] = "changed";
        edited[2_500] = "changed";
        fx.write("src/dup.rs", &edited.join("\n"));
    });

    // Windows at 2,498 and 2,502 are equally near; the tie resolves to the lower line.
    assert_eq!(status, Some(AnchorStatus::Current));
    assert_eq!(
        shifted,
        Some(json!({"path": "src/dup.rs", "start_line": 2_498, "end_line": 2_499}))
    );
}

fn markdown_section(path: &str, heading: &str) -> AnchorInput {
    AnchorInput {
        verifier: "markdown_section".to_owned(),
        ref_json: json!({"path": path, "heading": heading}),
        fingerprint: None,
    }
}

#[test]
fn markdown_section_ignores_headings_inside_fenced_code_blocks() {
    for fence in ["```", "~~~"] {
        let fx = Fixture::new();
        let doc = |tail: &str| {
            format!(
                "# Guide\n## Usage\nIntro prose.\n{fence}md\n## Example\ncode\n{fence}\n{tail}\n## Next\nOther."
            )
        };
        fx.write("docs/guide.md", &doc("Closing prose."));
        let (status, _) = fx.verify_after(markdown_section("docs/guide.md", "## Usage"), |fx| {
            fx.write("docs/guide.md", &doc("Edited prose."));
        });
        assert_eq!(
            status,
            Some(AnchorStatus::Drifted),
            "prose after a fenced `## Example` ({fence}) belongs to the section"
        );
    }
}

#[test]
fn markdown_section_heading_inside_fence_is_not_a_section() {
    let fx = Fixture::new();
    fx.write(
        "docs/fenced.md",
        "# Doc\n```\n## Example\nfenced\n```\n## Example\nReal body.",
    );
    let (status, _) = fx.verify_after(markdown_section("docs/fenced.md", "## Example"), |fx| {
        fx.write(
            "docs/fenced.md",
            "# Doc\n```\n## Example\nfenced edit\n```\n## Example\nReal body.",
        );
    });
    assert_eq!(
        status,
        Some(AnchorStatus::Current),
        "the fenced heading must not be matched; the real section is unchanged"
    );
}
