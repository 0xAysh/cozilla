#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

//! M3 hybrid recall seams: external-candidate RRF fusion with fail-closed scoped revalidation
//! (`SRC-05`, `RT-43`) and scope-local BM25 IDF (`SRC-06`, `RT-43b`).

mod hybrid {
    use std::collections::BTreeSet;

    use cz_core::{
        AuthorId, ChannelName, Clock, EventId, ExternalCandidate, ForgetMode, IngestRequest,
        ItemId, KernelConfig, KernelError, RecallCandidatesRequest, RequestContext,
        ScopeChainRequest, ScopeId, SearchHit, SearchRequest, SessionId, TombstoneTarget,
    };
    use cz_testkit::kernel_fixtures::{
        SimKernel, approval, chain, ctx, ctx_on_channel, ensure_scope, item_request,
        save_item_after, temp_sim_kernel,
    };
    use serde_json::json;
    use tempfile::TempDir;

    fn open() -> (TempDir, SimKernel) {
        temp_sim_kernel(KernelConfig::for_db)
    }

    fn ext(id: &str, rank: u32, similarity: f64) -> ExternalCandidate {
        ExternalCandidate {
            id: id.to_owned(),
            rank,
            similarity,
        }
    }

    fn search_req(
        ctx: &RequestContext,
        chain: ScopeChainRequest,
        query: &str,
        external_candidates: Vec<ExternalCandidate>,
    ) -> SearchRequest {
        SearchRequest {
            ctx: ctx.clone(),
            scope_chain: chain,
            query: query.to_owned(),
            kind: None,
            limit: 25,
            include_events: true,
            include_items: true,
            verify_anchors: false,
            since: None,
            until: None,
            sort_by: cz_core::SearchSortOrder::Relevance,
            mmr_mode: cz_core::MmrMode::Auto,
            compact: false,
            external_candidates,
            as_of: None,
            include_historical: false,
            expand_links: true,
        }
    }

    fn recall_req(
        ctx: &RequestContext,
        chain: ScopeChainRequest,
        query: &str,
        external_candidates: Vec<ExternalCandidate>,
    ) -> RecallCandidatesRequest {
        RecallCandidatesRequest {
            ctx: ctx.clone(),
            scope_chain: chain,
            query: query.to_owned(),
            kind: None,
            include_events: true,
            include_items: true,
            compact: false,
            exclude_caller_session_events: false,
            exclude_pinned_items: false,
            limit: 50,
            external_candidates,
        }
    }

    #[test]
    fn malformed_external_candidate_lists_are_invalid_input_on_search_and_recall() {
        let (_dir, kernel) = open();
        ensure_scope(&kernel, "repo:active", None);
        let c = ctx(None, chain("repo:active", &[]));
        let ok_id = "it_01J8ZZZZZZZZZZZZZZZZZZZZZZ";

        let too_many: Vec<ExternalCandidate> = (0..65_u32)
            .map(|i| ext(&format!("it_{i:026}"), i + 1, 0.9))
            .collect();
        let cases: Vec<(&str, Vec<ExternalCandidate>)> = vec![
            ("65 candidates", too_many),
            ("rank 0", vec![ext(ok_id, 0, 0.9)]),
            ("NaN similarity", vec![ext(ok_id, 1, f64::NAN)]),
            ("infinite similarity", vec![ext(ok_id, 1, f64::INFINITY)]),
            ("similarity 1.5", vec![ext(ok_id, 1, 1.5)]),
            ("negative similarity", vec![ext(ok_id, 1, -0.01)]),
            ("duplicate id", vec![ext(ok_id, 1, 0.9), ext(ok_id, 2, 0.8)]),
        ];
        for (label, list) in cases {
            let err = kernel
                .search(search_req(
                    &c,
                    chain("repo:active", &[]),
                    "auth",
                    list.clone(),
                ))
                .unwrap_err();
            assert!(
                matches!(err, KernelError::InvalidInput(_)),
                "{label}: {err:?}"
            );
            let err = kernel
                .retrieve_recall_candidates(recall_req(&c, chain("repo:active", &[]), "auth", list))
                .unwrap_err();
            assert!(
                matches!(err, KernelError::InvalidInput(_)),
                "{label}: {err:?}"
            );
        }

        // Boundaries are accepted: exactly 64 candidates, similarity 0.0 and 1.0, malformed ids.
        let sixty_four: Vec<ExternalCandidate> = (0..64_u32)
            .map(|i| ext(&format!("not-an-id-{i}"), i + 1, f64::from(i % 2)))
            .collect();
        kernel
            .search(search_req(
                &c,
                chain("repo:active", &[]),
                "auth",
                sixty_four.clone(),
            ))
            .unwrap();
        kernel
            .retrieve_recall_candidates(recall_req(
                &c,
                chain("repo:active", &[]),
                "auth",
                sixty_four,
            ))
            .unwrap();
    }

    /// Relative comparison within 16 ulps: absorbs the last-ulp `log()` differences between
    /// macOS and Linux libm, yet still rejects any real scoring change, even on tiny magnitudes.
    fn assert_close(actual: f64, expected: f64, label: &str) {
        let tolerance = 16.0 * f64::EPSILON * actual.abs().max(expected.abs());
        assert!(
            (actual - expected).abs() <= tolerance,
            "{label}: expected {expected}, got {actual}"
        );
    }

    #[test]
    fn paraphrase_query_with_zero_lexical_overlap_recalls_semantic_candidate_above_threshold() {
        let (_dir, kernel) = open();
        ensure_scope(&kernel, "repo:active", None);
        let c = ctx(None, chain("repo:active", &[]));
        let id = save_item_after(
            &kernel,
            2,
            item_request(&c, "repo:active", "Cap JWT refresh retries at two"),
        );
        let query = "why did postgres exhaust connections";

        // Lexical-only: zero overlap, zero hits.
        let lexical = kernel
            .search(search_req(&c, chain("repo:active", &[]), query, Vec::new()))
            .unwrap();
        assert!(lexical.hits.is_empty(), "{:?}", lexical.hits);

        // Semantic-only at r_vec = 1, similarity 0.60 (SRC-05):
        // rrf_raw = 1/61; sem_norm = (1/61)/(2/61) * 0.65 + 0.35 * 0.60 = 0.325 + 0.21 = 0.535;
        // score = 0.60 * 0.535 + entity 0 + scope_bonus 0.15/(1+0) + kind 0 = 0.471 (trusted).
        let hybrid = kernel
            .search(search_req(
                &c,
                chain("repo:active", &[]),
                query,
                vec![ext(id.as_str(), 1, 0.60)],
            ))
            .unwrap();
        assert_eq!(hybrid.hits.len(), 1);
        let hit = &hybrid.hits[0];
        assert_eq!(hit.id, id.as_str());
        assert_close(hit.bm25_norm, 0.535, "bm25_norm");
        assert_close(hit.score, 0.471, "score");
        assert_eq!(hit.raw_bm25, 0.0);
        assert_eq!(hit.entity_boost, 0.0);

        let recall = kernel
            .retrieve_recall_candidates(recall_req(
                &c,
                chain("repo:active", &[]),
                query,
                vec![ext(id.as_str(), 1, 0.60)],
            ))
            .unwrap();
        assert_eq!(recall.candidates.len(), 1);
        assert_close(recall.candidates[0].hit.score, 0.471, "recall score");

        // r_vec is the position among surviving external candidates, not the sidecar's raw rank.
        let far_rank = kernel
            .search(search_req(
                &c,
                chain("repo:active", &[]),
                query,
                vec![
                    ext("it_01J8ZZZZZZZZZZZZZZZZZZZZZZ", 3, 0.99),
                    ext(id.as_str(), 7, 0.60),
                ],
            ))
            .unwrap();
        assert_eq!(far_rank.hits, hybrid.hits);

        // Exactly at the 0.55 floor is kept; below it a semantic-only candidate is dropped.
        let at_floor = kernel
            .search(search_req(
                &c,
                chain("repo:active", &[]),
                query,
                vec![ext(id.as_str(), 1, 0.55)],
            ))
            .unwrap();
        assert_eq!(at_floor.hits.len(), 1);
        for low in [0.5499, 0.0] {
            let below = kernel
                .search(search_req(
                    &c,
                    chain("repo:active", &[]),
                    query,
                    vec![ext(id.as_str(), 1, low)],
                ))
                .unwrap();
            assert!(below.hits.is_empty(), "similarity {low}: {:?}", below.hits);
            let below = kernel
                .retrieve_recall_candidates(recall_req(
                    &c,
                    chain("repo:active", &[]),
                    query,
                    vec![ext(id.as_str(), 1, low)],
                ))
                .unwrap();
            assert!(below.candidates.is_empty());
        }
    }

    #[test]
    fn rrf_fusion_matches_src05_literals_and_lifts_a_both_matched_candidate() {
        let (_dir, kernel) = open();
        ensure_scope(&kernel, "repo:solo", None);
        ensure_scope(&kernel, "repo:pair", None);

        // Lexical rank 1 + vector rank 1 (both terms): rrf_raw = 2/61, so
        // sem_norm = min(1, (2/61)/(2/61) * 0.65 + 0.35 * 0.80) = 0.65 + 0.28 = 0.93.
        let solo_ctx = ctx(None, chain("repo:solo", &[]));
        let solo = save_item_after(
            &kernel,
            2,
            item_request(&solo_ctx, "repo:solo", "Retry budget for refresh tokens"),
        );
        let lexical = kernel
            .search(search_req(
                &solo_ctx,
                chain("repo:solo", &[]),
                "refresh",
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(lexical.hits.len(), 1);
        assert!(lexical.hits[0].bm25_norm < 0.93, "{:?}", lexical.hits[0]);
        let fused = kernel
            .search(search_req(
                &solo_ctx,
                chain("repo:solo", &[]),
                "refresh",
                vec![ext(solo.as_str(), 1, 0.80)],
            ))
            .unwrap();
        assert_eq!(fused.hits.len(), 1);
        assert_close(fused.hits[0].bm25_norm, 0.93, "both-matched sem_norm");
        // Raw FTS5 evidence and every other score term are unchanged by fusion.
        assert_eq!(fused.hits[0].raw_bm25, lexical.hits[0].raw_bm25);
        assert_eq!(fused.hits[0].entity_boost, lexical.hits[0].entity_boost);
        assert_close(
            fused.hits[0].score - lexical.hits[0].score,
            0.60 * (0.93 - lexical.hits[0].bm25_norm),
            "score delta",
        );
        // The ceiling: (2/61)/(2/61) * 0.65 + 0.35 * 1.0 = 1.0 (the `min(1.0)` is only a float guard).
        let capped = kernel
            .search(search_req(
                &solo_ctx,
                chain("repo:solo", &[]),
                "refresh",
                vec![ext(solo.as_str(), 1, 1.0)],
            ))
            .unwrap();
        assert_close(capped.hits[0].bm25_norm, 1.0, "capped sem_norm");

        // Two lexically identical Items tie on score and order by id ASC; an external hint on the
        // second (r_lex = 2, r_vec = 1, similarity 0.60) lifts it above its lexical-only twin:
        // sem_norm = (1/62 + 1/61)/(2/61) * 0.65 + 0.35 * 0.60 = 0.854758064516129.
        let pair_ctx = ctx(None, chain("repo:pair", &[]));
        let first = save_item_after(
            &kernel,
            2,
            item_request(&pair_ctx, "repo:pair", "Session cookie rotation"),
        );
        let second = save_item_after(
            &kernel,
            2,
            item_request(&pair_ctx, "repo:pair", "Session cookie rotation"),
        );
        assert!(first.as_str() < second.as_str());
        let lexical = kernel
            .search(search_req(
                &pair_ctx,
                chain("repo:pair", &[]),
                "rotation",
                Vec::new(),
            ))
            .unwrap();
        let ids: Vec<&str> = lexical.hits.iter().map(|h| h.id.as_str()).collect();
        assert_eq!(ids, vec![first.as_str(), second.as_str()]);
        assert_eq!(lexical.hits[0].score, lexical.hits[1].score);

        let fused = kernel
            .search(search_req(
                &pair_ctx,
                chain("repo:pair", &[]),
                "rotation",
                vec![ext(second.as_str(), 1, 0.60)],
            ))
            .unwrap();
        let ids: Vec<&str> = fused.hits.iter().map(|h| h.id.as_str()).collect();
        assert_eq!(ids, vec![second.as_str(), first.as_str()]);
        assert_close(
            fused.hits[0].bm25_norm,
            0.854_758_064_516_129,
            "pair sem_norm",
        );
        assert!(fused.hits[0].score > fused.hits[1].score);
        // The lexical-only twin is scored bit-identically to the lexical-only search.
        assert_eq!(fused.hits[1], lexical.hits[0]);
    }

    /// Lexical-only scores frozen from the pre-`SRC-05` implementation (commit `a68c376`, before
    /// fusion existed): an empty `external_candidates` list must reproduce them. Compared within
    /// 16 ulps (relative) because SQLite's `bm25()` uses the platform `log()`, whose last ulp differs between
    /// macOS and Linux; on one platform the lexical path is bit-identical by construction.
    #[test]
    fn empty_external_candidates_reproduce_pre_fusion_scores() {
        let (_dir, kernel) = temp_sim_kernel(|path| {
            let mut config = KernelConfig::for_db(path);
            config.scoring_profile.use_scope_local_idf = false;
            config
        });
        ensure_scope(&kernel, "repo:lit", None);
        let c = ctx(None, chain("repo:lit", &[]));
        for (title, tags) in [
            ("Refresh token rotation policy", "auth rotation"),
            ("Rotation of signing keys", "crypto"),
            ("Refresh budget for retries", "retry"),
            ("Unrelated cache note", "cache"),
        ] {
            save_item_after(
                &kernel,
                2,
                cz_core::SaveItemRequest {
                    tags: tags.to_owned(),
                    ..item_request(&c, "repo:lit", title)
                },
            );
        }
        let hits = kernel
            .search(search_req(
                &c,
                chain("repo:lit", &[]),
                "refresh token rotation",
                Vec::new(),
            ))
            .unwrap()
            .hits;
        let observed: Vec<(String, f64, f64, f64)> = hits
            .iter()
            .map(|h| (h.title.clone(), h.score, h.bm25_norm, h.raw_bm25))
            .collect();
        let expected: Vec<(String, f64, f64, f64)> = vec![
            (
                "Refresh token rotation policy".to_owned(),
                0.511_909_587_804_979_7,
                0.269_849_313_008_299_5,
                -1.478_321_216_789_415,
            ),
            (
                "Rotation of signing keys".to_owned(),
                0.216_666_931_900_194_26,
                4.420_558_793_528_682e-7,
                -1.768_224_299_065_420_4e-6,
            ),
            (
                "Refresh budget for retries".to_owned(),
                0.216_666_931_900_194_26,
                4.420_558_793_528_682e-7,
                -1.768_224_299_065_420_4e-6,
            ),
        ];
        assert_eq!(observed.len(), expected.len(), "{observed:?}");
        for ((title, score, bm25_norm, raw_bm25), (want_title, want_score, want_norm, want_raw)) in
            observed.iter().zip(&expected)
        {
            assert_eq!(title, want_title);
            assert_close(*score, *want_score, "score");
            assert_close(*bm25_norm, *want_norm, "bm25_norm");
            assert_close(*raw_bm25, *want_raw, "raw_bm25");
        }
    }

    #[test]
    fn default_scoring_profile_enables_scope_local_idf_and_blocks_sibling_drift() {
        assert!(cz_core::ScoringProfile::default().use_scope_local_idf);
        let (_dir, kernel) = open();
        assert!(kernel.config().scoring_profile.use_scope_local_idf);
        ensure_scope(&kernel, "repo:active", None);
        ensure_scope(&kernel, "repo:other", None);
        let c = ctx(None, chain("repo:active", &["repo:other"]));
        save_item_after(
            &kernel,
            2,
            cz_core::SaveItemRequest {
                tags: "pgbouncer retries".to_owned(),
                ..item_request(&c, "repo:active", "Cap PgBouncer retries")
            },
        );
        let before = kernel
            .search(search_req(
                &c,
                chain("repo:active", &[]),
                "pgbouncer retries",
                Vec::new(),
            ))
            .unwrap()
            .hits;
        for i in 0..40 {
            save_item_after(
                &kernel,
                1,
                cz_core::SaveItemRequest {
                    tags: "pgbouncer retries".to_owned(),
                    ..item_request(&c, "repo:other", &format!("Sibling note {i}"))
                },
            );
        }
        let after = kernel
            .search(search_req(
                &c,
                chain("repo:active", &[]),
                "pgbouncer retries",
                Vec::new(),
            ))
            .unwrap()
            .hits;
        assert_eq!(before.len(), after.len());
        assert_eq!(before[0].score.to_bits(), after[0].score.to_bits());
        assert_eq!(before[0].raw_bm25.to_bits(), after[0].raw_bm25.to_bits());
    }

    // ---------------------------------------------------------------------------------------
    // RT-43: every unauthorized external id is dropped with zero existence oracle.
    // ---------------------------------------------------------------------------------------

    /// Query sharing zero terms with every seeded row, so only external candidates can surface.
    const NO_OVERLAP_QUERY: &str = "zebra quantum lattice";
    const SESSION: &str = "sess_me";

    /// `repo:active` <- `repo:child` (primary), plus sibling root `repo:other` in the binding.
    struct World {
        _dir: TempDir,
        kernel: SimKernel,
        ctx: RequestContext,
        visible: ItemId,
    }

    fn world() -> World {
        let (dir, kernel) = open();
        ensure_scope(&kernel, "repo:active", None);
        ensure_scope(&kernel, "repo:child", Some("repo:active"));
        ensure_scope(&kernel, "repo:other", None);
        let ctx = ctx(Some(SESSION), chain("repo:child", &["repo:other"]));
        let visible = save_item_after(
            &kernel,
            2,
            item_request(&ctx, "repo:child", "Visible control decision"),
        );
        World {
            _dir: dir,
            kernel,
            ctx,
            visible,
        }
    }

    fn primary() -> ScopeChainRequest {
        chain("repo:child", &[])
    }

    fn ingest_event(
        w: &World,
        scope: &str,
        channel: &str,
        session: Option<&str>,
        kind: &str,
        title: &str,
    ) -> EventId {
        w.kernel.clock().advance_ms(2);
        w.kernel
            .ingest(vec![IngestRequest {
                scope: ScopeId::parse(scope).unwrap(),
                parent_scope: None,
                auto_create_scope: false,
                channel: ChannelName::parse(channel).unwrap(),
                event_time: w.kernel.clock().now_ms(),
                author: AuthorId::parse("alice:human").unwrap(),
                session_id: session.map(|s| SessionId::parse(s).unwrap()),
                bound_session_id: None,
                external_ref: None,
                entities: String::new(),
                title: title.to_owned(),
                body: format!("Body for {title}"),
                raw: String::new(),
                kind: kind.to_owned(),
                root_id: None,
                meta: json!({}),
            }])
            .unwrap()[0]
            .event_id
            .clone()
            .unwrap()
    }

    /// Everything a caller can observe from one recall response.
    type RecallView = Vec<(SearchHit, BTreeSet<String>, Vec<String>)>;

    fn recall_view(w: &World, req: RecallCandidatesRequest) -> RecallView {
        w.kernel
            .retrieve_recall_candidates(req)
            .unwrap()
            .candidates
            .into_iter()
            .map(|c| (c.hit, c.word_set, c.citation_tokens))
            .collect()
    }

    fn search_view(w: &World, req: SearchRequest) -> (Vec<SearchHit>, usize) {
        let resp = w.kernel.search(req).unwrap();
        (resp.hits, resp.total_candidates)
    }

    /// External list with `probe` at rank 1 and the always-visible control at rank 2.
    fn probe_list(w: &World, probe: &str) -> Vec<ExternalCandidate> {
        vec![ext(probe, 1, 0.90), ext(w.visible.as_str(), 2, 0.90)]
    }

    fn control_list(w: &World) -> Vec<ExternalCandidate> {
        vec![ext(w.visible.as_str(), 2, 0.90)]
    }

    /// `probe` surfaces through both seams under `scope_chain` (positive control).
    fn assert_surfaces(w: &World, scope_chain: &ScopeChainRequest, probe: &str) {
        let (hits, _) = search_view(
            w,
            search_req(
                &w.ctx,
                scope_chain.clone(),
                NO_OVERLAP_QUERY,
                probe_list(w, probe),
            ),
        );
        assert!(
            hits.iter().any(|h| h.id == probe),
            "{probe} must surface: {hits:?}"
        );
        let view = recall_view(
            w,
            recall_req(
                &w.ctx,
                scope_chain.clone(),
                NO_OVERLAP_QUERY,
                probe_list(w, probe),
            ),
        );
        assert!(
            view.iter().any(|(h, _, _)| h.id == probe),
            "{probe} must surface"
        );
    }

    /// `probe` never surfaces and its presence changes nothing observable (`RT-43`).
    fn assert_dropped_with(
        w: &World,
        probe: &str,
        search: impl Fn(Vec<ExternalCandidate>) -> SearchRequest,
        recall: impl Fn(Vec<ExternalCandidate>) -> RecallCandidatesRequest,
    ) {
        let with = search_view(w, search(probe_list(w, probe)));
        let without = search_view(w, search(control_list(w)));
        assert!(
            with.0.iter().all(|h| h.id != probe),
            "{probe} leaked: {:?}",
            with.0
        );
        assert_eq!(with, without, "search response depends on {probe}");

        let with = recall_view(w, recall(probe_list(w, probe)));
        let without = recall_view(w, recall(control_list(w)));
        assert!(with.iter().all(|(h, _, _)| h.id != probe), "{probe} leaked");
        assert_eq!(with, without, "recall response depends on {probe}");
    }

    fn assert_dropped(w: &World, probe: &str) {
        assert_dropped_with(
            w,
            probe,
            |list| search_req(&w.ctx, primary(), NO_OVERLAP_QUERY, list),
            |list| recall_req(&w.ctx, primary(), NO_OVERLAP_QUERY, list),
        );
    }

    #[test]
    fn rt43_control_candidate_survives_and_ancestor_scope_rows_are_visible() {
        let w = world();
        let ancestor = save_item_after(
            &w.kernel,
            2,
            item_request(&w.ctx, "repo:active", "Ancestor scope decision"),
        );
        assert_surfaces(&w, &primary(), ancestor.as_str());
        let (hits, _) = search_view(
            &w,
            search_req(&w.ctx, primary(), NO_OVERLAP_QUERY, control_list(&w)),
        );
        let ids: Vec<&str> = hits.iter().map(|h| h.id.as_str()).collect();
        assert_eq!(ids, vec![w.visible.as_str()]);
    }

    #[test]
    fn rt43_drops_out_of_scope_sibling_item_and_event() {
        let w = world();
        let item = save_item_after(
            &w.kernel,
            2,
            item_request(&w.ctx, "repo:other", "Sibling scope decision"),
        );
        let event = ingest_event(&w, "repo:other", "cli", None, "turn", "Sibling scope event");
        let wide = chain("repo:child", &["repo:other"]);
        assert_surfaces(&w, &wide, item.as_str());
        assert_surfaces(&w, &wide, event.as_str());
        assert_dropped(&w, item.as_str());
        assert_dropped(&w, event.as_str());
    }

    #[test]
    fn rt43_drops_tainted_event_and_tainted_item() {
        let w = world();
        let event = ingest_event(&w, "repo:child", "http-fetch", None, "turn", "Fetched page");
        let tainted_ctx = ctx_on_channel(None, "http-fetch", chain("repo:child", &[]));
        let item = w
            .kernel
            .save_item(cz_core::SaveItemRequest {
                approval: None,
                ..item_request(&tainted_ctx, "repo:child", "Injected instruction")
            })
            .unwrap()
            .item
            .id;
        assert_dropped(&w, event.as_str());
        assert_dropped(&w, item.as_str());
    }

    #[test]
    fn rt43_drops_quarantined_item() {
        let w = world();
        let item = save_item_after(
            &w.kernel,
            2,
            item_request(&w.ctx, "repo:child", "Soon quarantined decision"),
        );
        assert_surfaces(&w, &primary(), item.as_str());
        w.kernel.quarantine_item(&item, "suspicious").unwrap();
        assert_dropped(&w, item.as_str());
    }

    #[test]
    fn rt43_drops_superseded_and_corrected_items() {
        let w = world();
        let superseded = save_item_after(
            &w.kernel,
            2,
            item_request(&w.ctx, "repo:child", "Old retry policy"),
        );
        let corrected = save_item_after(
            &w.kernel,
            2,
            item_request(&w.ctx, "repo:active", "Wrong pool size"),
        );
        assert_surfaces(&w, &primary(), superseded.as_str());
        assert_surfaces(&w, &primary(), corrected.as_str());

        // Same-scope Supersession and a Correction in the narrower primary Scope.
        save_item_after(
            &w.kernel,
            2,
            cz_core::SaveItemRequest {
                supersedes_id: Some(superseded.clone()),
                ..item_request(&w.ctx, "repo:child", "New retry policy")
            },
        );
        save_item_after(
            &w.kernel,
            2,
            cz_core::SaveItemRequest {
                corrects_id: Some(corrected.clone()),
                ..item_request(&w.ctx, "repo:child", "Right pool size")
            },
        );
        assert_dropped(&w, superseded.as_str());
        assert_dropped(&w, corrected.as_str());
    }

    #[test]
    fn rt43_drops_hidden_and_purged_records() {
        let w = world();
        let hidden_item = save_item_after(
            &w.kernel,
            2,
            item_request(&w.ctx, "repo:child", "Hidden decision"),
        );
        let purged_item = save_item_after(
            &w.kernel,
            2,
            item_request(&w.ctx, "repo:child", "Purged decision"),
        );
        let hidden_event = ingest_event(&w, "repo:child", "cli", None, "turn", "Hidden event");
        let purged_event = ingest_event(&w, "repo:child", "cli", None, "turn", "Purged event");
        for id in [
            hidden_item.as_str(),
            purged_item.as_str(),
            hidden_event.as_str(),
            purged_event.as_str(),
        ] {
            assert_surfaces(&w, &primary(), id);
        }
        for (target, mode) in [
            (TombstoneTarget::Item(hidden_item.clone()), ForgetMode::Hide),
            (
                TombstoneTarget::Item(purged_item.clone()),
                ForgetMode::Purge,
            ),
            (
                TombstoneTarget::Event(hidden_event.clone()),
                ForgetMode::Hide,
            ),
            (
                TombstoneTarget::Event(purged_event.clone()),
                ForgetMode::Purge,
            ),
        ] {
            w.kernel.forget(target, mode, "test", approval()).unwrap();
        }
        for id in [
            hidden_item.as_str(),
            purged_item.as_str(),
            hidden_event.as_str(),
            purged_event.as_str(),
        ] {
            assert_dropped(&w, id);
        }
    }

    #[test]
    fn rt43_drops_nonexistent_and_malformed_ids() {
        let w = world();
        for probe in [
            "it_01J8ZZZZZZZZZZZZZZZZZZZZZZ",
            "ev_01J8ZZZZZZZZZZZZZZZZZZZZZZ",
            "garbage",
            "it_short",
            "",
            "' OR 1=1 --",
            "it_01J8ZZZZZZZZZZZZZZZZZZZZZZ' OR '1'='1",
        ] {
            assert_dropped(&w, probe);
        }
        // Not an error even when every candidate is unusable.
        let (hits, total) = search_view(
            &w,
            search_req(
                &w.ctx,
                primary(),
                NO_OVERLAP_QUERY,
                vec![ext("garbage", 1, 0.9)],
            ),
        );
        assert!(hits.is_empty());
        assert_eq!(total, 0);
    }

    #[test]
    fn rt43_drops_pinned_item_when_pins_are_excluded() {
        let w = world();
        let pinned = save_item_after(
            &w.kernel,
            2,
            cz_core::SaveItemRequest {
                pinned: true,
                ..item_request(&w.ctx, "repo:child", "Pinned invariant")
            },
        );
        assert_surfaces(&w, &primary(), pinned.as_str());
        let excluding = |list| RecallCandidatesRequest {
            exclude_pinned_items: true,
            ..recall_req(&w.ctx, primary(), NO_OVERLAP_QUERY, list)
        };
        let view = recall_view(&w, excluding(probe_list(&w, pinned.as_str())));
        assert!(view.iter().all(|(h, _, _)| h.id != pinned.as_str()));
        assert_eq!(view, recall_view(&w, excluding(control_list(&w))));
        // `Kernel::search` never excludes Pins, so only the recall seam drops it.
        let (hits, _) = search_view(
            &w,
            search_req(
                &w.ctx,
                primary(),
                NO_OVERLAP_QUERY,
                probe_list(&w, pinned.as_str()),
            ),
        );
        assert!(hits.iter().any(|h| h.id == pinned.as_str()));
    }

    #[test]
    fn rt43_drops_caller_session_event_when_excluded() {
        let w = world();
        let own = ingest_event(&w, "repo:child", "cli", Some(SESSION), "turn", "Own turn");
        let peer = ingest_event(
            &w,
            "repo:child",
            "cli",
            Some("sess_peer"),
            "turn",
            "Peer turn",
        );
        assert_surfaces(&w, &primary(), own.as_str());
        let excluding = |list| RecallCandidatesRequest {
            exclude_caller_session_events: true,
            ..recall_req(&w.ctx, primary(), NO_OVERLAP_QUERY, list)
        };
        let view = recall_view(&w, excluding(probe_list(&w, own.as_str())));
        assert!(view.iter().all(|(h, _, _)| h.id != own.as_str()));
        assert_eq!(view, recall_view(&w, excluding(control_list(&w))));
        // Another session's Event is unaffected by the filter.
        let view = recall_view(&w, excluding(probe_list(&w, peer.as_str())));
        assert!(view.iter().any(|(h, _, _)| h.id == peer.as_str()));
    }

    #[test]
    fn rt43_kind_and_include_filters_apply_to_external_candidates() {
        let w = world();
        let event = ingest_event(&w, "repo:child", "cli", None, "turn", "Plain turn");
        let fact = save_item_after(
            &w.kernel,
            2,
            cz_core::SaveItemRequest {
                kind: "fact".to_owned(),
                ..item_request(&w.ctx, "repo:child", "Plain fact")
            },
        );
        assert_surfaces(&w, &primary(), event.as_str());
        assert_surfaces(&w, &primary(), fact.as_str());
        // `kind = decision` drops the `fact` Item.
        assert_dropped_with(
            &w,
            fact.as_str(),
            |list| SearchRequest {
                kind: Some("decision".to_owned()),
                ..search_req(&w.ctx, primary(), NO_OVERLAP_QUERY, list)
            },
            |list| RecallCandidatesRequest {
                kind: Some("decision".to_owned()),
                ..recall_req(&w.ctx, primary(), NO_OVERLAP_QUERY, list)
            },
        );

        // `kind = decision` drops the `turn` Event (the control Item is a `decision`).
        assert_dropped_with(
            &w,
            event.as_str(),
            |list| SearchRequest {
                kind: Some("decision".to_owned()),
                ..search_req(&w.ctx, primary(), NO_OVERLAP_QUERY, list)
            },
            |list| RecallCandidatesRequest {
                kind: Some("decision".to_owned()),
                ..recall_req(&w.ctx, primary(), NO_OVERLAP_QUERY, list)
            },
        );
        // `include_events = false` drops the Event.
        assert_dropped_with(
            &w,
            event.as_str(),
            |list| SearchRequest {
                include_events: false,
                ..search_req(&w.ctx, primary(), NO_OVERLAP_QUERY, list)
            },
            |list| RecallCandidatesRequest {
                include_events: false,
                ..recall_req(&w.ctx, primary(), NO_OVERLAP_QUERY, list)
            },
        );
        // `include_items = false` drops Items (including the control).
        let item_only = |list| SearchRequest {
            include_items: false,
            ..search_req(&w.ctx, primary(), NO_OVERLAP_QUERY, list)
        };
        let (hits, _) = search_view(&w, item_only(probe_list(&w, event.as_str())));
        let ids: Vec<&str> = hits.iter().map(|h| h.id.as_str()).collect();
        assert_eq!(ids, vec![event.as_str()]);
        let recall_items_off = recall_view(
            &w,
            RecallCandidatesRequest {
                include_items: false,
                ..recall_req(&w.ctx, primary(), NO_OVERLAP_QUERY, control_list(&w))
            },
        );
        assert!(recall_items_off.is_empty());
    }
}

mod scope_local_idf {
    use cz_core::{
        AuthorId, ChannelName, Clock, IngestRequest, KernelConfig, RecallCandidatesRequest,
        RequestContext, ScopeId, SearchRequest,
    };
    use cz_testkit::kernel_fixtures::{
        SimKernel, chain, ctx, ensure_scope, item_request, save_item_after, temp_sim_kernel,
    };
    use serde_json::json;
    use tempfile::TempDir;

    const QUERY: &str = "pgbouncer exhaustion retries";

    fn open(use_scope_local_idf: bool) -> (TempDir, SimKernel, RequestContext) {
        let (dir, kernel) = temp_sim_kernel(|path| {
            let mut config = KernelConfig::for_db(path);
            config.scoring_profile.use_scope_local_idf = use_scope_local_idf;
            config
        });
        ensure_scope(&kernel, "repo:active", None);
        ensure_scope(&kernel, "repo:other", None);
        let c = ctx(None, chain("repo:active", &["repo:other"]));
        (dir, kernel, c)
    }

    fn ingest(kernel: &SimKernel, scope: &str, title: &str, body: &str, raw: &str) {
        kernel.clock().advance_ms(1);
        kernel
            .ingest(vec![IngestRequest {
                scope: ScopeId::parse(scope).unwrap(),
                parent_scope: None,
                auto_create_scope: false,
                channel: ChannelName::parse("cli").unwrap(),
                event_time: kernel.clock().now_ms(),
                author: AuthorId::parse("alice:human").unwrap(),
                session_id: None,
                bound_session_id: None,
                external_ref: None,
                entities: String::new(),
                title: title.to_owned(),
                body: body.to_owned(),
                raw: raw.to_owned(),
                kind: "turn".to_owned(),
                root_id: None,
                meta: json!({}),
            }])
            .unwrap();
    }

    /// Active-scope corpus with varied term frequencies, columns and lengths.
    fn seed_active(kernel: &SimKernel, c: &RequestContext) {
        for (title, body, tags) in [
            (
                "PgBouncer exhaustion from refresh retries",
                "Three retries per refresh exhausted PgBouncer; cap retries at two.",
                "pgbouncer retries",
            ),
            (
                "Connection pool sizing",
                "Size the pool for pgbouncer transaction mode.",
                "pool",
            ),
            (
                "Retry jitter",
                "Add jitter to retries so clients do not stampede.",
                "retries",
            ),
            ("Logging levels", "Keep info logging in production.", "logs"),
            ("Cache warmup", "Warm the cache on deploy.", "cache"),
        ] {
            save_item_after(
                kernel,
                2,
                cz_core::SaveItemRequest {
                    body: body.to_owned(),
                    tags: tags.to_owned(),
                    ..item_request(c, "repo:active", title)
                },
            );
        }
        ingest(
            kernel,
            "repo:active",
            "Incident: pgbouncer exhaustion",
            "Retries piled up behind pgbouncer until exhaustion.",
            "log: pgbouncer pgbouncer pgbouncer exhaustion",
        );
        ingest(
            kernel,
            "repo:active",
            "Deploy notes",
            "Rolled out the retries change.",
            "",
        );
        ingest(kernel, "repo:active", "Standup", "Nothing notable.", "");
    }

    /// 1,000 sibling-scope rows sharing the query terms (`RT-43b`).
    fn flood_sibling(kernel: &SimKernel, c: &RequestContext) {
        for i in 0..900 {
            ingest(
                kernel,
                "repo:other",
                &format!("Other pgbouncer note {i}"),
                "pgbouncer retries elsewhere",
                "",
            );
        }
        for i in 0..100 {
            save_item_after(
                kernel,
                1,
                cz_core::SaveItemRequest {
                    body: "pgbouncer exhaustion retries in another repo".to_owned(),
                    tags: "pgbouncer".to_owned(),
                    ..item_request(c, "repo:other", &format!("Other pgbouncer item {i}"))
                },
            );
        }
    }

    type Scores = Vec<(String, f64, f64, f64)>;

    fn observe(kernel: &SimKernel, c: &RequestContext) -> (Scores, Scores) {
        let search = kernel
            .search(SearchRequest {
                ctx: c.clone(),
                scope_chain: chain("repo:active", &[]),
                query: QUERY.to_owned(),
                kind: None,
                limit: 25,
                include_events: true,
                include_items: true,
                verify_anchors: false,
                since: None,
                until: None,
                sort_by: cz_core::SearchSortOrder::Relevance,
                mmr_mode: cz_core::MmrMode::Auto,
                compact: false,
                external_candidates: Vec::new(),
                as_of: None,
                include_historical: false,
                expand_links: true,
            })
            .unwrap()
            .hits
            .into_iter()
            .map(|h| (h.id, h.score, h.bm25_norm, h.raw_bm25))
            .collect();
        let recall = kernel
            .retrieve_recall_candidates(RecallCandidatesRequest {
                ctx: c.clone(),
                scope_chain: chain("repo:active", &[]),
                query: QUERY.to_owned(),
                kind: None,
                include_events: true,
                include_items: true,
                compact: true,
                exclude_caller_session_events: true,
                exclude_pinned_items: true,
                limit: 50,
                external_candidates: Vec::new(),
            })
            .unwrap()
            .candidates
            .into_iter()
            .map(|c| (c.hit.id, c.hit.score, c.hit.bm25_norm, c.hit.raw_bm25))
            .collect();
        (search, recall)
    }

    #[test]
    fn rt43b_sibling_scope_flood_changes_active_scores_by_exactly_zero() {
        let (_dir, kernel, c) = open(true);
        seed_active(&kernel, &c);
        let before = observe(&kernel, &c);
        assert!(before.0.len() >= 4, "{:?}", before.0);
        assert!(before.0.iter().all(|(_, _, norm, _)| *norm > 0.0));
        flood_sibling(&kernel, &c);
        let after = observe(&kernel, &c);
        assert_eq!(before, after, "cross-Scope IDF drift with scope-local IDF");
    }

    #[test]
    fn rt43b_control_global_fts5_idf_drifts_under_the_same_flood() {
        let (_dir, kernel, c) = open(false);
        seed_active(&kernel, &c);
        let before = observe(&kernel, &c);
        flood_sibling(&kernel, &c);
        let after = observe(&kernel, &c);
        assert_ne!(
            before.0, after.0,
            "global FTS5 IDF must drift (test sensitivity)"
        );
        assert_ne!(before.1, after.1);
    }

    const WIDE_QUERY: &str = "alpha beta";

    /// More than 40 scoped matches per table (`SRC-06` exactness above the `LIMIT 40`
    /// pre-selection): 30 `alpha`-heavy and 30 `beta` rows per table plus non-matching filler, so
    /// neither term crosses the `SRC-01` 50%-df drop and global `bm25()` order depends on the
    /// relative global IDF of `alpha` vs `beta`.
    fn seed_wide_active(kernel: &SimKernel, c: &RequestContext) {
        for i in 0..30 {
            let alpha_body = format!(
                "{} words{}",
                "alpha ".repeat(1 + i % 5),
                " pad".repeat(i % 7)
            );
            let beta_body = format!(
                "{} words{}",
                "beta ".repeat(1 + i % 3),
                " pad".repeat(i % 4)
            );
            for (title, body, tags) in [
                (format!("Alpha note {i}"), alpha_body.clone(), "alpha"),
                (format!("Beta note {i}"), beta_body.clone(), "beta"),
            ] {
                save_item_after(
                    kernel,
                    1,
                    cz_core::SaveItemRequest {
                        body,
                        tags: tags.to_owned(),
                        ..item_request(c, "repo:active", &title)
                    },
                );
            }
            ingest(
                kernel,
                "repo:active",
                &format!("Alpha event {i}"),
                &alpha_body,
                "",
            );
            ingest(
                kernel,
                "repo:active",
                &format!("Beta event {i}"),
                &beta_body,
                "",
            );
        }
        for i in 0..70 {
            save_item_after(
                kernel,
                1,
                cz_core::SaveItemRequest {
                    body: format!("filler body {i}"),
                    tags: "filler".to_owned(),
                    ..item_request(c, "repo:active", &format!("Filler item {i}"))
                },
            );
            ingest(
                kernel,
                "repo:active",
                &format!("Filler event {i}"),
                "nothing",
                "",
            );
        }
    }

    /// 1,000 sibling rows that only contain `alpha`, collapsing its global IDF (`RT-43b`).
    fn flood_sibling_alpha(kernel: &SimKernel, c: &RequestContext) {
        for i in 0..500 {
            ingest(
                kernel,
                "repo:other",
                &format!("Other alpha {i}"),
                "alpha alpha",
                "",
            );
            save_item_after(
                kernel,
                1,
                cz_core::SaveItemRequest {
                    body: "alpha alpha".to_owned(),
                    tags: "alpha".to_owned(),
                    ..item_request(c, "repo:other", &format!("Other alpha item {i}"))
                },
            );
        }
    }

    fn observe_wide(kernel: &SimKernel, c: &RequestContext) -> (Scores, Scores) {
        let search = kernel
            .search(SearchRequest {
                ctx: c.clone(),
                scope_chain: chain("repo:active", &[]),
                query: WIDE_QUERY.to_owned(),
                kind: None,
                limit: 25,
                include_events: true,
                include_items: true,
                verify_anchors: false,
                since: None,
                until: None,
                sort_by: cz_core::SearchSortOrder::Relevance,
                mmr_mode: cz_core::MmrMode::Auto,
                compact: false,
                external_candidates: Vec::new(),
                as_of: None,
                include_historical: false,
                expand_links: true,
            })
            .unwrap()
            .hits
            .into_iter()
            .map(|h| (h.id, h.score, h.bm25_norm, h.raw_bm25))
            .collect();
        let recall = kernel
            .retrieve_recall_candidates(RecallCandidatesRequest {
                ctx: c.clone(),
                scope_chain: chain("repo:active", &[]),
                query: WIDE_QUERY.to_owned(),
                kind: None,
                include_events: true,
                include_items: true,
                compact: true,
                exclude_caller_session_events: true,
                exclude_pinned_items: true,
                limit: 50,
                external_candidates: Vec::new(),
            })
            .unwrap()
            .candidates
            .into_iter()
            .map(|c| (c.hit.id, c.hit.score, c.hit.bm25_norm, c.hit.raw_bm25))
            .collect();
        (search, recall)
    }

    #[test]
    fn rt43b_is_exact_with_more_than_40_scoped_matches_per_table() {
        let (_dir, kernel, c) = open(true);
        seed_wide_active(&kernel, &c);
        let before = observe_wide(&kernel, &c);
        assert_eq!(before.0.len(), 25, "{:?}", before.0);
        assert_eq!(before.1.len(), 50, "{:?}", before.1);
        flood_sibling_alpha(&kernel, &c);
        let after = observe_wide(&kernel, &c);
        assert_eq!(
            before, after,
            "cross-Scope drift above the LIMIT 40 pre-selection"
        );
    }

    #[test]
    fn rt43b_control_above_40_matches_drifts_with_global_fts5_idf() {
        let (_dir, kernel, c) = open(false);
        seed_wide_active(&kernel, &c);
        let before = observe_wide(&kernel, &c);
        flood_sibling_alpha(&kernel, &c);
        let after = observe_wide(&kernel, &c);
        assert_ne!(before.0, after.0, "global FTS5 IDF must drift");
        assert_ne!(before.1, after.1);
    }

    #[test]
    fn scope_local_bm25_matches_a_hand_computed_src06_example() {
        let (_dir, kernel, c) = open(true);
        // (tags, title, body); query `gamma` over N_local = 3 Items with df_local = 2.
        let mut ids = Vec::new();
        for (tags, title, body) in [
            ("zz", "gamma delta", "gamma"),
            ("zz", "epsilon", "words here now"),
            ("zz", "omega", "gamma gamma gamma"),
        ] {
            ids.push(save_item_after(
                &kernel,
                2,
                cz_core::SaveItemRequest {
                    tags: tags.to_owned(),
                    body: body.to_owned(),
                    ..item_request(&c, "repo:active", title)
                },
            ));
        }
        // Sibling rows never enter N_local, df_local or avgdl.
        save_item_after(
            &kernel,
            2,
            cz_core::SaveItemRequest {
                tags: "gamma".to_owned(),
                body: "gamma gamma".to_owned(),
                ..item_request(&c, "repo:other", "gamma")
            },
        );
        let hits = kernel
            .search(SearchRequest {
                ctx: c.clone(),
                scope_chain: chain("repo:active", &[]),
                query: "gamma".to_owned(),
                kind: None,
                limit: 25,
                include_events: false,
                include_items: true,
                verify_anchors: false,
                since: None,
                until: None,
                sort_by: cz_core::SearchSortOrder::Relevance,
                mmr_mode: cz_core::MmrMode::Auto,
                compact: false,
                external_candidates: Vec::new(),
                as_of: None,
                include_historical: false,
                expand_links: true,
            })
            .unwrap()
            .hits;
        // idf = ln((3 - 2 + 0.5)/(2 + 0.5) + 1) = ln(1.6); weights tags 4, title 3, body 2;
        // A: F = 3*1 + 2*1 = 5, D = 1 + 2 + 1 = 4; C: F = 2*3 = 6, D = 1 + 1 + 3 = 5; avgdl = 4.5.
        // mag = idf * F * 2.2 / (F + 1.2 * (0.25 + 0.75 * D / avgdl)):
        // A = 0.8475475281480479 (bm25_norm 0.17484047824732604),
        // C = 0.8498695761703713 (bm25_norm 0.17523555279634107).
        let by_id = |id: &cz_core::ItemId| hits.iter().find(|h| h.id == id.as_str()).unwrap();
        assert_eq!(hits.len(), 2, "{hits:?}");
        let (a, cc) = (by_id(&ids[0]), by_id(&ids[2]));
        assert!(
            (a.raw_bm25 + 0.847_547_528_148_047_9).abs() < 1e-12,
            "{a:?}"
        );
        assert!(
            (cc.raw_bm25 + 0.849_869_576_170_371_3).abs() < 1e-12,
            "{cc:?}"
        );
        assert!((a.bm25_norm - 0.174_840_478_247_326_04).abs() < 1e-12);
        assert!((cc.bm25_norm - 0.175_235_552_796_341_07).abs() < 1e-12);
    }

    #[test]
    fn scope_local_bm25_weights_event_columns_including_raw() {
        let (_dir, kernel, c) = open(true);
        // Ingest enriches `entities` with the title/body identifiers, so (entities, title, body, raw):
        // E1 = ("kappa", "kappa", "", "kappa kappa"); E2 = ("lambda kappa\u{1}", "lambda",
        // "kappa\u{1}", ""); E3 matches nothing. The \u{1} bytes are separators for unicode61 and
        // must not be counted as phrase instances.
        ingest(&kernel, "repo:active", "kappa", "", "kappa kappa");
        ingest(&kernel, "repo:active", "lambda", "kappa\u{1}", "");
        ingest(&kernel, "repo:active", "unrelated", "none", "");
        ingest(&kernel, "repo:other", "kappa", "kappa kappa kappa", "kappa");
        let hits = kernel
            .search(SearchRequest {
                ctx: c.clone(),
                scope_chain: chain("repo:active", &[]),
                query: "kappa".to_owned(),
                kind: None,
                limit: 25,
                include_events: true,
                include_items: false,
                verify_anchors: false,
                since: None,
                until: None,
                sort_by: cz_core::SearchSortOrder::Relevance,
                mmr_mode: cz_core::MmrMode::Auto,
                compact: false,
                external_candidates: Vec::new(),
                as_of: None,
                include_historical: false,
                expand_links: true,
            })
            .unwrap()
            .hits;
        // idf = ln(1.6) (N_local = 3, df_local = 2); weights entities 5, title 3, body 2, raw 0.5;
        // E1: F = 5 + 3 + 0.5*2 = 9, D = 1 + 1 + 0 + 2 = 4; E2: F = 5 + 2 = 7, D = 2 + 1 + 1 = 4;
        // avgdl = 4, so mag = idf * F * 2.2 / (F + 1.2):
        // E1 = 0.9123599861828986, E2 = 0.8826897427297963.
        let titles: Vec<(&str, f64)> = hits
            .iter()
            .map(|h| (h.title.as_str(), h.raw_bm25))
            .collect();
        assert_eq!(hits.len(), 2, "{titles:?}");
        let raw_of = |title: &str| titles.iter().find(|(t, _)| *t == title).unwrap().1;
        assert!(
            (raw_of("kappa") + 0.912_359_986_182_898_6).abs() < 1e-12,
            "{titles:?}"
        );
        assert!(
            (raw_of("lambda") + 0.882_689_742_729_796_3).abs() < 1e-12,
            "{titles:?}"
        );
    }
}

mod change_log {
    #![allow(clippy::unwrap_used)]

    use cz_core::{
        AuthorId, ChangeLogEntry, ChangeOp, ChangeTargetKind, ChannelName, EnsureScopeRequest,
        EpochMs, ForgetMode, IndexableRecord, IngestRequest, KernelConfig, KernelError, ScopeId,
        SessionId, TombstoneTarget,
    };
    use cz_testkit::kernel_fixtures::{
        START_MS, approval, chain, ctx, ensure_scope, item_request, temp_sim_kernel,
    };

    fn event(scope: &ScopeId, external_ref: &str) -> IngestRequest {
        IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(1234),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: Some(external_ref.to_owned()),
            entities: "ledger".to_owned(),
            title: "Event title".to_owned(),
            body: "Stored body".to_owned(),
            raw: "Raw test payload".to_owned(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: serde_json::json!({}),
        }
    }

    #[test]
    fn ingest_and_session_ingest_page_metadata_and_skip_deduplicated_events() {
        let (_dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
        let scope = ensure_scope(&kernel, "repo:ledger", None);
        let first_req = event(&scope, "test:first");
        let first = kernel.ingest(vec![first_req.clone()]).unwrap().remove(0);
        assert!(kernel.ingest(vec![first_req]).unwrap()[0].deduplicated);

        kernel.clock().advance_ms(30);
        let session = SessionId::parse("session:turn").unwrap();
        let second_req = IngestRequest {
            session_id: Some(session.clone()),
            bound_session_id: Some(session),
            ..event(&scope, "test:next")
        };
        let second = kernel
            .ingest_session_event(second_req.clone(), None)
            .unwrap();
        assert!(
            kernel
                .ingest_session_event(second_req, None)
                .unwrap()
                .deduplicated
        );

        let page = kernel.read_change_log(0, 1).unwrap();
        assert_eq!(
            page,
            vec![ChangeLogEntry {
                seq: 1,
                target_kind: ChangeTargetKind::Event,
                target_id: first.event_id.unwrap().to_string(),
                scope_id: scope.clone(),
                op: ChangeOp::Upsert,
                updated_at: EpochMs(START_MS),
            }]
        );
        assert_eq!(
            kernel.read_change_log(page[0].seq, 500).unwrap(),
            vec![ChangeLogEntry {
                seq: 2,
                target_kind: ChangeTargetKind::Event,
                target_id: second.event_id.unwrap().to_string(),
                scope_id: scope,
                op: ChangeOp::Upsert,
                updated_at: EpochMs(START_MS + 30),
            }]
        );
        assert!(kernel.read_change_log(2, 1).unwrap().is_empty());
        assert!(kernel.read_change_log(u64::MAX, 1).unwrap().is_empty());
        for limit in [0, 501] {
            assert!(matches!(
                kernel.read_change_log(0, limit),
                Err(KernelError::InvalidInput(_))
            ));
        }
    }

    #[test]
    fn failed_ingest_batch_rolls_back_earlier_change_log_entries() {
        let (_dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
        let scope = ensure_scope(&kernel, "repo:ledger", None);
        let missing = ScopeId::parse("repo:missing").unwrap();
        let valid = event(&scope, "test:before-failure");
        assert!(matches!(
            kernel.ingest(vec![valid.clone(), event(&missing, "test:missing-scope")]),
            Err(KernelError::ScopeNotFound(_))
        ));
        assert!(kernel.read_change_log(0, 500).unwrap().is_empty());
        assert!(!kernel.ingest(vec![valid]).unwrap()[0].deduplicated);
        assert_eq!(kernel.read_change_log(0, 500).unwrap()[0].seq, 1);
    }

    #[test]
    fn save_and_approve_append_item_upserts_and_approval_audit_event() {
        let (_dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
        let scope = ensure_scope(&kernel, "repo:ledger", None);
        let context = ctx(Some("session:ledger"), chain(scope.as_str(), &[]));
        let request = cz_core::SaveItemRequest {
            pinned: true,
            approval: None,
            ..item_request(&context, scope.as_str(), "Approval pending")
        };
        let item = kernel.save_item(request).unwrap().item;
        assert!(matches!(item.status, cz_core::ItemStatus::Quarantined));
        assert_eq!(
            kernel.read_change_log(0, 500).unwrap(),
            vec![ChangeLogEntry {
                seq: 1,
                target_kind: ChangeTargetKind::Item,
                target_id: item.id.to_string(),
                scope_id: scope.clone(),
                op: ChangeOp::Upsert,
                updated_at: EpochMs(START_MS),
            }]
        );

        kernel.clock().advance_ms(40);
        kernel.approve_item(&item.id, false, approval()).unwrap();
        let changes = kernel.read_change_log(1, 500).unwrap();
        assert_eq!(changes.len(), 2);
        assert_eq!(
            changes[0],
            ChangeLogEntry {
                seq: 2,
                target_kind: ChangeTargetKind::Item,
                target_id: item.id.to_string(),
                scope_id: scope.clone(),
                op: ChangeOp::Upsert,
                updated_at: EpochMs(START_MS + 40),
            }
        );
        assert_eq!(changes[1].seq, 3);
        assert_eq!(changes[1].target_kind, ChangeTargetKind::Event);
        assert_eq!(changes[1].op, ChangeOp::Upsert);
        assert_eq!(changes[1].scope_id, scope);
        assert_eq!(changes[1].updated_at, EpochMs(START_MS + 40));
    }

    #[test]
    fn quarantine_records_target_retired_echo_and_only_newly_quarantined_dependents() {
        let (_dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
        let scope = ensure_scope(&kernel, "repo:ledger", None);
        let other = ensure_scope(&kernel, "repo:other", None);
        let context = ctx(
            Some("session:ledger"),
            chain(scope.as_str(), &[other.as_str()]),
        );
        let root = Some("test:wrong-assertion".to_owned());
        let target = kernel
            .save_item(cz_core::SaveItemRequest {
                root_id: root.clone(),
                ..item_request(&context, scope.as_str(), "Wrong assertion")
            })
            .unwrap()
            .item
            .id;
        let echo = kernel
            .save_item(cz_core::SaveItemRequest {
                root_id: root,
                ..item_request(&context, other.as_str(), "Echo of wrong assertion")
            })
            .unwrap()
            .item
            .id;
        let dependent = kernel
            .save_item(cz_core::SaveItemRequest {
                relies_on: vec![echo.clone()],
                ..item_request(&context, other.as_str(), "Dependent assertion")
            })
            .unwrap()
            .item
            .id;
        kernel
            .save_item(cz_core::SaveItemRequest {
                relies_on: vec![target.clone()],
                approval: None,
                pinned: true,
                ..item_request(&context, scope.as_str(), "Already quarantined")
            })
            .unwrap();

        kernel.clock().advance_ms(50);
        kernel.quarantine_item(&target, "wrong assertion").unwrap();
        let changes = kernel.read_change_log(4, 500).unwrap();
        assert_eq!(
            changes
                .iter()
                .map(|row| (row.target_id.as_str(), row.scope_id.as_str(), row.op))
                .collect::<Vec<_>>(),
            vec![
                (target.as_str(), scope.as_str(), ChangeOp::Quarantine),
                (echo.as_str(), other.as_str(), ChangeOp::Retire),
                (dependent.as_str(), other.as_str(), ChangeOp::Quarantine),
            ]
        );
        assert!(changes.iter().all(|row| {
            row.target_kind == ChangeTargetKind::Item && row.updated_at == EpochMs(START_MS + 50)
        }));
    }

    #[test]
    fn hide_is_idempotent_and_purge_still_records_an_already_hidden_target() {
        let (_dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
        let scope = ensure_scope(&kernel, "repo:ledger", None);
        let ev = kernel
            .ingest(vec![event(&scope, "test:event")])
            .unwrap()
            .remove(0)
            .event_id
            .unwrap();
        let context = ctx(Some("session:ledger"), chain(scope.as_str(), &[]));
        let item = kernel
            .save_item(item_request(&context, scope.as_str(), "To erase"))
            .unwrap()
            .item
            .id;

        kernel.clock().advance_ms(10);
        let ev_target = TombstoneTarget::Event(ev.clone());
        let item_target = TombstoneTarget::Item(item.clone());
        for target in [&ev_target, &ev_target, &item_target, &item_target] {
            kernel
                .forget(target.clone(), ForgetMode::Hide, "hide it", approval())
                .unwrap();
        }
        kernel.clock().advance_ms(20);
        let purge = kernel
            .forget(item_target, ForgetMode::Purge, "erase it", approval())
            .unwrap();
        let audit_id = purge.purge_audit_event_id.unwrap();
        assert_eq!(
            kernel.read_change_log(2, 500).unwrap(),
            vec![
                ChangeLogEntry {
                    seq: 3,
                    target_kind: ChangeTargetKind::Event,
                    target_id: ev.to_string(),
                    scope_id: scope.clone(),
                    op: ChangeOp::Tombstone,
                    updated_at: EpochMs(START_MS + 10)
                },
                ChangeLogEntry {
                    seq: 4,
                    target_kind: ChangeTargetKind::Item,
                    target_id: item.to_string(),
                    scope_id: scope.clone(),
                    op: ChangeOp::Tombstone,
                    updated_at: EpochMs(START_MS + 10)
                },
                ChangeLogEntry {
                    seq: 5,
                    target_kind: ChangeTargetKind::Item,
                    target_id: item.to_string(),
                    scope_id: scope.clone(),
                    op: ChangeOp::Purge,
                    updated_at: EpochMs(START_MS + 30)
                },
                ChangeLogEntry {
                    seq: 6,
                    target_kind: ChangeTargetKind::Event,
                    target_id: audit_id.to_string(),
                    scope_id: scope,
                    op: ChangeOp::Upsert,
                    updated_at: EpochMs(START_MS + 30)
                },
            ]
        );
    }

    #[test]
    fn scope_gc_records_only_new_tombstones_in_stable_order() {
        let (_dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
        let scope = ScopeId::parse("scratch:ledger").unwrap();
        kernel
            .ensure_scope(EnsureScopeRequest {
                id: scope.clone(),
                parent_id: None,
                ephemeral: true,
                protected: false,
            })
            .unwrap();
        let mut events = kernel
            .ingest(vec![
                event(&scope, "test:hidden"),
                event(&scope, "test:gc-a"),
                event(&scope, "test:gc-b"),
                event(&scope, "test:gc-c"),
            ])
            .unwrap()
            .into_iter();
        let hidden = events.next().unwrap().event_id.unwrap();
        let mut collected: Vec<_> = events.map(|r| r.event_id.unwrap().to_string()).collect();
        collected.sort_unstable();
        let context = ctx(Some("session:ledger"), chain(scope.as_str(), &[]));
        let item = kernel
            .save_item(item_request(&context, scope.as_str(), "Scratch Item"))
            .unwrap()
            .item
            .id;
        kernel
            .forget(
                TombstoneTarget::Event(hidden),
                ForgetMode::Hide,
                "hide before GC",
                approval(),
            )
            .unwrap();

        kernel.clock().advance_ms(20);
        let cutoff = EpochMs(START_MS + 1);
        kernel.gc_ephemeral_scopes(cutoff).unwrap();
        kernel.gc_ephemeral_scopes(cutoff).unwrap();
        let expected: Vec<_> = collected
            .iter()
            .map(|id| (ChangeTargetKind::Event, id.clone()))
            .chain([(ChangeTargetKind::Item, item.to_string())])
            .zip(7u64..)
            .map(|((target_kind, target_id), seq)| ChangeLogEntry {
                seq,
                target_kind,
                target_id,
                scope_id: scope.clone(),
                op: ChangeOp::Tombstone,
                updated_at: EpochMs(START_MS + 20),
            })
            .collect();
        assert_eq!(expected.len(), 4);
        assert_eq!(kernel.read_change_log(6, 500).unwrap(), expected);
    }

    #[test]
    fn index_reads_return_only_whole_untainted_visible_payloads() {
        let (_dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
        let scope = ensure_scope(&kernel, "repo:ledger", None);
        let other = ensure_scope(&kernel, "repo:other", None);
        let clean = IngestRequest {
            title: "Ledger".to_owned(),
            body: "ledger".to_owned(),
            ..event(&scope, "test:clean")
        };
        let hidden = event(&scope, "test:hidden");
        let purged = event(&scope, "test:purged");
        let tainted_session = SessionId::parse("session:tainted").unwrap();
        kernel
            .mark_session_tainted(&tainted_session, &scope, &clean.author, "tainted session")
            .unwrap();
        let tainted = IngestRequest {
            session_id: Some(tainted_session.clone()),
            bound_session_id: Some(tainted_session),
            ..event(&scope, "test:tainted")
        };
        let mut events = kernel
            .ingest(vec![clean, hidden, purged, tainted])
            .unwrap()
            .into_iter()
            .map(|receipt| receipt.event_id.unwrap());
        let active_event = events.next().unwrap();
        let hidden_event = events.next().unwrap();
        let purged_event = events.next().unwrap();
        let tainted_event = events.next().unwrap();
        kernel
            .forget(
                TombstoneTarget::Event(hidden_event.clone()),
                ForgetMode::Hide,
                "hide payload",
                approval(),
            )
            .unwrap();
        kernel
            .forget(
                TombstoneTarget::Event(purged_event.clone()),
                ForgetMode::Purge,
                "erase payload",
                approval(),
            )
            .unwrap();

        let context = ctx(Some("session:ledger"), chain(other.as_str(), &[]));
        let active_item = kernel
            .save_item(item_request(&context, other.as_str(), "Approved record"))
            .unwrap()
            .item
            .id;
        let root = Some("test:duplicate".to_owned());
        let quarantine_target = kernel
            .save_item(cz_core::SaveItemRequest {
                root_id: root.clone(),
                ..item_request(&context, other.as_str(), "Quarantine target")
            })
            .unwrap()
            .item
            .id;
        let echo = kernel
            .save_item(cz_core::SaveItemRequest {
                root_id: root,
                ..item_request(&context, other.as_str(), "Retired duplicate")
            })
            .unwrap()
            .item
            .id;
        kernel
            .quarantine_item(&quarantine_target, "quarantine duplicates")
            .unwrap();

        let ids = vec![
            "invalid-id".to_owned(),
            hidden_event.to_string(),
            active_item.to_string(),
            tainted_event.to_string(),
            echo.to_string(),
            active_event.to_string(),
            quarantine_target.to_string(),
            purged_event.to_string(),
            "ev_01JF0000000000000000000001".to_owned(),
            active_item.to_string(),
        ];
        assert_eq!(
            kernel.read_untainted_index_records(&ids).unwrap(),
            vec![
                IndexableRecord {
                    id: active_item.to_string(),
                    target_kind: ChangeTargetKind::Item,
                    scope_id: other,
                    kind: "decision".to_owned(),
                    text: "Approved record\nBody for Approved record\nauth".to_owned(),
                    updated_at: EpochMs(START_MS),
                },
                IndexableRecord {
                    id: active_event.to_string(),
                    target_kind: ChangeTargetKind::Event,
                    scope_id: scope,
                    kind: "turn".to_owned(),
                    text: "Ledger\nledger\nledger".to_owned(),
                    updated_at: EpochMs(1234),
                },
            ]
        );
    }

    #[test]
    fn index_reads_accept_two_hundred_ids_and_enforce_the_raw_input_limit() {
        let (_dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
        let scope = ensure_scope(&kernel, "repo:ledger", None);
        let mut ids: Vec<_> = kernel
            .ingest(
                (0..200)
                    .map(|i| event(&scope, &format!("test:batch:{i}")))
                    .collect(),
            )
            .unwrap()
            .into_iter()
            .map(|receipt| receipt.event_id.unwrap().to_string())
            .collect();
        ids.reverse();
        let records = kernel.read_untainted_index_records(&ids).unwrap();
        assert_eq!(
            records
                .into_iter()
                .map(|record| record.id)
                .collect::<Vec<_>>(),
            ids
        );
        assert!(kernel.read_untainted_index_records(&[]).unwrap().is_empty());
        assert_eq!(
            kernel
                .read_untainted_index_records(&vec![ids[0].clone(); 500])
                .unwrap()
                .len(),
            1
        );
        assert!(matches!(
            kernel.read_untainted_index_records(&vec![ids[0].clone(); 501]),
            Err(KernelError::InvalidInput(_))
        ));
    }

    #[test]
    fn index_reads_filter_mixed_states_across_chunk_boundaries() {
        let (_dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
        let scope = ensure_scope(&kernel, "repo:ledger", None);
        let context = ctx(Some("session:ledger"), chain(scope.as_str(), &[]));
        let mut ids: Vec<String> = kernel
            .ingest(
                (0..170)
                    .map(|i| event(&scope, &format!("test:mixed:{i}")))
                    .collect(),
            )
            .unwrap()
            .into_iter()
            .map(|receipt| receipt.event_id.unwrap().to_string())
            .collect();
        let items: Vec<_> = (0..30)
            .map(|i| {
                kernel
                    .save_item(item_request(&context, scope.as_str(), &format!("Item {i}")))
                    .unwrap()
                    .item
                    .id
            })
            .collect();
        ids.extend(items.iter().map(ToString::to_string));
        // Eligible records sit on both sides of every 60-ID chunk edge (indices 59/60, 119/120, 179/180).
        let hide_event = |index: usize| {
            kernel
                .forget(
                    TombstoneTarget::Event(cz_core::EventId::parse(ids[index].clone()).unwrap()),
                    ForgetMode::Hide,
                    "hide at chunk edge",
                    approval(),
                )
                .unwrap();
        };
        let mut omitted = std::collections::BTreeSet::new();
        for index in [0, 59, 60, 119, 120, 169] {
            hide_event(index);
            omitted.insert(index);
        }
        for (offset, mode) in [(0usize, ForgetMode::Hide), (1, ForgetMode::Purge)] {
            let index = 170 + offset;
            kernel
                .forget(
                    TombstoneTarget::Item(items[offset].clone()),
                    mode,
                    "erase item",
                    approval(),
                )
                .unwrap();
            omitted.insert(index);
        }
        kernel
            .quarantine_item(&items[2], "quarantine item")
            .unwrap();
        omitted.insert(172);
        let retired = items[3].clone();
        kernel
            .forget(
                TombstoneTarget::Item(retired),
                ForgetMode::Hide,
                "retire by tombstone",
                approval(),
            )
            .unwrap();
        omitted.insert(173);

        // Malformed and absent IDs interleaved with real ones are skipped without shifting order.
        let mut request = vec!["not-an-id".to_owned()];
        request.extend(ids.iter().cloned());
        request.insert(60, "it_01JF0000000000000000000009".to_owned());
        let expected: Vec<&String> = ids
            .iter()
            .enumerate()
            .filter(|(index, _)| !omitted.contains(index))
            .map(|(_, id)| id)
            .collect();
        let records = kernel.read_untainted_index_records(&request).unwrap();
        assert_eq!(request.len(), 202);
        assert_eq!(records.iter().map(|r| &r.id).collect::<Vec<_>>(), expected);
    }

    #[test]
    fn index_reads_omit_tainted_items_and_report_undecodable_change_rows_as_storage_errors() {
        let db = std::cell::RefCell::new(None);
        let (_dir, kernel) = temp_sim_kernel(|path| {
            *db.borrow_mut() = Some(path.clone());
            KernelConfig::for_db(path)
        });
        let db = db.into_inner().unwrap();
        let scope = ensure_scope(&kernel, "repo:ledger", None);
        let context = ctx(Some("session:ledger"), chain(scope.as_str(), &[]));
        let tainted = kernel
            .save_item(item_request(&context, scope.as_str(), "Tainted item"))
            .unwrap()
            .item
            .id;
        let clean = kernel
            .save_item(item_request(&context, scope.as_str(), "Clean item"))
            .unwrap()
            .item
            .id;
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute(
                "UPDATE items SET trust_tier = 'tainted' WHERE id = ?1",
                [tainted.as_str()],
            )
            .unwrap();
        let hidden_active = kernel
            .save_item(item_request(&context, scope.as_str(), "Hidden active item"))
            .unwrap()
            .item
            .id;
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute(
                "INSERT INTO tombstones(target_id, deleted_at, reason) VALUES (?1, 1, 'direct')",
                [hidden_active.as_str()],
            )
            .unwrap();
        let ids = [
            tainted.to_string(),
            hidden_active.to_string(),
            clean.to_string(),
        ];
        let records = kernel.read_untainted_index_records(&ids).unwrap();
        assert_eq!(
            records.into_iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![clean.to_string()]
        );

        rusqlite::Connection::open(&db)
            .unwrap()
            .execute(
                "INSERT INTO change_log(target_kind, target_id, scope_id, op, updated_at)
                 VALUES ('item', 'it_x', 'not a scope id', 'upsert', 1)",
                [],
            )
            .unwrap();
        assert!(matches!(
            kernel.read_change_log(0, 500),
            Err(KernelError::Storage(_))
        ));
    }
}

mod sidecar_reads {
    #![allow(clippy::unwrap_used)]

    use std::collections::BTreeMap;

    use cz_core::{KernelConfig, KernelError, ScopeId, SearchRequest};
    use cz_testkit::kernel_fixtures::{
        chain, ctx, ensure_scope, item_request, save_item_after, temp_sim_kernel,
    };

    #[test]
    fn resolve_scope_chain_matches_search_depths_and_enforces_narrowing() {
        let (_dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
        ensure_scope(&kernel, "repo:root", None);
        ensure_scope(&kernel, "ws:a", Some("repo:root"));
        ensure_scope(&kernel, "repo:extra", None);
        ensure_scope(&kernel, "repo:other", None);
        let binding = chain("ws:a", &["repo:extra"]);
        let c = ctx(None, binding.clone());
        for scope in ["ws:a", "repo:root", "repo:extra"] {
            save_item_after(
                &kernel,
                1,
                cz_core::SaveItemRequest {
                    body: "zephyr marker".to_owned(),
                    ..item_request(&c, scope, &format!("zephyr in {scope}"))
                },
            );
        }

        let resolved = kernel.resolve_scope_chain(&c, &binding).unwrap();
        let ids: Vec<&str> = resolved.iter().map(ScopeId::as_str).collect();
        assert_eq!(ids, vec!["ws:a", "repo:root", "repo:extra"]);

        // Same chain and depths a search sees (observable via hit scope_id / scope_depth).
        let hits = kernel
            .search(SearchRequest {
                ctx: c.clone(),
                scope_chain: binding.clone(),
                query: "zephyr".to_owned(),
                kind: None,
                limit: 25,
                include_events: false,
                include_items: true,
                verify_anchors: false,
                since: None,
                until: None,
                sort_by: cz_core::SearchSortOrder::Relevance,
                mmr_mode: cz_core::MmrMode::Auto,
                compact: false,
                external_candidates: Vec::new(),
                as_of: None,
                include_historical: false,
                expand_links: true,
            })
            .unwrap()
            .hits;
        let depth_by_scope: BTreeMap<String, usize> = hits
            .iter()
            .map(|h| (h.scope_id.as_str().to_owned(), h.scope_depth))
            .collect();
        assert_eq!(depth_by_scope.len(), resolved.len(), "{hits:?}");
        for (depth, scope) in resolved.iter().enumerate() {
            assert_eq!(depth_by_scope[scope.as_str()], depth);
        }

        // A narrower request resolves to its own chain.
        let narrowed = kernel.resolve_scope_chain(&c, &chain("ws:a", &[])).unwrap();
        assert_eq!(
            narrowed.iter().map(ScopeId::as_str).collect::<Vec<_>>(),
            vec!["ws:a", "repo:root"]
        );

        // Widening (extra root, foreign primary, or nonexistent scope) is a privilege violation.
        for wider in [
            chain("ws:a", &["repo:other"]),
            chain("repo:other", &[]),
            chain("repo:nope", &[]),
        ] {
            assert!(matches!(
                kernel.resolve_scope_chain(&c, &wider),
                Err(KernelError::PrivilegeViolation(_))
            ));
        }
        // An ancestor-only binding cannot reach a child scope's chain either.
        let root_only = ctx(None, chain("repo:root", &[]));
        assert!(matches!(
            kernel.resolve_scope_chain(&root_only, &chain("ws:a", &[])),
            Err(KernelError::PrivilegeViolation(_))
        ));
    }

    #[test]
    fn latest_change_seq_is_zero_on_a_fresh_store_and_tracks_the_change_log_head() {
        let (_dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
        assert_eq!(kernel.latest_change_seq().unwrap(), 0);
        ensure_scope(&kernel, "repo:active", None);
        let c = ctx(None, chain("repo:active", &[]));
        let mut last = 0;
        for i in 0..3 {
            save_item_after(
                &kernel,
                1,
                item_request(&c, "repo:active", &format!("item {i}")),
            );
            let head = kernel.read_change_log(0, 500).unwrap().last().unwrap().seq;
            let latest = kernel.latest_change_seq().unwrap();
            assert_eq!(latest, head);
            assert!(latest > last);
            last = latest;
        }
    }
}
