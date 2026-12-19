#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

//! M3 hybrid recall seams: external-candidate RRF fusion with fail-closed scoped revalidation
//! (`SRC-05`, `RT-43`) and scope-local BM25 IDF (`SRC-06`, `RT-43b`).

mod hybrid {
    use cz_core::{
        ExternalCandidate, KernelConfig, KernelError, RecallCandidatesRequest, RequestContext,
        ScopeChainRequest, SearchRequest,
    };
    use cz_testkit::kernel_fixtures::{SimKernel, chain, ctx, ensure_scope, temp_sim_kernel};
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
            compact: false,
            external_candidates,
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
