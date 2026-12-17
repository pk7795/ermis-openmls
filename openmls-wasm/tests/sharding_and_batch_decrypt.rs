use openmls_wasm::{group::sharding::decode_storage_map, Group, Identity, Provider};

#[test]
fn sharded_export_is_exact_lossless_partition_of_memory_storage() -> Result<(), String> {
    let mut alice_provider = Provider::new();
    let mut bob_provider = Provider::new();
    let alice = Identity::new(&alice_provider, "alice").map_err(|e| format!("{e:?}"))?;
    let bob = Identity::new(&bob_provider, "bob").map_err(|e| format!("{e:?}"))?;
    for _ in 0..3 {
        let _ = bob
            .key_package_typed(&bob_provider)
            .map_err(|e| e.code_name())?;
    }

    // Intentionally overlapping CID prefixes (`team:a`, `team:ab`, `team:abc`)!
    let cids = ["team:a", "team:ab", "team:abc"];
    let mut alice_groups = Vec::new();
    let mut bob_groups = Vec::new();

    for cid in cids {
        let mut ag =
            Group::create_with_cid(&alice_provider, &alice, cid).map_err(|e| format!("{e:?}"))?;
        let kp = bob
            .key_package_typed(&bob_provider)
            .map_err(|e| e.code_name())?;
        let add = ag
            .add_members(&alice_provider, &alice, vec![kp])
            .map_err(|e| format!("{e:?}"))?;
        ag.merge_pending_commit(&mut alice_provider)
            .map_err(|e| format!("{e:?}"))?;
        let welcome = add
            .welcome()
            .ok_or_else(|| "expected welcome bytes".to_string())?;
        let tree = ag.export_ratchet_tree();
        let mut bg = Group::join_with_welcome_typed(&bob_provider, &welcome, Some(tree))
            .map_err(|e| e.code_name())?;

        // Self-update + queued proposal + application message to exercise EpochKeyPairs,
        // OwnLeafNodes, ResumptionPsk, QueuedProposal, ProposalQueueRefs, MessageSecrets.
        let self_upd = ag
            .self_update(&alice_provider, &alice)
            .map_err(|e| format!("{e:?}"))?;
        ag.merge_pending_commit(&mut alice_provider)
            .map_err(|e| format!("{e:?}"))?;
        bg.process_message(&mut bob_provider, &self_upd.commit())
            .map_err(|e| format!("{e:?}"))?;

        let ct = ag
            .create_message(&alice_provider, &alice, format!("hello-{cid}").as_bytes())
            .map_err(|e| format!("{e:?}"))?;
        bg.process_message(&mut bob_provider, &ct)
            .map_err(|e| format!("{e:?}"))?;

        let post_restore_ct = ag
            .create_message(&alice_provider, &alice, format!("post-{cid}").as_bytes())
            .map_err(|e| format!("{e:?}"))?;

        let prop = ag
            .propose_self_update(&alice_provider, &alice)
            .map_err(|e| format!("{e:?}"))?;
        bg.process_message(&mut bob_provider, &prop.bytes())
            .map_err(|e| format!("{e:?}"))?;

        bg.save_state(&bob_provider)
            .map_err(|e| format!("{e:?}"))?;
        alice_groups.push((ag, post_restore_ct));
        bob_groups.push(bg);
    }

    // Capture full monolithic snapshot of Bob's MemoryStorage.
    let mono_bytes = bob_provider.to_bytes().map_err(|e| format!("{e:?}"))?;
    let mono_map = decode_storage_map(&mono_bytes).map_err(|e| e.code_name())?;
    assert!(!mono_map.is_empty());

    // Partition via sharding APIs.
    let account_bundle = bob_provider
        .export_account_bundle()
        .map_err(|e| e.code_name())?;
    let gids = bob_provider
        .list_stored_group_ids_raw()
        .map_err(|e| e.code_name())?;
    assert_eq!(gids.len(), cids.len());

    let mut union_map = decode_storage_map(&account_bundle).map_err(|e| e.code_name())?;
    let mut group_bundles = Vec::new();
    for gid in &gids {
        let gb = bob_provider
            .export_group_bundle(gid)
            .map_err(|e| e.code_name())?;
        let gm = decode_storage_map(&gb).map_err(|e| e.code_name())?;
        assert!(!gm.is_empty());
        for (k, v) in gm {
            assert!(
                union_map.insert(k, v).is_none(),
                "duplicate key between account/group bundles"
            );
        }
        group_bundles.push(gb);
    }

    // Mathematical bijection proof: account ⊔ ⋃ group_i == exact MemoryStorage!
    assert_eq!(
        union_map, mono_map,
        "sharded partition must equal full MemoryStorage byte-for-byte"
    );

    // Reconstruct Provider from sharded bundles and verify full usability.
    let restored = Provider::from_sharded_bundles_raw(&account_bundle, &group_bundles)
        .map_err(|e| e.code_name())?;
    for (idx, cid) in cids.iter().enumerate() {
        let mut reloaded =
            Group::load(&restored, cid).map_err(|e| format!("load {cid}: {e:?}"))?;
        assert_eq!(reloaded.pending_proposals_count(), 1);
        let ct = alice_groups[idx].1.clone();
        let out = reloaded
            .decrypt_application_batch_deferred_vec(&restored, &[ct])
            .map_err(|e| e.code_name())?;
        assert_eq!(out.failed_index(), None);
        assert_eq!(out.len(), 1);
        assert_eq!(
            out.content_at(0).as_deref(),
            Some(format!("post-{cid}").as_bytes())
        );
    }

    Ok(())
}

#[test]
fn worker_group_bundle_roundtrip_and_batch_decrypt_preserves_other_groups() -> Result<(), String> {
    let mut alice_provider = Provider::new();
    let mut bob_provider = Provider::new();
    let alice = Identity::new(&alice_provider, "alice").map_err(|e| format!("{e:?}"))?;
    let bob = Identity::new(&bob_provider, "bob").map_err(|e| format!("{e:?}"))?;

    let mut alice_g0 =
        Group::create_with_cid(&alice_provider, &alice, "team:g0").map_err(|e| format!("{e:?}"))?;
    let mut alice_g1 =
        Group::create_with_cid(&alice_provider, &alice, "team:g1").map_err(|e| format!("{e:?}"))?;

    for (ag, cid) in [(&mut alice_g0, "team:g0"), (&mut alice_g1, "team:g1")] {
        let kp = bob
            .key_package_typed(&bob_provider)
            .map_err(|e| e.code_name())?;
        let add = ag
            .add_members(&alice_provider, &alice, vec![kp])
            .map_err(|e| format!("{e:?}"))?;
        ag.merge_pending_commit(&mut alice_provider)
            .map_err(|e| format!("{e:?}"))?;
        let welcome = add
            .welcome()
            .ok_or_else(|| format!("missing welcome for {cid}"))?;
        let bg = Group::join_with_welcome_typed(
            &bob_provider,
            &welcome,
            Some(ag.export_ratchet_tree()),
        )
        .map_err(|e| e.code_name())?;
        bg.save_state(&bob_provider)
            .map_err(|e| format!("{e:?}"))?;
    }

    let account_before = bob_provider
        .export_account_bundle()
        .map_err(|e| e.code_name())?;
    let g0_before = bob_provider
        .export_group_bundle(b"team:g0")
        .map_err(|e| e.code_name())?;
    let g1_bundle = bob_provider
        .export_group_bundle(b"team:g1")
        .map_err(|e| e.code_name())?;

    let mut cts = Vec::new();
    for i in 0..10 {
        cts.push(
            alice_g1
                .create_message(&alice_provider, &alice, format!("g1-msg-{i}").as_bytes())
                .map_err(|e| format!("{e:?}"))?,
        );
    }

    // Isolated Web Worker loading ONLY the ~20KB group bundle!
    let worker_provider = Provider::from_bytes(&g1_bundle).map_err(|e| format!("{e:?}"))?;
    let mut worker_group =
        Group::load_with_group_id(&worker_provider, b"team:g1").map_err(|e| format!("{e:?}"))?;

    let batch = worker_group
        .decrypt_application_batch_deferred_vec(&worker_provider, &cts)
        .map_err(|e| e.code_name())?;
    assert_eq!(batch.failed_index(), None);
    assert_eq!(batch.len(), 10);
    for i in 0..10 {
        assert_eq!(
            batch.content_at(i).as_deref(),
            Some(format!("g1-msg-{i}").as_bytes())
        );
    }
    worker_group
        .save_state(&worker_provider)
        .map_err(|e| format!("{e:?}"))?;
    let updated_g1_bundle = worker_provider
        .export_group_bundle(b"team:g1")
        .map_err(|e| e.code_name())?;

    // Import updated g1 bundle back into Bob's main Provider.
    bob_provider
        .import_group_bundle(b"team:g1", &updated_g1_bundle)
        .map_err(|e| e.code_name())?;

    // Account bundle and g0 bundle must be 100% unchanged byte-for-byte.
    assert_eq!(
        bob_provider
            .export_account_bundle()
            .map_err(|e| e.code_name())?,
        account_before
    );
    assert_eq!(
        bob_provider
            .export_group_bundle(b"team:g0")
            .map_err(|e| e.code_name())?,
        g0_before
    );

    // Reloading g1 from main provider must reject replay (forward secrecy) and accept msg 10.
    let mut main_g1 =
        Group::load_with_group_id(&bob_provider, b"team:g1").map_err(|e| format!("{e:?}"))?;
    let replay = main_g1
        .decrypt_application_batch_deferred_vec(&bob_provider, &[cts[0].clone()])
        .map_err(|e| e.code_name())?;
    assert_eq!(replay.failed_index(), Some(0));
    assert_eq!(replay.error_code().as_deref(), Some("MessageAlreadyConsumed"));

    let next_ct = alice_g1
        .create_message(&alice_provider, &alice, b"g1-msg-10")
        .map_err(|e| format!("{e:?}"))?;
    let next_out = main_g1
        .decrypt_application_batch_deferred_vec(&bob_provider, &[next_ct])
        .map_err(|e| e.code_name())?;
    assert_eq!(next_out.failed_index(), None);
    assert_eq!(
        next_out.content_at(0).as_deref(),
        Some(b"g1-msg-10".as_slice())
    );

    // Cross-group & account-key injection must fail closed.
    assert!(bob_provider
        .import_group_bundle(b"team:g0", &updated_g1_bundle)
        .is_err());
    assert!(bob_provider
        .import_group_bundle(b"team:g0", &account_before)
        .is_err());

    Ok(())
}

#[test]
fn batch_decrypt_preserves_prefix_and_rejects_commit_without_epoch_change() -> Result<(), String> {
    let mut alice_provider = Provider::new();
    let mut bob_provider = Provider::new();
    let alice = Identity::new(&alice_provider, "alice").map_err(|e| format!("{e:?}"))?;
    let bob = Identity::new(&bob_provider, "bob").map_err(|e| format!("{e:?}"))?;

    let mut ag = Group::create_with_cid(&alice_provider, &alice, "team:prefix")
        .map_err(|e| format!("{e:?}"))?;
    let kp = bob
        .key_package_typed(&bob_provider)
        .map_err(|e| e.code_name())?;
    let add = ag
        .add_members(&alice_provider, &alice, vec![kp])
        .map_err(|e| format!("{e:?}"))?;
    ag.merge_pending_commit(&mut alice_provider)
        .map_err(|e| format!("{e:?}"))?;
    let welcome = add.welcome().ok_or_else(|| "missing welcome".to_string())?;
    let mut bg =
        Group::join_with_welcome_typed(&bob_provider, &welcome, Some(ag.export_ratchet_tree()))
            .map_err(|e| e.code_name())?;

    let m0 = ag
        .create_message(&alice_provider, &alice, b"m0")
        .map_err(|e| format!("{e:?}"))?;
    let m1 = ag
        .create_message(&alice_provider, &alice, b"m1")
        .map_err(|e| format!("{e:?}"))?;
    let commit = ag
        .self_update(&alice_provider, &alice)
        .map_err(|e| format!("{e:?}"))?;
    ag.merge_pending_commit(&mut alice_provider)
        .map_err(|e| format!("{e:?}"))?;

    let epoch_before = bg.epoch();
    let out = bg
        .decrypt_application_batch_deferred_vec(&bob_provider, &[m0, m1, commit.commit()])
        .map_err(|e| e.code_name())?;
    assert_eq!(out.len(), 2);
    assert_eq!(out.failed_index(), Some(2));
    assert_eq!(out.error_code().as_deref(), Some("InvalidMessage"));
    assert_eq!(bg.epoch(), epoch_before);

    // Commit remains cleanly processable via process_message.
    bg.process_message(&mut bob_provider, &commit.commit())
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(bg.epoch(), epoch_before + 1);
    Ok(())
}
