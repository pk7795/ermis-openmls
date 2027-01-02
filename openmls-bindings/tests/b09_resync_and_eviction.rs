use openmls_bindings_core::{
    join_external, join_external_with_policy, Group, Identity, MessageType, MlsError, Provider,
};
use sha2::{Digest, Sha256};

const THIRTY_DAYS_SECS: u64 = 30 * 24 * 60 * 60;
const PAST_SKEW_MARGIN_SECS: u64 = 60 * 60;

fn sha256(bytes: &[u8]) -> Vec<u8> {
    Sha256::digest(bytes).to_vec()
}

#[test]
fn external_join_distinguishes_same_signer_resync_new_device_and_reinstall(
) -> Result<(), Box<dyn std::error::Error>> {
    let alice_d1_provider = Provider::new();
    let alice_d2_provider = Provider::new();
    let bob_provider = Provider::new();

    let alice_d1 = Identity::new(&alice_d1_provider, "alice".to_string())?;
    let alice_d1_bytes = alice_d1.to_bytes()?;
    let alice_d2 = Identity::new(&alice_d2_provider, "alice".to_string())?;
    let bob = Identity::new(&bob_provider, "bob".to_string())?;

    let alice_d1_group =
        Group::create_with_cid(&alice_d1_provider, &alice_d1, "team:b09-resync".to_string())?;
    let add = alice_d1_group.add_members(
        &alice_d1_provider,
        &alice_d1,
        vec![
            alice_d2.key_package(&alice_d2_provider)?,
            bob.key_package(&bob_provider)?,
        ],
    )?;
    alice_d1_group.merge_pending_commit(&alice_d1_provider)?;
    let welcome = add.welcome.ok_or("expected welcome")?;
    let tree = alice_d1_group.export_ratchet_tree();
    let alice_d2_group = Group::join_with_welcome(&alice_d2_provider, welcome.clone(), Some(tree.clone()))?;
    let bob_group = Group::join_with_welcome(&bob_provider, welcome, Some(tree))?;

    let alice_d1_old_leaf = alice_d1_group.own_leaf_index();
    let alice_d2_leaf = alice_d2_group.own_leaf_index();
    let gi_before_resync = bob_group.export_group_info(&bob_provider, &bob, true)?;

    // Case 1: Same device, same signer key, lost MLS group state -> External Commit Resync
    let resync_provider = Provider::new();
    let alice_d1_restored = Identity::from_bytes(&resync_provider, alice_d1_bytes)?;
    let resync = join_external_with_policy(
        &resync_provider,
        &alice_d1_restored,
        gi_before_resync,
        None,
        true,
    )?;
    assert!(resync.is_resync(), "same-signer external commit must set is_resync=true");
    assert_eq!(
        resync.removed_own_leaf_index(),
        Some(alice_d1_old_leaf),
        "must report the exact removed leaf index of the same signer"
    );

    // Peers (including Alice's second device!) process the Resync commit cleanly with zero fork
    let d2_proc = alice_d2_group.process_message(&alice_d2_provider, resync.commit_bytes())?;
    let bob_proc = bob_group.process_message(&bob_provider, resync.commit_bytes())?;
    assert_eq!(d2_proc.message_type, MessageType::Commit);
    assert_eq!(bob_proc.message_type, MessageType::Commit);

    let resynced_group = resync.group();
    assert_eq!(resynced_group.epoch(), alice_d2_group.epoch());
    assert_eq!(resynced_group.epoch(), bob_group.epoch());
    // Alice-D2 leaf must still be present and untouched
    assert!(
        resynced_group
            .members()
            .iter()
            .any(|m| m.index == alice_d2_leaf && m.signature_key == alice_d2.signature_public_key()),
        "same-user second device leaf must survive same-signer resync"
    );

    // Bidirectional messaging after resync across all 3 participants
    let msg_from_d1 = resynced_group.create_message(
        &resync_provider,
        &alice_d1_restored,
        b"after-resync-d1".to_vec(),
    )?;
    let recv_d2 = alice_d2_group.process_message(&alice_d2_provider, msg_from_d1.clone())?;
    let recv_bob = bob_group.process_message(&bob_provider, msg_from_d1)?;
    assert_eq!(recv_d2.content.as_deref(), Some(b"after-resync-d1".as_slice()));
    assert_eq!(recv_bob.content.as_deref(), Some(b"after-resync-d1".as_slice()));

    let msg_from_d2 = alice_d2_group.create_message(
        &alice_d2_provider,
        &alice_d2,
        b"after-resync-d2".to_vec(),
    )?;
    let recv_d1 = resynced_group.process_message(&resync_provider, msg_from_d2)?;
    assert_eq!(recv_d1.content.as_deref(), Some(b"after-resync-d2".as_slice()));

    // Case 2: Brand-new device (different signer for same user) -> Fresh External Join
    let alice_d3_provider = Provider::new();
    let alice_d3 = Identity::new(&alice_d3_provider, "alice".to_string())?;
    let gi_for_d3 = bob_group.export_group_info(&bob_provider, &bob, true)?;
    let fresh_join = join_external(&alice_d3_provider, &alice_d3, gi_for_d3, None)?;
    assert!(!fresh_join.is_resync(), "new device must report is_resync=false");
    assert_eq!(fresh_join.removed_own_leaf_index(), None);
    // Process fresh join on Bob; total members increases from 3 to 4 (no leaf evicted)
    bob_group.process_message(&bob_provider, fresh_join.commit_bytes())?;
    assert_eq!(bob_group.members().len(), 4);

    // Case 3: Reinstall (same user_id, new signer key) -> NOT resync, old leaves stay intact
    let reinstall_provider = Provider::new();
    let alice_reinstalled = Identity::new(&reinstall_provider, "alice".to_string())?;
    let gi_for_reinstall = bob_group.export_group_info(&bob_provider, &bob, true)?;
    let reinstall_join = join_external(&reinstall_provider, &alice_reinstalled, gi_for_reinstall, None)?;
    assert!(!reinstall_join.is_resync(), "reinstall with new signer must NOT resync");
    assert_eq!(reinstall_join.removed_own_leaf_index(), None);
    bob_group.process_message(&bob_provider, reinstall_join.commit_bytes())?;
    assert_eq!(bob_group.members().len(), 5);

    Ok(())
}

#[test]
fn commit_group_changes_with_signature_key_hashes_supports_standalone_idempotency_and_composite(
) -> Result<(), Box<dyn std::error::Error>> {
    let alice_d1_provider = Provider::new();
    let alice_ghost_provider = Provider::new();
    let bob_provider = Provider::new();
    let carol_provider = Provider::new();
    let dave_provider = Provider::new();

    let alice_d1 = Identity::new(&alice_d1_provider, "alice".to_string())?;
    let alice_ghost = Identity::new(&alice_ghost_provider, "alice".to_string())?;
    let bob = Identity::new(&bob_provider, "bob".to_string())?;
    let carol = Identity::new(&carol_provider, "carol".to_string())?;
    let dave = Identity::new(&dave_provider, "dave".to_string())?;

    let alice_group =
        Group::create_with_cid(&alice_d1_provider, &alice_d1, "team:b09-ghost".to_string())?;
    let add = alice_group.add_members(
        &alice_d1_provider,
        &alice_d1,
        vec![
            alice_ghost.key_package(&alice_ghost_provider)?,
            bob.key_package(&bob_provider)?,
            carol.key_package(&carol_provider)?,
        ],
    )?;
    alice_group.merge_pending_commit(&alice_d1_provider)?;
    let welcome = add.welcome.ok_or("expected welcome")?;
    let tree = alice_group.export_ratchet_tree();
    let bob_group = Group::join_with_welcome(&bob_provider, welcome, Some(tree))?;

    let ghost_hash = sha256(&alice_ghost.signature_public_key());
    let own_hash = sha256(&alice_d1.signature_public_key());
    let absent_hash = vec![0xAB; 32];

    // Reject invalid hash length (!= 32 bytes)
    let bad_len = alice_group.commit_group_changes_with_signature_key_hashes(
        &alice_d1_provider,
        &alice_d1,
        vec![],
        vec![vec![1, 2, 3]],
        vec![],
        false,
    );
    assert!(matches!(bad_len, Err(MlsError::SerializationError)));

    // Reject removing own leaf by signature_key_hash
    let own_err = alice_group.commit_group_changes_with_signature_key_hashes(
        &alice_d1_provider,
        &alice_d1,
        vec![],
        vec![own_hash],
        vec![],
        false,
    );
    assert!(matches!(own_err, Err(MlsError::InvalidState)));

    // Reject completely empty no-op when no signature_key_hashes were requested
    let empty_err = alice_group.commit_group_changes_with_signature_key_hashes(
        &alice_d1_provider,
        &alice_d1,
        vec![],
        vec![],
        vec![],
        false,
    );
    assert!(matches!(empty_err, Err(MlsError::InvalidState)));

    // Standalone eviction of Alice's ghost device + absent hash + duplicate ghost hash
    let evict = alice_group.commit_group_changes_with_signature_key_hashes(
        &alice_d1_provider,
        &alice_d1,
        vec![],
        vec![ghost_hash.clone(), absent_hash.clone(), ghost_hash.clone()],
        vec![],
        false,
    )?;
    assert_eq!(evict.removed_hashes, vec![ghost_hash.clone()]);
    assert_eq!(evict.not_found_hashes, vec![absent_hash.clone()]);
    let bundle = evict.commit_bundle.ok_or("expected commit bundle")?;
    alice_group.merge_pending_commit(&alice_d1_provider)?;
    bob_group.process_message(&bob_provider, bundle.commit)?;

    // Racing peer (Bob) now tries to evict the same ghost hash -> idempotent no-op!
    let bob_epoch_before = bob_group.epoch();
    let bob_race = bob_group.commit_group_changes_with_signature_key_hashes(
        &bob_provider,
        &bob,
        vec![],
        vec![ghost_hash.clone()],
        vec![],
        false,
    )?;
    assert!(bob_race.commit_bundle.is_none());
    assert!(bob_race.removed_hashes.is_empty());
    assert_eq!(bob_race.not_found_hashes, vec![ghost_hash.clone()]);
    assert_eq!(bob_group.epoch(), bob_epoch_before);
    assert!(!bob_group.has_pending_commit());

    // Composite commit: remove carol by user_id, pass absent hash, add dave, force self-update
    let carol_hash = sha256(&carol.signature_public_key());
    let composite = alice_group.commit_group_changes_with_signature_key_hashes(
        &alice_d1_provider,
        &alice_d1,
        vec!["carol".to_string()],
        vec![carol_hash.clone(), absent_hash.clone()],
        vec![dave.key_package(&dave_provider)?],
        true,
    )?;
    assert_eq!(composite.removed_hashes, vec![carol_hash]);
    assert_eq!(composite.not_found_hashes, vec![absent_hash]);
    let comp_bundle = composite.commit_bundle.ok_or("expected composite commit bundle")?;
    assert!(comp_bundle.welcome.is_some());
    alice_group.merge_pending_commit(&alice_d1_provider)?;
    bob_group.process_message(&bob_provider, comp_bundle.commit)?;
    let dave_group = Group::join_with_welcome(
        &dave_provider,
        comp_bundle.welcome.ok_or("expected dave welcome")?,
        Some(alice_group.export_ratchet_tree()),
    )?;
    assert_eq!(dave_group.epoch(), alice_group.epoch());
    assert_eq!(alice_group.members().len(), 3); // alice_d1, bob, dave

    Ok(())
}

#[test]
fn key_package_lifetime_defaults_to_30_days_and_supports_override(
) -> Result<(), Box<dyn std::error::Error>> {
    let provider = Provider::new();
    let identity = Identity::new(&provider, "alice".to_string())?;

    let default_kp = identity.key_package(&provider)?;
    assert_eq!(
        default_kp.lifetime_not_after() - default_kp.lifetime_not_before(),
        THIRTY_DAYS_SECS + PAST_SKEW_MARGIN_SECS,
        "default KP lifetime must be standardized to 30 days (+1h past margin)"
    );

    let custom_ttl = 7 * 24 * 60 * 60;
    let custom_kp = identity.key_package_with_lifetime(&provider, Some(custom_ttl))?;
    assert_eq!(
        custom_kp.lifetime_not_after() - custom_kp.lifetime_not_before(),
        custom_ttl + PAST_SKEW_MARGIN_SECS
    );

    let batch = identity.key_packages_with_lifetime(&provider, 2, Some(86_400))?;
    assert_eq!(batch.len(), 2);
    for kp in batch {
        assert_eq!(
            kp.lifetime_not_after() - kp.lifetime_not_before(),
            86_400 + PAST_SKEW_MARGIN_SECS
        );
    }

    // Invalid lifetimes fail closed
    assert!(matches!(
        identity.key_package_with_lifetime(&provider, Some(0)),
        Err(MlsError::LifetimeRangeInvalid)
    ));
    assert!(matches!(
        identity.key_package_with_lifetime(&provider, Some(90 * 24 * 60 * 60)),
        Err(MlsError::LifetimeRangeInvalid)
    ));

    Ok(())
}

#[test]
fn b09_01_composite_eviction_rejects_readding_present_or_absent_target_signer_but_allows_new_device(
) -> Result<(), Box<dyn std::error::Error>> {
    let alice_d1_p = Provider::new();
    let alice_ghost_p = Provider::new();
    let alice_absent_p = Provider::new();
    let alice_new_p = Provider::new();
    let bob_p = Provider::new();

    let alice_d1 = Identity::new(&alice_d1_p, "alice".to_string())?;
    let alice_ghost = Identity::new(&alice_ghost_p, "alice".to_string())?;
    let alice_absent = Identity::new(&alice_absent_p, "alice".to_string())?;
    let alice_new = Identity::new(&alice_new_p, "alice".to_string())?;
    let bob = Identity::new(&bob_p, "bob".to_string())?;

    let alice_group =
        Group::create_with_cid(&alice_d1_p, &alice_d1, "team:b09-01-no-readd".to_string())?;
    let add = alice_group.add_members(
        &alice_d1_p,
        &alice_d1,
        vec![
            alice_ghost.key_package(&alice_ghost_p)?,
            bob.key_package(&bob_p)?,
        ],
    )?;
    alice_group.merge_pending_commit(&alice_d1_p)?;
    let bob_group = Group::join_with_welcome(
        &bob_p,
        add.welcome.ok_or("expected welcome")?,
        Some(alice_group.export_ratchet_tree()),
    )?;

    let ghost_hash = sha256(&alice_ghost.signature_public_key());
    let absent_hash = sha256(&alice_absent.signature_public_key());
    let epoch_before = alice_group.epoch();

    // Present eviction target paired with fresh KP for same signer -> MUST reject without mutation
    let readd_present = alice_group.commit_group_changes_with_signature_key_hashes(
        &alice_d1_p,
        &alice_d1,
        vec![],
        vec![ghost_hash.clone()],
        vec![alice_ghost.key_package(&alice_ghost_p)?],
        false,
    );
    assert!(matches!(readd_present, Err(MlsError::InvalidState)));
    assert_eq!(alice_group.epoch(), epoch_before);
    assert!(!alice_group.has_pending_commit());

    // Absent eviction target paired with fresh KP for that same signer -> MUST reject without mutation
    let readd_absent = alice_group.commit_group_changes_with_signature_key_hashes(
        &alice_d1_p,
        &alice_d1,
        vec![],
        vec![absent_hash],
        vec![alice_absent.key_package(&alice_absent_p)?],
        false,
    );
    assert!(matches!(readd_absent, Err(MlsError::InvalidState)));
    assert_eq!(alice_group.epoch(), epoch_before);
    assert!(!alice_group.has_pending_commit());

    // Different signer belonging to the SAME user ("alice") CAN be added while evicting ghost
    let valid = alice_group.commit_group_changes_with_signature_key_hashes(
        &alice_d1_p,
        &alice_d1,
        vec![],
        vec![ghost_hash.clone()],
        vec![alice_new.key_package(&alice_new_p)?],
        false,
    )?;
    assert_eq!(valid.removed_hashes, vec![ghost_hash]);
    let bundle = valid.commit_bundle.ok_or("expected commit bundle")?;
    alice_group.merge_pending_commit(&alice_d1_p)?;
    bob_group.process_message(&bob_p, bundle.commit)?;
    let new_dev_group = Group::join_with_welcome(
        &alice_new_p,
        bundle.welcome.ok_or("expected welcome for new device")?,
        Some(alice_group.export_ratchet_tree()),
    )?;

    assert_eq!(new_dev_group.epoch(), bob_group.epoch());
    let ct = new_dev_group.create_message(&alice_new_p, &alice_new, b"hello-new-device".to_vec())?;
    let dec = bob_group.process_message(&bob_p, ct)?;
    assert_eq!(dec.content.as_deref(), Some(b"hello-new-device".as_slice()));
    Ok(())
}

#[test]
fn b09_02_eviction_preserves_unresolved_pending_commit_and_allows_absent_noop(
) -> Result<(), Box<dyn std::error::Error>> {
    let alice_p = Provider::new();
    let bob_p = Provider::new();
    let ghost_p = Provider::new();

    let alice = Identity::new(&alice_p, "alice".to_string())?;
    let bob = Identity::new(&bob_p, "bob".to_string())?;
    let ghost = Identity::new(&ghost_p, "alice".to_string())?;

    let alice_group =
        Group::create_with_cid(&alice_p, &alice, "team:b09-02-pending".to_string())?;
    let add = alice_group.add_members(
        &alice_p,
        &alice,
        vec![bob.key_package(&bob_p)?, ghost.key_package(&ghost_p)?],
    )?;
    alice_group.merge_pending_commit(&alice_p)?;
    let bob_group = Group::join_with_welcome(
        &bob_p,
        add.welcome.ok_or("expected welcome")?,
        Some(alice_group.export_ratchet_tree()),
    )?;

    // Stage an unconfirmed commit (self_update)
    let first_commit = alice_group.self_update(&alice_p, &alice)?;
    assert!(alice_group.has_pending_commit());

    // Mutating eviction while pending commit exists MUST fail closed and preserve original pending commit
    let ghost_hash = sha256(&ghost.signature_public_key());
    let blocked = alice_group.commit_group_changes_with_signature_key_hashes(
        &alice_p,
        &alice,
        vec![],
        vec![ghost_hash],
        vec![],
        false,
    );
    assert!(matches!(blocked, Err(MlsError::InvalidState)));
    assert!(alice_group.has_pending_commit());

    // All-absent no-op while pending commit exists remains non-mutating and preserves pending commit
    let absent_hash = vec![0x99; 32];
    let noop = alice_group.commit_group_changes_with_signature_key_hashes(
        &alice_p,
        &alice,
        vec![],
        vec![absent_hash.clone()],
        vec![],
        false,
    )?;
    assert!(noop.commit_bundle.is_none());
    assert_eq!(noop.not_found_hashes, vec![absent_hash]);
    assert!(alice_group.has_pending_commit());

    // Original pending commit is still intact: merge after simulated server acceptance & verify bidirectional decrypt
    alice_group.merge_pending_commit(&alice_p)?;
    bob_group.process_message(&bob_p, first_commit.commit)?;
    let ct_a = alice_group.create_message(&alice_p, &alice, b"from-alice".to_vec())?;
    let dec_b = bob_group.process_message(&bob_p, ct_a)?;
    assert_eq!(dec_b.content.as_deref(), Some(b"from-alice".as_slice()));

    let ct_b = bob_group.create_message(&bob_p, &bob, b"from-bob".to_vec())?;
    let dec_a = alice_group.process_message(&alice_p, ct_b)?;
    assert_eq!(dec_a.content.as_deref(), Some(b"from-bob".as_slice()));
    Ok(())
}

