use openmls_wasm::{Group, Identity, MlsErrorCode, Provider};
use sha2::{Digest, Sha256};

const THIRTY_DAYS_SECS: u64 = 30 * 24 * 60 * 60;
const PAST_SKEW_MARGIN_SECS: u64 = 60 * 60;

fn sha256(bytes: &[u8]) -> Vec<u8> {
    Sha256::digest(bytes).to_vec()
}

#[test]
fn wasm_external_join_resync_metadata_and_peer_convergence() -> Result<(), String> {
    let mut alice_d1_provider = Provider::new();
    let mut alice_d2_provider = Provider::new();
    let mut bob_provider = Provider::new();

    let alice_d1 = Identity::new(&alice_d1_provider, "alice").map_err(|e| format!("{e:?}"))?;
    let alice_d1_bytes = alice_d1.to_bytes().map_err(|e| format!("{e:?}"))?;
    let alice_d2 = Identity::new(&alice_d2_provider, "alice").map_err(|e| format!("{e:?}"))?;
    let bob = Identity::new(&bob_provider, "bob").map_err(|e| format!("{e:?}"))?;

    let mut alice_d1_group =
        Group::create_with_cid(&alice_d1_provider, &alice_d1, "team:b09-wasm-resync")
            .map_err(|e| format!("{e:?}"))?;
    let add = alice_d1_group
        .add_members(
            &alice_d1_provider,
            &alice_d1,
            vec![
                alice_d2
                    .key_package_typed(&alice_d2_provider)
                    .map_err(|e| e.code_name())?,
                bob.key_package_typed(&bob_provider)
                    .map_err(|e| e.code_name())?,
            ],
        )
        .map_err(|e| format!("{e:?}"))?;
    alice_d1_group
        .merge_pending_commit(&mut alice_d1_provider)
        .map_err(|e| format!("{e:?}"))?;
    let welcome = add.welcome().ok_or_else(|| "missing welcome".to_string())?;
    let tree1 = alice_d1_group.export_ratchet_tree();
    let tree2 = alice_d1_group.export_ratchet_tree();
    let mut alice_d2_group = Group::join_with_welcome_typed(&alice_d2_provider, &welcome, Some(tree1))
        .map_err(|e| e.code_name())?;
    let mut bob_group =
        Group::join_with_welcome_typed(&bob_provider, &welcome, Some(tree2))
            .map_err(|e| e.code_name())?;

    let old_leaf = alice_d1_group.own_leaf_index();
    let gi = bob_group
        .export_group_info(&bob_provider, &bob, true)
        .map_err(|e| format!("{e:?}"))?;

    // Same-signer resync
    let resync_provider = Provider::new();
    let restored = Identity::from_bytes(&resync_provider, &alice_d1_bytes)
        .map_err(|e| format!("{e:?}"))?;
    let mut resync = Group::join_external_with_policy(&resync_provider, &restored, &gi, None, true)
        .map_err(|e| e.code_name())?;
    assert!(resync.is_resync());
    assert_eq!(resync.removed_own_leaf_index(), Some(old_leaf));
    let commit = resync.commit();
    let resynced_group = resync.group().ok_or_else(|| "missing resynced group".to_string())?;

    alice_d2_group
        .process_message(&mut alice_d2_provider, &commit)
        .map_err(|e| format!("{e:?}"))?;
    bob_group
        .process_message(&mut bob_provider, &commit)
        .map_err(|e| format!("{e:?}"))?;

    assert_eq!(resynced_group.epoch(), bob_group.epoch());
    assert_eq!(resynced_group.epoch(), alice_d2_group.epoch());

    // Fresh external join from a brand-new device
    let d3_provider = Provider::new();
    let alice_d3 = Identity::new(&d3_provider, "alice").map_err(|e| format!("{e:?}"))?;
    let gi2 = bob_group
        .export_group_info(&bob_provider, &bob, true)
        .map_err(|e| format!("{e:?}"))?;
    let fresh = Group::join_external_with_policy(&d3_provider, &alice_d3, &gi2, None, true)
        .map_err(|e| e.code_name())?;
    assert!(!fresh.is_resync());
    assert_eq!(fresh.removed_own_leaf_index(), None);

    Ok(())
}

#[test]
fn wasm_signature_key_hash_eviction_and_kp_lifetime() -> Result<(), String> {
    let mut alice_provider = Provider::new();
    let ghost_provider = Provider::new();
    let mut bob_provider = Provider::new();

    let alice = Identity::new(&alice_provider, "alice").map_err(|e| format!("{e:?}"))?;
    let ghost = Identity::new(&ghost_provider, "alice").map_err(|e| format!("{e:?}"))?;
    let bob = Identity::new(&bob_provider, "bob").map_err(|e| format!("{e:?}"))?;

    // Verify 30d default + custom KP lifetime + invalid lifetime error code
    let default_kp = alice
        .key_package_typed(&alice_provider)
        .map_err(|e| e.code_name())?;
    assert_eq!(
        default_kp.lifetime_not_after() - default_kp.lifetime_not_before(),
        THIRTY_DAYS_SECS + PAST_SKEW_MARGIN_SECS
    );
    let custom_kp = alice
        .key_package_typed_with_lifetime(&alice_provider, Some(86_400))
        .map_err(|e| e.code_name())?;
    assert_eq!(
        custom_kp.lifetime_not_after() - custom_kp.lifetime_not_before(),
        86_400 + PAST_SKEW_MARGIN_SECS
    );
    let bad_zero = alice.key_package_typed_with_lifetime(&alice_provider, Some(0));
    match bad_zero {
        Err(err) => assert_eq!(err.code(), MlsErrorCode::LifetimeRangeInvalid),
        Ok(_) => return Err("expected LifetimeRangeInvalid for 0s lifetime".to_string()),
    }

    let mut alice_group =
        Group::create_with_cid(&alice_provider, &alice, "team:b09-wasm-evict")
            .map_err(|e| format!("{e:?}"))?;
    let add = alice_group
        .add_members(
            &alice_provider,
            &alice,
            vec![
                ghost
                    .key_package_typed(&ghost_provider)
                    .map_err(|e| e.code_name())?,
                bob.key_package_typed(&bob_provider)
                    .map_err(|e| e.code_name())?,
            ],
        )
        .map_err(|e| format!("{e:?}"))?;
    alice_group
        .merge_pending_commit(&mut alice_provider)
        .map_err(|e| format!("{e:?}"))?;
    let welcome = add.welcome().ok_or_else(|| "missing welcome".to_string())?;
    let mut bob_group = Group::join_with_welcome_typed(
        &bob_provider,
        &welcome,
        Some(alice_group.export_ratchet_tree()),
    )
    .map_err(|e| e.code_name())?;

    let ghost_hash = sha256(&ghost.signature_public_key());
    let missing_hash = vec![0xCD; 32];

    let mut evict = alice_group
        .commit_group_changes_with_signature_key_hashes_vec(
            &alice_provider,
            &alice,
            vec![],
            vec![ghost_hash.clone(), missing_hash.clone()],
            vec![],
            false,
        )
        .map_err(|e| format!("{e:?}"))?;
    assert!(evict.has_commit());
    assert_eq!(evict.removed_hashes_vec(), &[ghost_hash.clone()]);
    assert_eq!(evict.not_found_hashes_vec(), &[missing_hash]);
    let bundle = evict
        .commit_bundle()
        .ok_or_else(|| "expected commit bundle".to_string())?;
    alice_group
        .merge_pending_commit(&mut alice_provider)
        .map_err(|e| format!("{e:?}"))?;
    bob_group
        .process_message(&mut bob_provider, &bundle.commit())
        .map_err(|e| format!("{e:?}"))?;

    // Racing peer idempotency
    let race = bob_group
        .commit_group_changes_with_signature_key_hashes_vec(
            &bob_provider,
            &bob,
            vec![],
            vec![ghost_hash.clone()],
            vec![],
            false,
        )
        .map_err(|e| format!("{e:?}"))?;
    assert!(!race.has_commit());
    assert!(race.removed_hashes_vec().is_empty());
    assert_eq!(race.not_found_hashes_vec(), &[ghost_hash]);

    Ok(())
}

#[test]
fn wasm_b09_01_02_04_native_error_paths_no_readd_and_pending_commit_preservation(
) -> Result<(), String> {
    let alice_p = Provider::new();
    let mut alice_p = alice_p;
    let ghost_p = Provider::new();
    let absent_p = Provider::new();
    let new_dev_p = Provider::new();
    let mut bob_p = Provider::new();

    let alice = Identity::new(&alice_p, "alice").map_err(|e| format!("{e:?}"))?;
    let ghost = Identity::new(&ghost_p, "alice").map_err(|e| format!("{e:?}"))?;
    let absent = Identity::new(&absent_p, "alice").map_err(|e| format!("{e:?}"))?;
    let new_dev = Identity::new(&new_dev_p, "alice").map_err(|e| format!("{e:?}"))?;
    let bob = Identity::new(&bob_p, "bob").map_err(|e| format!("{e:?}"))?;

    let mut alice_group =
        Group::create_with_cid(&alice_p, &alice, "team:b09-wasm-guards")
            .map_err(|e| format!("{e:?}"))?;
    let add = alice_group
        .add_members(
            &alice_p,
            &alice,
            vec![
                ghost.key_package_typed(&ghost_p).map_err(|e| e.code_name())?,
                bob.key_package_typed(&bob_p).map_err(|e| e.code_name())?,
            ],
        )
        .map_err(|e| format!("{e:?}"))?;
    alice_group
        .merge_pending_commit(&mut alice_p)
        .map_err(|e| format!("{e:?}"))?;
    let welcome = add.welcome().ok_or_else(|| "missing welcome".to_string())?;
    let mut bob_group =
        Group::join_with_welcome_typed(&bob_p, &welcome, Some(alice_group.export_ratchet_tree()))
            .map_err(|e| e.code_name())?;

    let ghost_hash = sha256(&ghost.signature_public_key());
    let own_hash = sha256(&alice.signature_public_key());
    let absent_hash = sha256(&absent.signature_public_key());

    // B09-04: All ordinary error paths return Err(MlsError) natively without panicking!
    match alice_group.commit_group_changes_with_signature_key_hashes_vec(
        &alice_p,
        &alice,
        vec![],
        vec![vec![1, 2, 3]],
        vec![],
        false,
    ) {
        Err(err) => assert_eq!(err.code(), MlsErrorCode::SerializationError),
        Ok(_) => return Err("expected SerializationError for malformed hash".to_string()),
    }

    match alice_group.commit_group_changes_with_signature_key_hashes_vec(
        &alice_p,
        &alice,
        vec![],
        vec![own_hash],
        vec![],
        false,
    ) {
        Err(err) => assert_eq!(err.code(), MlsErrorCode::InvalidState),
        Ok(_) => return Err("expected InvalidState for own-leaf hash".to_string()),
    }

    match alice_group.commit_group_changes_with_signature_key_hashes_vec(
        &alice_p,
        &alice,
        vec!["alice".to_string()],
        vec![],
        vec![],
        false,
    ) {
        Err(err) => assert_eq!(err.code(), MlsErrorCode::InvalidState),
        Ok(_) => return Err("expected InvalidState for own-leaf user_id".to_string()),
    }

    match alice_group.commit_group_changes_with_signature_key_hashes_vec(
        &alice_p,
        &alice,
        vec![],
        vec![],
        vec![],
        false,
    ) {
        Err(err) => assert_eq!(err.code(), MlsErrorCode::InvalidState),
        Ok(_) => return Err("expected InvalidState for empty op".to_string()),
    }

    // Duplicate signature keys across two fresh KeyPackages in `add_members` trigger
    // OpenMLS CommitBuilder::build ValSem101 failure -> native-safe MlsErrorCode::CryptoError (no panic)
    let dup_kp1 = new_dev
        .key_package_typed(&new_dev_p)
        .map_err(|e| e.code_name())?;
    let dup_kp2 = new_dev
        .key_package_typed(&new_dev_p)
        .map_err(|e| e.code_name())?;
    match alice_group.commit_group_changes_with_signature_key_hashes_vec(
        &alice_p,
        &alice,
        vec![],
        vec![ghost_hash.clone()],
        vec![dup_kp1, dup_kp2],
        false,
    ) {
        Err(err) => assert_eq!(err.code(), MlsErrorCode::CryptoError),
        Ok(_) => return Err("expected CryptoError for duplicate signature keys in add_members".to_string()),
    }
    assert!(!alice_group.has_pending_commit());

    // B09-01: Reject re-adding present or absent target signer without mutating group
    let epoch_before = alice_group.epoch();
    match alice_group.commit_group_changes_with_signature_key_hashes_vec(
        &alice_p,
        &alice,
        vec![],
        vec![ghost_hash.clone()],
        vec![ghost.key_package_typed(&ghost_p).map_err(|e| e.code_name())?],
        false,
    ) {
        Err(err) => assert_eq!(err.code(), MlsErrorCode::InvalidState),
        Ok(_) => return Err("expected InvalidState when re-adding present target".to_string()),
    }
    assert_eq!(alice_group.epoch(), epoch_before);
    assert!(!alice_group.has_pending_commit());

    match alice_group.commit_group_changes_with_signature_key_hashes_vec(
        &alice_p,
        &alice,
        vec![],
        vec![absent_hash.clone()],
        vec![absent.key_package_typed(&absent_p).map_err(|e| e.code_name())?],
        false,
    ) {
        Err(err) => assert_eq!(err.code(), MlsErrorCode::InvalidState),
        Ok(_) => return Err("expected InvalidState when re-adding absent target".to_string()),
    }
    assert_eq!(alice_group.epoch(), epoch_before);
    assert!(!alice_group.has_pending_commit());

    // B09-02: Stage commit, reject mutating eviction, allow all-absent no-op, preserve original pending commit
    let first_commit = alice_group
        .self_update(&alice_p, &alice)
        .map_err(|e| format!("{e:?}"))?;
    assert!(alice_group.has_pending_commit());

    match alice_group.commit_group_changes_with_signature_key_hashes_vec(
        &alice_p,
        &alice,
        vec![],
        vec![ghost_hash.clone()],
        vec![],
        false,
    ) {
        Err(err) => assert_eq!(err.code(), MlsErrorCode::InvalidState),
        Ok(_) => return Err("expected InvalidState with unresolved pending commit".to_string()),
    }
    assert!(alice_group.has_pending_commit());

    let noop = alice_group
        .commit_group_changes_with_signature_key_hashes_vec(
            &alice_p,
            &alice,
            vec![],
            vec![absent_hash.clone()],
            vec![],
            false,
        )
        .map_err(|e| e.code_name())?;
    assert!(!noop.has_commit());
    assert_eq!(noop.not_found_hashes_vec(), &[absent_hash]);
    assert!(alice_group.has_pending_commit());

    // Merge original pending commit and verify bidirectional peer decryption
    alice_group
        .merge_pending_commit(&mut alice_p)
        .map_err(|e| format!("{e:?}"))?;
    bob_group
        .process_message(&mut bob_p, &first_commit.commit())
        .map_err(|e| format!("{e:?}"))?;
    let ct1 = alice_group
        .create_message(&alice_p, &alice, b"wasm-pending-ok")
        .map_err(|e| format!("{e:?}"))?;
    let dec1 = bob_group
        .process_message(&mut bob_p, &ct1)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(dec1.content().as_deref(), Some(b"wasm-pending-ok".as_slice()));

    // B09-01 positive case: evict ghost while adding a DIFFERENT signer of the SAME user ("alice")
    let mut composite = alice_group
        .commit_group_changes_with_signature_key_hashes_vec(
            &alice_p,
            &alice,
            vec![],
            vec![ghost_hash.clone()],
            vec![new_dev.key_package_typed(&new_dev_p).map_err(|e| e.code_name())?],
            false,
        )
        .map_err(|e| e.code_name())?;
    assert!(composite.has_commit());
    assert_eq!(composite.removed_hashes_vec(), &[ghost_hash]);
    let bundle = composite
        .commit_bundle()
        .ok_or_else(|| "missing composite bundle".to_string())?;
    let comp_welcome = bundle
        .welcome()
        .ok_or_else(|| "missing composite welcome".to_string())?;
    alice_group
        .merge_pending_commit(&mut alice_p)
        .map_err(|e| format!("{e:?}"))?;
    bob_group
        .process_message(&mut bob_p, &bundle.commit())
        .map_err(|e| format!("{e:?}"))?;
    let mut new_dev_group = Group::join_with_welcome_typed(
        &new_dev_p,
        &comp_welcome,
        Some(alice_group.export_ratchet_tree()),
    )
    .map_err(|e| e.code_name())?;
    assert_eq!(new_dev_group.epoch(), bob_group.epoch());
    let ct2 = new_dev_group
        .create_message(&new_dev_p, &new_dev, b"wasm-new-device")
        .map_err(|e| format!("{e:?}"))?;
    let dec2 = bob_group
        .process_message(&mut bob_p, &ct2)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(dec2.content().as_deref(), Some(b"wasm-new-device".as_slice()));

    Ok(())
}

