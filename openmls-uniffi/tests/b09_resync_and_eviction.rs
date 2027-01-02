use std::sync::Arc;

use openmls_uniffi::*;

const THIRTY_DAYS_SECS: u64 = 30 * 24 * 60 * 60;
const PAST_SKEW_MARGIN_SECS: u64 = 60 * 60;

fn sha256(bytes: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).to_vec()
}

#[test]
fn uniffi_b09_resync_metadata_eviction_and_kp_lifetime() -> Result<(), Box<dyn std::error::Error>> {
    let alice_d1_p = Arc::new(Provider::new());
    let alice_ghost_p = Arc::new(Provider::new());
    let bob_p = Arc::new(Provider::new());

    let alice_d1 = Arc::new(Identity::new(alice_d1_p.clone(), "alice".to_string())?);
    let alice_d1_bytes = alice_d1.to_bytes()?;
    let alice_ghost = Arc::new(Identity::new(alice_ghost_p.clone(), "alice".to_string())?);
    let bob = Arc::new(Identity::new(bob_p.clone(), "bob".to_string())?);

    // KP default 30d + custom lifetime
    let default_kp = alice_d1.key_package(alice_d1_p.clone())?;
    assert_eq!(
        default_kp.lifetime_not_after() - default_kp.lifetime_not_before(),
        THIRTY_DAYS_SECS + PAST_SKEW_MARGIN_SECS
    );
    let custom_kp = alice_d1.key_package_with_lifetime(alice_d1_p.clone(), Some(86_400))?;
    assert_eq!(
        custom_kp.lifetime_not_after() - custom_kp.lifetime_not_before(),
        86_400 + PAST_SKEW_MARGIN_SECS
    );

    let alice_group = Arc::new(Group::create_with_cid(
        alice_d1_p.clone(),
        alice_d1.clone(),
        "team:b09-uniffi".to_string(),
    )?);
    let add = alice_group.add_members(
        alice_d1_p.clone(),
        alice_d1.clone(),
        vec![
            alice_ghost.key_package(alice_ghost_p.clone())?,
            bob.key_package(bob_p.clone())?,
        ],
    )?;
    alice_group.merge_pending_commit(alice_d1_p.clone())?;
    let welcome = add.welcome.ok_or("expected welcome")?;
    let bob_group = Arc::new(Group::join_with_welcome(
        bob_p.clone(),
        welcome,
        Some(alice_group.export_ratchet_tree()),
    )?);

    // External Commit Resync (same signer)
    let old_leaf = alice_group.own_leaf_index();
    let gi = bob_group.export_group_info(bob_p.clone(), bob.clone(), true)?;
    let resync_p = Arc::new(Provider::new());
    let restored = Arc::new(Identity::from_bytes(resync_p.clone(), alice_d1_bytes)?);
    let resync = join_external_with_policy(resync_p.clone(), restored.clone(), gi, None, true)?;
    assert!(resync.is_resync);
    assert_eq!(resync.removed_own_leaf_index, Some(old_leaf));
    bob_group.process_message(bob_p.clone(), resync.commit)?;

    // Fresh External Join (new signer)
    let fresh_p = Arc::new(Provider::new());
    let carol = Arc::new(Identity::new(fresh_p.clone(), "carol".to_string())?);
    let gi2 = bob_group.export_group_info(bob_p.clone(), bob.clone(), true)?;
    let fresh = join_external(fresh_p, carol, gi2, None)?;
    assert!(!fresh.is_resync);
    assert_eq!(fresh.removed_own_leaf_index, None);
    bob_group.process_message(bob_p.clone(), fresh.commit)?;

    // Ghost signature-key-hash eviction + idempotency
    let ghost_hash = sha256(&alice_ghost.signature_public_key());
    let evict = bob_group.commit_group_changes_with_signature_key_hashes(
        bob_p.clone(),
        bob.clone(),
        vec![],
        vec![ghost_hash.clone()],
        vec![],
        false,
    )?;
    assert!(evict.commit_bundle.is_some());
    assert_eq!(evict.removed_hashes, vec![ghost_hash.clone()]);
    assert!(evict.not_found_hashes.is_empty());
    bob_group.merge_pending_commit(bob_p.clone())?;

    let second = bob_group.commit_group_changes_with_signature_key_hashes(
        bob_p.clone(),
        bob.clone(),
        vec![],
        vec![ghost_hash.clone()],
        vec![],
        false,
    )?;
    assert!(second.commit_bundle.is_none());
    assert!(second.removed_hashes.is_empty());
    assert_eq!(second.not_found_hashes, vec![ghost_hash]);

    Ok(())
}
