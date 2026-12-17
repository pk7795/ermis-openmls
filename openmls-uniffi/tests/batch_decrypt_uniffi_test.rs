use std::sync::Arc;

use openmls_uniffi::{Group, Identity, MessageType, Provider};

#[test]
fn uniffi_batch_decrypt_and_save_group_states_batch_round_trip(
) -> Result<(), Box<dyn std::error::Error>> {
    let unique = format!(
        "uniffi_batch_{}_{}.sqlite",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    );
    let bob_db = std::env::temp_dir().join(unique);
    let bob_db_str = bob_db.to_string_lossy().to_string();

    let alice_provider = Arc::new(Provider::new());
    let bob_provider = Arc::new(Provider::new_with_path(bob_db_str.clone())?);
    let alice_id = Arc::new(Identity::new(alice_provider.clone(), "alice-u".to_string())?);
    let bob_id = Arc::new(Identity::new(bob_provider.clone(), "bob-u".to_string())?);

    let mut alice_groups = Vec::new();
    let mut bob_groups = Vec::new();
    let mut first_ciphertexts = Vec::new();

    for idx in 0..4 {
        let cid = format!("team:uniffi-batch-{idx}");
        let ag = Arc::new(Group::create_with_cid(
            alice_provider.clone(),
            alice_id.clone(),
            cid,
        )?);
        let kp = bob_id.key_package(bob_provider.clone())?;
        let commit = ag.add_members(alice_provider.clone(), alice_id.clone(), vec![kp])?;
        ag.merge_pending_commit(alice_provider.clone())?;
        let welcome = commit.welcome.ok_or("expected welcome bytes")?;
        let tree = ag.export_ratchet_tree();
        let bg = Arc::new(Group::join_with_welcome(
            bob_provider.clone(),
            welcome,
            Some(tree),
        )?);

        let mut cts = Vec::new();
        for m in 0..5 {
            cts.push(ag.create_message(
                alice_provider.clone(),
                alice_id.clone(),
                format!("u-{idx}-{m}").into_bytes(),
            )?);
        }
        first_ciphertexts.push(cts[0].clone());

        let out = bg.decrypt_application_batch_deferred(cts)?;
        assert_eq!(out.failed_index, None);
        assert_eq!(out.messages.len(), 5);
        for (m, processed) in out.messages.iter().enumerate() {
            assert_eq!(processed.message_type, MessageType::ApplicationMessage);
            assert_eq!(
                processed.content.as_deref(),
                Some(format!("u-{idx}-{m}").as_bytes())
            );
        }

        alice_groups.push(ag);
        bob_groups.push(bg);
    }

    bob_provider.save_group_states_batch(bob_groups.clone())?;
    drop(bob_groups);
    drop(bob_provider);

    let reopened = Arc::new(Provider::new_with_path(bob_db_str.clone())?);
    for idx in 0..4 {
        let reloaded = Arc::new(Group::load_from_storage(
            reopened.clone(),
            format!("team:uniffi-batch-{idx}"),
        )?);
        let replay = reloaded.decrypt_application_batch_deferred(vec![first_ciphertexts[idx].clone()])?;
        assert_eq!(replay.failed_index, Some(0));
        assert_eq!(replay.error_code.as_deref(), Some("MessageAlreadyConsumed"));

        let next_ct = alice_groups[idx].create_message(
            alice_provider.clone(),
            alice_id.clone(),
            format!("after-{idx}").into_bytes(),
        )?;
        let next = reloaded.decrypt_application_batch_deferred(vec![next_ct])?;
        assert_eq!(next.failed_index, None);
        assert_eq!(
            next.messages[0].content.as_deref(),
            Some(format!("after-{idx}").as_bytes())
        );
    }

    drop(reopened);
    let _ = std::fs::remove_file(&bob_db);
    let _ = std::fs::remove_file(format!("{bob_db_str}-wal"));
    let _ = std::fs::remove_file(format!("{bob_db_str}-shm"));

    Ok(())
}
