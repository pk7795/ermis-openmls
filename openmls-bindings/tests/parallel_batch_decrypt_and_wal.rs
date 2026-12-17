use std::sync::Arc;

use openmls_bindings_core::{Group, Identity, MessageType, MlsError, Provider};
use rusqlite::Connection;

fn setup_two_party_group(
    alice_provider: &Provider,
    alice_id: &Identity,
    bob_provider: &Provider,
    bob_id: &Identity,
    cid: &str,
) -> Result<(Group, Group), Box<dyn std::error::Error>> {
    let alice_group = Group::create_with_cid(alice_provider, alice_id, cid.to_string())?;
    let bob_kp = bob_id.key_package(bob_provider)?;
    let commit = alice_group.add_members(alice_provider, alice_id, vec![bob_kp])?;
    alice_group.merge_pending_commit(alice_provider)?;
    let welcome = commit
        .welcome
        .ok_or("expected welcome bytes when adding bob")?;
    let tree = alice_group.export_ratchet_tree();
    let bob_group = Group::join_with_welcome(bob_provider, welcome, Some(tree))?;
    Ok((alice_group, bob_group))
}

#[test]
fn sqlite_wal_mode_enabled_and_batch_save_rolls_back_atomically(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("wal_batch.sqlite");
    let db_path_str = db_path.to_string_lossy().to_string();

    let provider = Provider::new_with_path(db_path_str.clone())?;
    let alice = Identity::new(&provider, "alice-wal".to_string())?;
    let g1 = Group::create_with_cid(&provider, &alice, "team:wal-1".to_string())?;
    let g2 = Group::create_with_cid(&provider, &alice, "team:wal-2".to_string())?;
    let g3 = Group::create_with_cid(&provider, &alice, "team:wal-3".to_string())?;

    let conn = Connection::open(&db_path)?;
    let journal_mode: String = conn.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    assert_eq!(
        journal_mode.to_ascii_lowercase(),
        "wal",
        "file-backed SQLite provider must enable WAL mode"
    );

    conn.execute_batch(
        "CREATE TABLE qa_batch_writes (group_id BLOB NOT NULL, data_type TEXT NOT NULL);
         CREATE TRIGGER qa_observe_batch AFTER INSERT ON openmls_group_data
           BEGIN INSERT INTO qa_batch_writes VALUES (NEW.group_id, NEW.data_type); END;
         CREATE TRIGGER qa_fail_batch BEFORE INSERT ON openmls_group_data
           WHEN NEW.data_type = 'message_secrets'
             AND (SELECT COUNT(*) FROM qa_batch_writes WHERE data_type = 'message_secrets') >= 1
           BEGIN SELECT RAISE(ABORT, 'QA batch fault'); END;",
    )?;

    let failed = provider.save_group_states_batch(&[&g1, &g2, &g3]);
    assert!(
        failed.is_err(),
        "save_group_states_batch must fail when any group write fails"
    );

    let escaped: i64 =
        conn.query_row("SELECT COUNT(*) FROM qa_batch_writes", [], |row| row.get(0))?;
    assert_eq!(
        0, escaped,
        "SAVEPOINT must roll back earlier group writes inside save_group_states_batch"
    );

    conn.execute_batch("DROP TRIGGER qa_fail_batch")?;
    provider.save_group_states_batch(&[&g1, &g2, &g3])?;

    let committed: i64 =
        conn.query_row("SELECT COUNT(*) FROM qa_batch_writes", [], |row| row.get(0))?;
    assert!(
        committed >= 3,
        "successful batch commit must persist all groups"
    );

    // Reload from a brand-new Provider handle against the same WAL SQLite file.
    let reopened = Provider::new_with_path(db_path_str)?;
    for cid in ["team:wal-1", "team:wal-2", "team:wal-3"] {
        let reloaded = Group::load_from_storage(&reopened, cid.to_string())?;
        assert_eq!(reloaded.cid()?, cid);
    }

    Ok(())
}

#[test]
fn parallel_four_threads_twenty_groups_lock_free_batch_decrypt_and_batch_save(
) -> Result<(), Box<dyn std::error::Error>> {
    const GROUP_COUNT: usize = 20;
    const MSGS_PER_GROUP: usize = 25;
    const THREADS: usize = 4;

    let tmp = tempfile::tempdir()?;
    let bob_db = tmp.path().join("bob_parallel.sqlite");
    let bob_db_str = bob_db.to_string_lossy().to_string();

    let alice_provider = Provider::new();
    let bob_provider = Provider::new_with_path(bob_db_str.clone())?;
    let alice_id = Identity::new(&alice_provider, "alice-par".to_string())?;
    let bob_id = Identity::new(&bob_provider, "bob-par".to_string())?;

    let mut alice_groups = Vec::with_capacity(GROUP_COUNT);
    let mut bob_groups = Vec::with_capacity(GROUP_COUNT);
    let mut batches: Vec<Vec<Vec<u8>>> = Vec::with_capacity(GROUP_COUNT);
    let mut expected_plaintexts: Vec<Vec<Vec<u8>>> = Vec::with_capacity(GROUP_COUNT);

    for g_idx in 0..GROUP_COUNT {
        let cid = format!("team:parallel-{g_idx:02}");
        let (ag, bg) = setup_two_party_group(
            &alice_provider,
            &alice_id,
            &bob_provider,
            &bob_id,
            &cid,
        )?;
        let mut cts = Vec::with_capacity(MSGS_PER_GROUP);
        let mut pts = Vec::with_capacity(MSGS_PER_GROUP);
        for m_idx in 0..MSGS_PER_GROUP {
            let pt = format!("g{g_idx:02}-msg-{m_idx:03}").into_bytes();
            let ct = ag.create_message(&alice_provider, &alice_id, pt.clone())?;
            cts.push(ct);
            pts.push(pt);
        }
        alice_groups.push(ag);
        bob_groups.push(Arc::new(bg));
        batches.push(cts);
        expected_plaintexts.push(pts);
    }

    // Hold a concurrent read/write cycle across 4 threads doing pure lock-free batch decrypts.
    let per_thread = GROUP_COUNT / THREADS;
    let results: Result<Vec<(usize, Vec<Vec<u8>>)>, String> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(THREADS);
        for t in 0..THREADS {
            let start = t * per_thread;
            let end = start + per_thread;
            let group_slice: Vec<Arc<Group>> = bob_groups[start..end].to_vec();
            let batch_slice: Vec<Vec<Vec<u8>>> = batches[start..end].to_vec();
            handles.push(scope.spawn(move || {
                let mut local = Vec::with_capacity(end - start);
                for (offset, (group, cts)) in
                    group_slice.into_iter().zip(batch_slice.into_iter()).enumerate()
                {
                    let output = group
                        .decrypt_application_batch_deferred(cts)
                        .map_err(|e| format!("group {} failed: {e}", start + offset))?;
                    if output.failed_index.is_some() {
                        return Err(format!(
                            "group {} had partial failure {:?} ({:?})",
                            start + offset,
                            output.failed_index,
                            output.error_code
                        ));
                    }
                    let mut decrypted = Vec::with_capacity(output.messages.len());
                    for msg in output.messages {
                        if msg.message_type != MessageType::ApplicationMessage {
                            return Err("unexpected message_type".to_string());
                        }
                        let bytes = msg
                            .content
                            .ok_or_else(|| "missing application content".to_string())?;
                        decrypted.push(bytes);
                    }
                    local.push((start + offset, decrypted));
                }
                Ok::<_, String>(local)
            }));
        }

        let mut merged = Vec::with_capacity(GROUP_COUNT);
        for handle in handles {
            let chunk = handle
                .join()
                .map_err(|_| "worker thread panicked".to_string())??;
            merged.extend(chunk);
        }
        Ok(merged)
    });

    let mut decrypted_by_group = results.map_err(|e| format!("parallel decrypt failed: {e}"))?;
    decrypted_by_group.sort_by_key(|(idx, _)| *idx);
    assert_eq!(decrypted_by_group.len(), GROUP_COUNT);
    for (g_idx, pts) in decrypted_by_group {
        assert_eq!(
            pts, expected_plaintexts[g_idx],
            "plaintext mismatch in group {g_idx}"
        );
    }

    // Persist all 20 mutated groups atomically in ONE SQLite SAVEPOINT.
    let group_refs: Vec<&Group> = bob_groups.iter().map(|g| g.as_ref()).collect();
    bob_provider.save_group_states_batch(&group_refs)?;

    // Reload from a fresh SQLite Provider handle and verify forward secrecy + next message continuity.
    drop(bob_groups);
    drop(bob_provider);
    let reopened_bob = Provider::new_with_path(bob_db_str)?;
    for g_idx in 0..GROUP_COUNT {
        let cid = format!("team:parallel-{g_idx:02}");
        let reloaded = Group::load_from_storage(&reopened_bob, cid)?;

        // Replaying message 0 must fail with MessageAlreadyConsumed (ratchet persisted durably).
        let replay = reloaded.decrypt_application_batch_deferred(vec![batches[g_idx][0].clone()])?;
        assert_eq!(replay.messages.len(), 0);
        assert_eq!(replay.failed_index, Some(0));
        assert_eq!(replay.error_code.as_deref(), Some("MessageAlreadyConsumed"));

        // Fresh post-reload message from Alice must decrypt cleanly.
        let follow_up_pt = format!("g{g_idx:02}-post-reload").into_bytes();
        let follow_up_ct =
            alice_groups[g_idx].create_message(&alice_provider, &alice_id, follow_up_pt.clone())?;
        let follow_up_out = reloaded.decrypt_application_batch_deferred(vec![follow_up_ct])?;
        assert_eq!(follow_up_out.failed_index, None);
        assert_eq!(follow_up_out.messages.len(), 1);
        assert_eq!(
            follow_up_out.messages[0].content.as_deref(),
            Some(follow_up_pt.as_slice())
        );
    }

    Ok(())
}

#[test]
fn batch_decrypt_preserves_prefix_on_corrupt_item_and_rejects_commit_without_mutating_epoch(
) -> Result<(), Box<dyn std::error::Error>> {
    let alice_provider = Provider::new();
    let bob_provider = Provider::new();
    let alice_id = Identity::new(&alice_provider, "alice-err".to_string())?;
    let bob_id = Identity::new(&bob_provider, "bob-err".to_string())?;

    let (alice_group, bob_group) = setup_two_party_group(
        &alice_provider,
        &alice_id,
        &bob_provider,
        &bob_id,
        "team:partial-error",
    )?;

    let mut cts = Vec::new();
    for i in 0..5 {
        cts.push(alice_group.create_message(
            &alice_provider,
            &alice_id,
            format!("ok-{i}").into_bytes(),
        )?);
    }
    let ct_after_corrupt = alice_group.create_message(
        &alice_provider,
        &alice_id,
        b"after-corrupt".to_vec(),
    )?;
    // Insert malformed bytes at index 5 and a valid message at index 6.
    cts.push(vec![0xFF, 0x00, 0xDE, 0xAD]);
    cts.push(ct_after_corrupt.clone());

    let out = bob_group.decrypt_application_batch_deferred(cts)?;
    assert_eq!(out.messages.len(), 5, "healthy prefix must be returned");
    assert_eq!(out.failed_index, Some(5));
    assert_eq!(out.error_code.as_deref(), Some("DeserializationError"));

    // Message 6 (never attempted in the stopped batch) must still decrypt cleanly!
    let next = bob_group.decrypt_application_batch_deferred(vec![ct_after_corrupt])?;
    assert_eq!(next.failed_index, None);
    assert_eq!(next.messages.len(), 1);
    assert_eq!(
        next.messages[0].content.as_deref(),
        Some(b"after-corrupt".as_slice())
    );

    // Now test Commit message embedded in batch: must stop before Commit without touching epoch.
    let epoch_before = bob_group.epoch();
    let pre_commit_0 =
        alice_group.create_message(&alice_provider, &alice_id, b"pre-0".to_vec())?;
    let pre_commit_1 =
        alice_group.create_message(&alice_provider, &alice_id, b"pre-1".to_vec())?;
    let commit_bundle = alice_group.self_update(&alice_provider, &alice_id)?;
    alice_group.merge_pending_commit(&alice_provider)?;

    let mixed_out = bob_group.decrypt_application_batch_deferred(vec![
        pre_commit_0,
        pre_commit_1,
        commit_bundle.commit.clone(),
    ])?;
    assert_eq!(mixed_out.messages.len(), 2);
    assert_eq!(mixed_out.failed_index, Some(2));
    assert_eq!(
        mixed_out.error_code.as_deref(),
        Some(MlsError::InvalidMessage.variant_name())
    );
    assert_eq!(
        bob_group.epoch(),
        epoch_before,
        "Commit must not mutate group epoch inside application batch helper"
    );

    // Bob can still process that Commit normally through process_message.
    let commit_processed = bob_group.process_message(&bob_provider, commit_bundle.commit)?;
    assert_eq!(commit_processed.message_type, MessageType::Commit);
    assert_eq!(bob_group.epoch(), epoch_before + 1);

    Ok(())
}
