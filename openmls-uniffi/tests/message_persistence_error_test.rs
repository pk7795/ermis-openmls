use std::{error::Error, io, sync::Arc};

use openmls_uniffi::{Group, Identity, MlsError, Provider};

type TestPair = (
    Arc<Provider>,
    Arc<Identity>,
    Arc<Group>,
    Arc<Provider>,
    Arc<Group>,
);

fn create_group_pair(cid: &str) -> Result<TestPair, Box<dyn Error>> {
    let alice_provider = Arc::new(Provider::new());
    let bob_provider = Arc::new(Provider::new());
    let alice = Arc::new(Identity::new(alice_provider.clone(), "alice".to_string())?);
    let bob = Arc::new(Identity::new(bob_provider.clone(), "bob".to_string())?);
    let alice_group = Arc::new(Group::create_with_cid(
        alice_provider.clone(),
        alice.clone(),
        cid.to_string(),
    )?);

    let add_result = alice_group.add_members(
        alice_provider.clone(),
        alice.clone(),
        vec![bob.key_package(bob_provider.clone())?],
    )?;
    alice_group.merge_pending_commit(alice_provider.clone())?;

    let welcome = add_result
        .welcome
        .ok_or_else(|| io::Error::other("add member did not return a Welcome"))?;
    let bob_group = Arc::new(Group::join_with_welcome(
        bob_provider.clone(),
        welcome,
        Some(alice_group.export_ratchet_tree()),
    )?);

    Ok((alice_provider, alice, alice_group, bob_provider, bob_group))
}

#[test]
fn persisted_application_message_replay_is_distinct_from_invalid_message(
) -> Result<(), Box<dyn Error>> {
    let cid = "team:message-replay";
    let (alice_provider, alice, alice_group, bob_provider, bob_group) = create_group_pair(cid)?;
    let ciphertext =
        alice_group.create_message(alice_provider, alice, b"persist before cursor".to_vec())?;

    let processed = bob_group.process_message(bob_provider.clone(), ciphertext.clone())?;
    if processed.content.as_deref() != Some(b"persist before cursor".as_slice()) {
        return Err(io::Error::other("unexpected decrypted plaintext").into());
    }
    bob_group.save_state(bob_provider.clone())?;

    let reloaded = Group::load_from_storage(bob_provider.clone(), cid.to_string())?;
    let replay_error = match reloaded.process_message(bob_provider, ciphertext) {
        Ok(_) => return Err(io::Error::other("replayed ciphertext unexpectedly decrypted").into()),
        Err(error) => error,
    };

    assert!(matches!(replay_error, MlsError::MessageAlreadyConsumed));
    Ok(())
}

#[test]
fn deferred_application_message_can_be_reprocessed_until_group_state_is_saved(
) -> Result<(), Box<dyn Error>> {
    let cid = "team:deferred-message-replay";
    let (alice_provider, alice, alice_group, bob_provider, bob_group) = create_group_pair(cid)?;
    let ciphertext = alice_group.create_message(
        alice_provider,
        alice,
        b"plaintext-first transaction".to_vec(),
    )?;

    let processed = bob_group.process_message_deferred(bob_provider.clone(), ciphertext.clone())?;
    if processed.content.as_deref() != Some(b"plaintext-first transaction".as_slice()) {
        return Err(io::Error::other("unexpected deferred plaintext").into());
    }

    // Simulate a crash before the app database commit and explicit group save. Reloading from the
    // provider must retain the receiver key so the durable raw event can be processed again.
    let replay = Group::load_from_storage(bob_provider.clone(), cid.to_string())?;
    let replayed = replay.process_message_deferred(bob_provider.clone(), ciphertext.clone())?;
    if replayed.content.as_deref() != Some(b"plaintext-first transaction".as_slice()) {
        return Err(io::Error::other("deferred ciphertext did not replay").into());
    }

    replay.save_state(bob_provider.clone())?;
    let persisted = Group::load_from_storage(bob_provider.clone(), cid.to_string())?;
    let replay_error = match persisted.process_message(bob_provider, ciphertext) {
        Ok(_) => {
            return Err(io::Error::other("saved deferred ciphertext unexpectedly replayed").into())
        }
        Err(error) => error,
    };
    assert!(matches!(replay_error, MlsError::MessageAlreadyConsumed));
    Ok(())
}

#[test]
fn corrupted_application_message_maps_to_aead_decryption_error() -> Result<(), Box<dyn Error>> {
    let (alice_provider, alice, alice_group, bob_provider, bob_group) =
        create_group_pair("team:corrupted-message")?;
    let mut ciphertext =
        alice_group.create_message(alice_provider, alice, b"authenticated".to_vec())?;
    let last = ciphertext
        .last_mut()
        .ok_or_else(|| io::Error::other("ciphertext was empty"))?;
    *last ^= 0x01;

    let process_error = match bob_group.process_message(bob_provider, ciphertext) {
        Ok(_) => {
            return Err(io::Error::other("corrupted ciphertext unexpectedly decrypted").into())
        }
        Err(error) => error,
    };

    assert!(matches!(process_error, MlsError::AeadDecryptionError));
    Ok(())
}

#[test]
fn out_of_order_tolerance_128_and_too_distant_in_the_past_structured_error(
) -> Result<(), Box<dyn Error>> {
    let (alice_provider, alice, alice_group, bob_provider, bob_group) =
        create_group_pair("team:ooo-128")?;

    let mut ciphertexts = Vec::with_capacity(140);
    for idx in 0..140 {
        ciphertexts.push(alice_group.create_message(
            alice_provider.clone(),
            alice.clone(),
            format!("msg-{idx}").into_bytes(),
        )?);
    }

    // Decrypt generation 120 first; generation 0 is 120 behind (<= 128) so it must still decrypt!
    let p120 = bob_group.process_message(bob_provider.clone(), ciphertexts[120].clone())?;
    assert_eq!(p120.content.as_deref(), Some(b"msg-120".as_slice()));
    let p0 = bob_group.process_message(bob_provider.clone(), ciphertexts[0].clone())?;
    assert_eq!(p0.content.as_deref(), Some(b"msg-0".as_slice()));

    // Now decrypt generation 139; generation 1 is 138 behind (> 128) so it must return TooDistantInThePast!
    let p139 = bob_group.process_message(bob_provider.clone(), ciphertexts[139].clone())?;
    assert_eq!(p139.content.as_deref(), Some(b"msg-139".as_slice()));
    let err = match bob_group.process_message(bob_provider, ciphertexts[1].clone()) {
        Ok(_) => return Err(io::Error::other("generation 1 unexpectedly decrypted beyond tolerance 128").into()),
        Err(e) => e,
    };
    assert!(
        matches!(err, MlsError::TooDistantInThePast),
        "expected TooDistantInThePast, got {err:?}"
    );
    Ok(())
}

#[test]
fn max_past_epochs_16_and_structured_epoch_and_own_message_errors() -> Result<(), Box<dyn Error>> {
    let (alice_provider, alice, alice_group, bob_provider, bob_group) =
        create_group_pair("team:past-epochs-16")?;

    let early_msg =
        alice_group.create_message(alice_provider.clone(), alice.clone(), b"epoch-1-msg".to_vec())?;

    // Own-message decrypt maps cleanly to CannotDecryptOwnMessage
    let own_err = match alice_group.process_message(alice_provider.clone(), early_msg.clone()) {
        Ok(_) => return Err(io::Error::other("sender unexpectedly decrypted own message").into()),
        Err(e) => e,
    };
    assert!(
        matches!(own_err, MlsError::CannotDecryptOwnMessage),
        "expected CannotDecryptOwnMessage, got {own_err:?}"
    );

    // Advance 12 epochs (<= 16): Bob must still decrypt epoch-1 message
    for _ in 0..12 {
        let upd = alice_group.self_update(alice_provider.clone(), alice.clone())?;
        alice_group.merge_pending_commit(alice_provider.clone())?;
        bob_group.process_message(bob_provider.clone(), upd.commit)?;
    }
    let late_ok = bob_group.process_message(bob_provider.clone(), early_msg)?;
    assert_eq!(late_ok.content.as_deref(), Some(b"epoch-1-msg".as_slice()));

    // Create an epoch-13 message, then advance 17 more epochs (> 16) -> NoPastEpochData
    let ep13_msg =
        alice_group.create_message(alice_provider.clone(), alice.clone(), b"epoch-13-msg".to_vec())?;
    for _ in 0..17 {
        let upd = alice_group.self_update(alice_provider.clone(), alice.clone())?;
        alice_group.merge_pending_commit(alice_provider.clone())?;
        bob_group.process_message(bob_provider.clone(), upd.commit)?;
    }
    let past_err = match bob_group.process_message(bob_provider.clone(), ep13_msg) {
        Ok(_) => return Err(io::Error::other("message 17 epochs old unexpectedly decrypted").into()),
        Err(e) => e,
    };
    assert!(
        matches!(past_err, MlsError::NoPastEpochData),
        "expected NoPastEpochData, got {past_err:?}"
    );

    // Future-epoch message on Bob (before Bob merges Alice's next commit) -> WrongEpoch
    let future_commit = alice_group.self_update(alice_provider.clone(), alice.clone())?;
    alice_group.merge_pending_commit(alice_provider.clone())?;
    let future_msg =
        alice_group.create_message(alice_provider, alice, b"future-epoch-msg".to_vec())?;
    let wrong_epoch_err = match bob_group.process_message(bob_provider.clone(), future_msg) {
        Ok(_) => return Err(io::Error::other("future epoch message unexpectedly decrypted").into()),
        Err(e) => e,
    };
    assert!(
        matches!(wrong_epoch_err, MlsError::WrongEpoch),
        "expected WrongEpoch, got {wrong_epoch_err:?}"
    );
    // Cleanly suppress unused warning
    let _ = future_commit;
    Ok(())
}
