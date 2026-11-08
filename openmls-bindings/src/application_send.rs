//! Crash-safe application encryption. The journal and sender ratchet use one
//! provider connection/transaction; no operation spans a transport callback.
use crate::{ApplicationSendArtifact, Identity, MlsError, Provider};
use openmls::group::{GroupId, MlsGroup};
use openmls_traits::OpenMlsProvider;
use rusqlite::{params, OptionalExtension};
use sha2::{Digest, Sha256};
use tls_codec::Serialize;

const MAX_PLAINTEXT: usize = 1_048_576;
const MAX_AAD: usize = 65_536;
const MAX_PENDING: i64 = 2048;
const MAX_PENDING_BYTES: i64 = 64 * 1024 * 1024;

fn valid_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn valid_operation(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
fn schema(conn: &rusqlite::Connection) -> crate::MlsResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS openmls_application_sends_v1 (
        operation_id TEXT PRIMARY KEY, signer BLOB NOT NULL, scope TEXT NOT NULL,
        group_id BLOB NOT NULL, plaintext_hash BLOB NOT NULL, aad_hash BLOB NOT NULL,
        epoch TEXT NOT NULL, ciphertext BLOB, ciphertext_hash BLOB NOT NULL);
        CREATE INDEX IF NOT EXISTS openmls_application_sends_pending_v1
          ON openmls_application_sends_v1(operation_id) WHERE ciphertext IS NOT NULL;",
    )
    .map_err(|_| MlsError::StorageError)
}
struct Saved {
    signer: Vec<u8>,
    scope: String,
    group_id: Vec<u8>,
    plaintext_hash: Vec<u8>,
    aad_hash: Vec<u8>,
    epoch: String,
    ciphertext: Option<Vec<u8>>,
    ciphertext_hash: Vec<u8>,
}
fn load(conn: &rusqlite::Connection, operation: &str) -> crate::MlsResult<Option<Saved>> {
    conn.query_row(
        "SELECT signer,scope,group_id,plaintext_hash,aad_hash,epoch,ciphertext,ciphertext_hash
        FROM openmls_application_sends_v1 WHERE operation_id=?1",
        [operation],
        |r| {
            Ok(Saved {
                signer: r.get(0)?,
                scope: r.get(1)?,
                group_id: r.get(2)?,
                plaintext_hash: r.get(3)?,
                aad_hash: r.get(4)?,
                epoch: r.get(5)?,
                ciphertext: r.get(6)?,
                ciphertext_hash: r.get(7)?,
            })
        },
    )
    .optional()
    .map_err(|_| MlsError::StorageError)
}
fn artifact(saved: &Saved) -> crate::MlsResult<ApplicationSendArtifact> {
    let ciphertext = saved.ciphertext.as_ref().ok_or(MlsError::InvalidState)?;
    let epoch: u64 = saved
        .epoch
        .parse()
        .map_err(|_| MlsError::StorageCorruption)?;
    if epoch.to_string() != saved.epoch
        || ciphertext.is_empty()
        || ciphertext.len() > MAX_PLAINTEXT + MAX_AAD + 65536
        || Sha256::digest(ciphertext).as_slice() != saved.ciphertext_hash
    {
        return Err(MlsError::StorageCorruption);
    }
    Ok(ApplicationSendArtifact {
        ciphertext: ciphertext.clone(),
        epoch,
    })
}

impl Identity {
    /// Read-only recovery never authorizes a new ratchet when a journal is absent.
    pub fn recover_application_send(
        &self,
        provider: &Provider,
        operation_id: String,
        scope: String,
    ) -> crate::MlsResult<Option<ApplicationSendArtifact>> {
        if !valid_operation(&operation_id) || !valid_digest(&scope) {
            return Err(MlsError::SerializationError);
        }
        let guard = provider.lock()?;
        let conn = guard.storage().connection();
        let exists: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='openmls_application_sends_v1' AND type='table')",[],|r|r.get(0))
            .map_err(|_| MlsError::StorageError)?;
        if !exists {
            return Ok(None);
        }
        let Some(saved) = load(conn, &operation_id.to_ascii_lowercase())? else {
            return Ok(None);
        };
        if saved.signer != self.signature_public_key() || saved.scope != scope {
            return Err(MlsError::InvalidState);
        }
        artifact(&saved).map(Some)
    }

    /// A successful return proves ciphertext and the matching sender state committed together.
    pub fn prepare_application_send(
        &self,
        provider: &Provider,
        operation_id: String,
        scope: String,
        expected_provider_id: String,
        group_id: Vec<u8>,
        plaintext: Vec<u8>,
        aad: Vec<u8>,
    ) -> crate::MlsResult<ApplicationSendArtifact> {
        if !valid_operation(&operation_id)
            || !valid_digest(&scope)
            || !valid_digest(&expected_provider_id)
            || group_id.is_empty()
            || group_id.len() > 255
            || plaintext.is_empty()
            || plaintext.len() > MAX_PLAINTEXT
            || aad.len() > MAX_AAD
        {
            return Err(MlsError::SerializationError);
        }
        let operation = operation_id.to_ascii_lowercase();
        let guard = provider.lock()?;
        if guard.key_package_upload_provider_id()? != expected_provider_id {
            return Err(MlsError::InvalidState);
        }
        guard.transaction(|native| {
            let conn = native.storage().connection();
            schema(conn)?;
            let plaintext_hash = Sha256::digest(&plaintext).to_vec();
            let aad_hash = Sha256::digest(&aad).to_vec();
            if let Some(saved) = load(conn,&operation)? {
                if saved.signer != self.signature_public_key() || saved.scope != scope || saved.group_id != group_id ||
                    saved.plaintext_hash != plaintext_hash || saved.aad_hash != aad_hash { return Err(MlsError::InvalidState); }
                return artifact(&saved);
            }
            let (pending, bytes): (i64,i64) = conn.query_row("SELECT count(*),coalesce(sum(length(ciphertext)),0)
                FROM openmls_application_sends_v1 WHERE ciphertext IS NOT NULL",[],|r|Ok((r.get(0)?,r.get(1)?)))
                .map_err(|_| MlsError::StorageError)?;
            if pending >= MAX_PENDING || bytes + plaintext.len() as i64 + aad.len() as i64 + 65536 > MAX_PENDING_BYTES {
                return Err(MlsError::StorageError);
            }
            #[cfg(test)] crash_at("before_encrypt");
            // Use a transaction-local group: rollback never leaves a mutated live handle.
            let mut group = MlsGroup::load(native.storage(),&GroupId::from_slice(&group_id))
                .map_err(|_| MlsError::StorageError)?.ok_or(MlsError::GroupNotFound)?;
            if !group.is_active() || group.members().find(|m|m.index==group.own_leaf_index())
                .map(|m|m.signature_key!=self.signature_public_key()).unwrap_or(true) { return Err(MlsError::InvalidState); }
            let epoch = group.epoch().as_u64();
            group.set_aad(aad.clone());
            let message = group.create_message(native,&self.keypair,&plaintext).map_err(|_|MlsError::InvalidState)?;
            let ciphertext = message.tls_serialize_detached().map_err(|_|MlsError::SerializationError)?;
            group.store(native.storage()).map_err(|_|MlsError::StorageError)?;
            #[cfg(test)] crash_at("after_sender_state");
            let hash = Sha256::digest(&ciphertext).to_vec();
            conn.execute("INSERT INTO openmls_application_sends_v1(operation_id,signer,scope,group_id,plaintext_hash,aad_hash,epoch,ciphertext,ciphertext_hash)
                VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",params![operation,self.signature_public_key(),scope,group_id,plaintext_hash,aad_hash,epoch.to_string(),ciphertext,hash])
                .map_err(|_|MlsError::StorageError)?;
            #[cfg(test)] crash_at("after_journal");
            let saved = load(conn,&operation)?.ok_or(MlsError::StorageError)?;
            artifact(&saved)
        }).map(|value| { #[cfg(test)] crash_at("after_commit"); value })
    }

    /// Only a validated terminal product disposition may call this: canonical
    /// acceptance plus durable message publication, or cancellation proven to
    /// precede the durable HTTP-dispatch marker. A canceled in-flight/unknown
    /// operation must retain its artifact until canonical reconciliation.
    /// Keep a small immutable UUID tombstone: a terminal operation can never ratchet again.
    pub fn retire_application_send(
        &self,
        provider: &Provider,
        operation_id: String,
        scope: String,
        ciphertext_hash: Vec<u8>,
    ) -> crate::MlsResult<()> {
        if !valid_operation(&operation_id) || !valid_digest(&scope) || ciphertext_hash.len() != 32 {
            return Err(MlsError::SerializationError);
        }
        let guard = provider.lock()?;
        guard.transaction(|native| {
            let conn = native.storage().connection();
            let operation = operation_id.to_ascii_lowercase();
            let saved = load(conn, &operation)?.ok_or(MlsError::InvalidState)?;
            if saved.scope != scope
                || saved.signer != self.signature_public_key()
                || saved.ciphertext_hash != ciphertext_hash
            {
                return Err(MlsError::InvalidState);
            }
            if saved.ciphertext.is_some() {
                artifact(&saved)?;
            }
            conn.execute(
                "UPDATE openmls_application_sends_v1 SET ciphertext=NULL WHERE operation_id=?1",
                [operation],
            )
            .map_err(|_| MlsError::StorageError)?;
            Ok(())
        })
    }
}

#[cfg(test)]
fn crash_at(stage: &str) {
    if std::env::var("OPENMLS_APPLICATION_SEND_TEST_CRASH").as_deref() == Ok(stage) {
        std::process::exit(74);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Group, KeyPackage};
    use std::{error::Error, sync::Arc};
    const OP: &str = "01234567-1234-4000-8000-123456789abc";
    const CID: &str = "team:application-send-qa";
    fn scope() -> String {
        "a".repeat(64)
    }
    fn setup(path: &str) -> Result<(Provider, Identity, Provider, Group), Box<dyn Error>> {
        let p = Provider::new_with_path(path.into())?;
        let i = Identity::new(&p, "sender".into())?;
        p.store_identity(i.user_id(), i.to_bytes()?)?;
        let peer = Provider::new();
        let pi = Identity::new(&peer, "peer".into())?;
        let group = Group::create_with_cid(&p, &i, CID.into())?;
        let kp = pi.key_package(&peer)?.to_bytes()?;
        let welcome = group
            .add_members(&p, &i, vec![KeyPackage::from_bytes(kp)?])?
            .welcome
            .ok_or("welcome")?;
        group.merge_pending_commit(&p)?;
        group.save_state(&p)?;
        let receiver = Group::join_with_welcome(&peer, welcome, None)?;
        Ok((p, i, peer, receiver))
    }
    fn prepare(p: &Provider, i: &Identity) -> crate::MlsResult<ApplicationSendArtifact> {
        i.prepare_application_send(
            p,
            OP.into(),
            scope(),
            p.key_package_upload_provider_id()?,
            CID.as_bytes().to_vec(),
            b"QA-durable-application".to_vec(),
            b"QA-aad".to_vec(),
        )
    }
    #[test]
    fn exact_bytes_reopen_replay_and_peer_decrypt() -> Result<(), Box<dyn Error>> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("provider.db");
        let (p, i, peer, receiver) = setup(path.to_str().unwrap())?;
        let first = prepare(&p, &i)?;
        assert_eq!(prepare(&p, &i)?, first);
        drop(i);
        drop(p);
        let p = Provider::new_with_path(path.to_string_lossy().into())?;
        let i = Identity::from_bytes(&p, p.load_identity()?.ok_or("identity")?)?;
        assert_eq!(prepare(&p, &i)?, first);
        assert_eq!(
            i.recover_application_send(&p, OP.into(), scope())?,
            Some(first.clone())
        );
        let decoded = receiver.process_message(&peer, first.ciphertext)?;
        assert_eq!(decoded.content, Some(b"QA-durable-application".to_vec()));
        Ok(())
    }
    #[test]
    fn foreign_scope_payload_aad_provider_and_signer_fail_closed() -> Result<(), Box<dyn Error>> {
        let tmp = tempfile::tempdir()?;
        let (p, i, _, _) = setup(tmp.path().join("p.db").to_str().unwrap())?;
        let first = prepare(&p, &i)?;
        let provider = p.key_package_upload_provider_id()?;
        for (s, id, plain, aad) in [
            (
                "b".repeat(64),
                provider.clone(),
                b"QA-durable-application".to_vec(),
                b"QA-aad".to_vec(),
            ),
            (
                scope(),
                "b".repeat(64),
                b"QA-durable-application".to_vec(),
                b"QA-aad".to_vec(),
            ),
            (
                scope(),
                provider.clone(),
                b"different".to_vec(),
                b"QA-aad".to_vec(),
            ),
            (
                scope(),
                provider.clone(),
                b"QA-durable-application".to_vec(),
                b"different".to_vec(),
            ),
        ] {
            assert!(i
                .prepare_application_send(&p, OP.into(), s, id, CID.as_bytes().to_vec(), plain, aad)
                .is_err());
        }
        let other = Identity::new(&p, "other".into())?;
        assert!(other
            .recover_application_send(&p, OP.into(), scope())
            .is_err());
        assert_eq!(prepare(&p, &i)?, first);
        Ok(())
    }
    #[test]
    fn concurrent_same_uuid_commits_one_artifact() -> Result<(), Box<dyn Error>> {
        let tmp = tempfile::tempdir()?;
        let (p, i, peer, receiver) = setup(tmp.path().join("p.db").to_str().unwrap())?;
        let p = Arc::new(p);
        let i = Arc::new(i);
        let joins = (0..4)
            .map(|_| {
                let p = p.clone();
                let i = i.clone();
                std::thread::spawn(move || prepare(&p, &i))
            })
            .collect::<Vec<_>>();
        let rows = joins
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect::<Result<Vec<_>, _>>()?;
        assert!(rows.iter().all(|row| row == &rows[0]));
        assert_eq!(
            receiver
                .process_message(&peer, rows[0].ciphertext.clone())?
                .content,
            Some(b"QA-durable-application".to_vec())
        );
        assert!(receiver
            .process_message(&peer, rows[1].ciphertext.clone())
            .is_err());
        Ok(())
    }
    #[test]
    fn read_only_absence_and_accepted_tombstone() -> Result<(), Box<dyn Error>> {
        let tmp = tempfile::tempdir()?;
        let (p, i, _, _) = setup(tmp.path().join("p.db").to_str().unwrap())?;
        assert_eq!(i.recover_application_send(&p, OP.into(), scope())?, None);
        {
            let g = p.lock()?;
            let count: i64 = g.storage().connection().query_row(
                "SELECT count(*) FROM sqlite_master WHERE name='openmls_application_sends_v1'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(count, 0);
        }
        let first = prepare(&p, &i)?;
        assert!(i
            .retire_application_send(&p, OP.into(), scope(), vec![0; 32])
            .is_err());
        assert_eq!(prepare(&p, &i)?, first);
        i.retire_application_send(
            &p,
            OP.into(),
            scope(),
            Sha256::digest(&first.ciphertext).to_vec(),
        )?;
        assert!(prepare(&p, &i).is_err());
        assert!(i.recover_application_send(&p, OP.into(), scope()).is_err());
        Ok(())
    }
    #[test]
    fn corrupt_ciphertext_is_never_reencrypted_or_retired() -> Result<(), Box<dyn Error>> {
        let tmp = tempfile::tempdir()?;
        let (p, i, _, _) = setup(tmp.path().join("p.db").to_str().unwrap())?;
        let first = prepare(&p, &i)?;
        {
            let g = p.lock()?;
            g.storage().connection().execute(
                "UPDATE openmls_application_sends_v1 SET ciphertext=zeroblob(length(ciphertext))",
                [],
            )?;
        }
        assert!(matches!(prepare(&p, &i), Err(MlsError::StorageCorruption)));
        assert!(matches!(
            i.recover_application_send(&p, OP.into(), scope()),
            Err(MlsError::StorageCorruption)
        ));
        assert!(i
            .retire_application_send(
                &p,
                OP.into(),
                scope(),
                Sha256::digest(&first.ciphertext).to_vec()
            )
            .is_err());
        Ok(())
    }
    #[test]
    fn capacity_blocks_new_artifact_but_preserves_exact_pending_replay(
    ) -> Result<(), Box<dyn Error>> {
        let tmp = tempfile::tempdir()?;
        let (p, i, _, _) = setup(tmp.path().join("p.db").to_str().unwrap())?;
        let first = prepare(&p, &i)?;
        {
            let guard = p.lock()?;
            let conn = guard.storage().connection();
            conn.execute_batch("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<2047)
                INSERT INTO openmls_application_sends_v1
                SELECT printf('%08d-1234-4000-8000-123456789abc',i),signer,scope,group_id,plaintext_hash,aad_hash,epoch,ciphertext,ciphertext_hash
                FROM n,openmls_application_sends_v1 WHERE operation_id='01234567-1234-4000-8000-123456789abc';")?;
        }
        assert_eq!(prepare(&p, &i)?, first);
        let blocked = i.prepare_application_send(
            &p,
            "ffffffff-1234-4000-8000-123456789abc".into(),
            scope(),
            p.key_package_upload_provider_id()?,
            CID.as_bytes().to_vec(),
            b"QA-other".to_vec(),
            vec![],
        );
        assert!(matches!(blocked, Err(MlsError::StorageError)));
        Ok(())
    }
    #[test]
    fn process_death_child() -> Result<(), Box<dyn Error>> {
        let Ok(path) = std::env::var("OPENMLS_APPLICATION_SEND_TEST_PATH") else {
            return Ok(());
        };
        let p = Provider::new_with_path(path)?;
        let i = Identity::from_bytes(&p, p.load_identity()?.ok_or("identity")?)?;
        prepare(&p, &i)?;
        Ok(())
    }
    #[test]
    fn real_process_death_before_after_sender_journal_and_commit() -> Result<(), Box<dyn Error>> {
        for stage in [
            "before_encrypt",
            "after_sender_state",
            "after_journal",
            "after_commit",
        ] {
            let tmp = tempfile::tempdir()?;
            let path = tmp.path().join("p.db");
            let (p, i, peer, receiver) = setup(path.to_str().unwrap())?;
            p.key_package_upload_provider_id()?;
            let before_group_rows = {
                let guard = p.lock()?;
                let conn = guard.storage().connection();
                let mut query = conn.prepare(
                    "SELECT data_type,hex(group_data) FROM openmls_group_data ORDER BY data_type",
                )?;
                let rows = query
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                rows
            };
            drop(i);
            drop(p);
            let status = std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "application_send::tests::process_death_child",
                    "--nocapture",
                ])
                .env("OPENMLS_APPLICATION_SEND_TEST_PATH", &path)
                .env("OPENMLS_APPLICATION_SEND_TEST_CRASH", stage)
                .status()?;
            assert_eq!(status.code(), Some(74), "{stage}");
            let p = Provider::new_with_path(path.to_string_lossy().into())?;
            let i = Identity::from_bytes(&p, p.load_identity()?.ok_or("identity")?)?;
            if stage != "after_commit" {
                let guard = p.lock()?;
                let conn = guard.storage().connection();
                let mut query = conn.prepare(
                    "SELECT data_type,hex(group_data) FROM openmls_group_data ORDER BY data_type",
                )?;
                let rows = query
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                assert_eq!(before_group_rows, rows, "Sender-state rollback at {stage}");
            }
            let recovered = i.recover_application_send(&p, OP.into(), scope())?;
            assert_eq!(recovered.is_some(), stage == "after_commit", "{stage}");
            let sent = prepare(&p, &i)?;
            if let Some(saved) = recovered {
                assert_eq!(sent, saved);
            }
            assert_eq!(
                receiver.process_message(&peer, sent.ciphertext)?.content,
                Some(b"QA-durable-application".to_vec())
            );
        }
        Ok(())
    }
}
