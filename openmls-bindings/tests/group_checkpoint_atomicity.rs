use openmls_bindings_core::{Group, Identity, Provider};
use rusqlite::Connection;

#[test]
fn failed_checkpoint_rolls_back_every_prior_group_write() -> Result<(), Box<dyn std::error::Error>>
{
    // These are real SQLite faults after earlier writes in MlsGroup::store.
    // An audit row is durable only if a preceding statement escaped the checkpoint.
    for data_type in [
        "tree",
        "interim_transcript_hash",
        "context",
        "confirmation_tag",
        "group_epoch_secrets",
        "own_leaf_index",
        "message_secrets",
        "resumption_psk_store",
        "join_group_config",
        "group_state",
    ] {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("checkpoint.sqlite");
        let provider = Provider::new_with_path(path.to_string_lossy().into())?;
        let identity = Identity::new(&provider, "qa-checkpoint".into())?;
        let group = Group::create_with_cid(&provider, &identity, "team:qa-checkpoint".into())?;
        let conn = Connection::open(&path)?;
        conn.execute_batch(&format!(
            "CREATE TABLE qa_checkpoint_writes (data_type TEXT NOT NULL);
             CREATE TRIGGER qa_observe AFTER INSERT ON openmls_group_data
               BEGIN INSERT INTO qa_checkpoint_writes VALUES (NEW.data_type); END;
             CREATE TRIGGER qa_fail BEFORE INSERT ON openmls_group_data
               WHEN NEW.data_type = '{data_type}'
               BEGIN SELECT RAISE(ABORT, 'QA checkpoint failure'); END;"
        ))?;
        assert!(group.save_state(&provider).is_err(), "fault at {data_type}");
        let escaped: i64 =
            conn.query_row("SELECT COUNT(*) FROM qa_checkpoint_writes", [], |row| {
                row.get(0)
            })?;
        assert_eq!(
            0, escaped,
            "prior checkpoint writes escaped failure at {data_type}"
        );
        conn.execute_batch("DROP TRIGGER qa_fail")?;
        group.save_state(&provider)?;
        let committed: i64 =
            conn.query_row("SELECT COUNT(*) FROM qa_checkpoint_writes", [], |row| {
                row.get(0)
            })?;
        assert!(committed > 1, "must exercise a multi-row group checkpoint");
        let restored = Group::load_from_storage(&provider, "team:qa-checkpoint".into())?;
        assert_eq!(group.epoch(), restored.epoch());
    }
    Ok(())
}
