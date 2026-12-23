//! Binding-neutral SQLite-backed OpenMLS provider implementation.

use std::{
    cell::Cell,
    sync::atomic::{AtomicU64, Ordering},
};

use crate::errors::MlsError;

use openmls::group::GroupId;
use openmls_rust_crypto::RustCrypto;
use openmls_sqlite_storage::{Connection, SqliteStorageProvider};
use openmls_traits::OpenMlsProvider;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};

// Persisted schema name retained for compatibility with databases created by
// earlier UniFFI-only releases. It is a storage migration constraint, not a
// dependency on the UniFFI adapter.
const IDENTITY_TABLE: &str = "openmls_uniffi_identity";
static NEXT_IN_MEMORY_DATABASE_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Default)]
pub(crate) struct JsonCodec;

impl openmls_sqlite_storage::Codec for JsonCodec {
    type Error = serde_json::Error;

    fn to_vec<T: Serialize>(value: &T) -> Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(value)
    }

    fn from_slice<T: serde::de::DeserializeOwned>(slice: &[u8]) -> Result<T, Self::Error> {
        serde_json::from_slice(slice)
    }
}

/// Internal persistent provider hidden behind the binding-neutral `Provider`.
pub(crate) struct PersistentCryptoProvider {
    crypto: RustCrypto,
    storage: SqliteStorageProvider<JsonCodec, Connection>,
    available: Cell<bool>,
}

impl PersistentCryptoProvider {
    pub(crate) fn new_with_path(db_path: &str) -> Result<Self, String> {
        let connection =
            Self::open_connection(db_path).map_err(|e| format!("Failed to open DB: {e}"))?;
        let mut storage = SqliteStorageProvider::new(connection);
        storage
            .run_migrations()
            .map_err(|e| format!("Failed to run migrations: {e}"))?;
        Self::create_identity_table(storage.connection())?;

        Ok(Self {
            crypto: RustCrypto::default(),
            storage,
            available: Cell::new(true),
        })
    }

    pub(crate) fn new_in_memory() -> Result<Self, String> {
        let id = NEXT_IN_MEMORY_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
        let db_path = format!(
            "file:openmls_bindings_{}_{}?mode=memory&cache=shared",
            std::process::id(),
            id
        );
        Self::new_with_path(&db_path)
    }

    fn create_identity_table(conn: &Connection) -> Result<(), String> {
        conn.execute(
            &format!(
                "CREATE TABLE IF NOT EXISTS {IDENTITY_TABLE} (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    user_id TEXT NOT NULL,
                    identity_bytes BLOB NOT NULL
                )"
            ),
            [],
        )
        .map_err(|e| format!("Failed to create identity table: {e}"))?;
        Ok(())
    }

    fn open_connection(db_path: &str) -> rusqlite::Result<Connection> {
        let conn = if db_path.starts_with("file:") {
            Connection::open_with_flags(
                db_path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                    | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
                    | rusqlite::OpenFlags::SQLITE_OPEN_URI,
            )?
        } else {
            Connection::open(db_path)?
        };
        // Enable SQLite WAL mode on file-backed provider databases to eliminate
        // rollback-journal create/fsync/delete overhead during multi-channel sync
        // while preserving SAVEPOINT atomicity and concurrent read snapshots.
        if !db_path.starts_with("file:") && db_path != ":memory:" {
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = NORMAL;
                 PRAGMA busy_timeout = 5000;
                 PRAGMA temp_store = MEMORY;",
            )?;
        }
        Ok(conn)
    }

    pub(crate) fn is_available(&self) -> bool {
        self.available.get()
    }

    /// Called only while holding the provider mutex. All MLS and helper writes
    /// use storage.connection(); a result is published only after RELEASE.
    pub(crate) fn transaction<T>(
        &self,
        action: impl FnOnce(&Self) -> crate::MlsResult<T>,
    ) -> crate::MlsResult<T> {
        if !self.available.get() {
            return Err(MlsError::StorageError);
        }
        let conn = self.storage.connection();
        conn.execute_batch("SAVEPOINT bindings_operation")
            .map_err(|_| MlsError::StorageError)?;
        match action(self) {
            Ok(result) => {
                if conn.execute_batch("RELEASE bindings_operation").is_err() {
                    // A failed commit can be indeterminate. Never reuse this handle.
                    self.available.set(false);
                    let _ = conn.execute_batch(
                        "ROLLBACK TO bindings_operation; RELEASE bindings_operation",
                    );
                    return Err(MlsError::StorageError);
                }
                Ok(result)
            }
            Err(error) => {
                if conn
                    .execute_batch("ROLLBACK TO bindings_operation; RELEASE bindings_operation")
                    .is_err()
                {
                    self.available.set(false);
                    return Err(MlsError::StorageError);
                }
                Err(error)
            }
        }
    }

    /// Inspection may exercise MLS writes but must never persist them.
    /// Return successful data only after proving the savepoint was rolled back.
    pub(crate) fn inspect_rollback<T>(
        &self,
        action: impl FnOnce(&Self) -> crate::MlsResult<T>,
    ) -> crate::MlsResult<T> {
        if !self.available.get() { return Err(MlsError::StorageError); }
        let conn = self.storage.connection();
        conn.execute_batch("SAVEPOINT bindings_inspection").map_err(|_| MlsError::StorageError)?;
        let result = action(self);
        if conn.execute_batch("ROLLBACK TO bindings_inspection; RELEASE bindings_inspection").is_err() {
            self.available.set(false);
            return Err(MlsError::StorageError);
        }
        result
    }

    fn decode_group_id_blob(blob: &[u8]) -> Result<String, String> {
        let group_id: GroupId =
            serde_json::from_slice(blob).map_err(|e| format!("Invalid group ID: {e}"))?;
        String::from_utf8(group_id.to_vec()).map_err(|e| format!("Invalid CID encoding: {e}"))
    }

    fn encode_cid_as_blob(cid: &str) -> Result<Vec<u8>, String> {
        Self::encode_group_id_blob(cid.as_bytes())
    }

    fn encode_group_id_blob(group_id: &[u8]) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&GroupId::from_slice(group_id))
            .map_err(|e| format!("Failed to encode group ID: {e}"))
    }

    pub(crate) fn stored_group_ids(&self) -> Result<Vec<String>, String> {
        let conn = self.storage.connection();
        let mut stmt = conn
            .prepare(
                "SELECT DISTINCT group_id FROM openmls_group_data WHERE data_type = 'group_state'",
            )
            .map_err(|e| format!("Prepare error: {e}"))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .map_err(|e| format!("Query error: {e}"))?;

        let mut ids = Vec::new();
        for row in rows {
            let blob = row.map_err(|e| format!("Row error: {e}"))?;
            ids.push(Self::decode_group_id_blob(&blob)?);
        }
        Ok(ids)
    }

    pub(crate) fn group_count(&self) -> Result<u32, String> {
        self.storage.connection()
            .query_row(
                "SELECT COUNT(DISTINCT group_id) FROM openmls_group_data WHERE data_type = 'group_state'",
                [],
                |row| row.get(0),
            )
            .map_err(|e| format!("Query error: {e}"))
    }

    pub(crate) fn delete_group(&self, cid: &str) -> Result<(), String> {
        let blob = Self::encode_cid_as_blob(cid)?;
        self.delete_group_rows(Some(&blob))
    }

    pub(crate) fn delete_all_groups(&self) -> Result<(), String> {
        self.delete_group_rows(None)
    }

    fn delete_group_rows(&self, blob: Option<&[u8]>) -> Result<(), String> {
        self.transaction(|provider| {
            let conn = provider.storage.connection();
            for table in &[
                "openmls_group_data",
                "openmls_proposals",
                "openmls_own_leaf_nodes",
                "openmls_epoch_keys_pairs",
            ] {
                let result = match blob {
                    Some(blob) => {
                        conn.execute(&format!("DELETE FROM {table} WHERE group_id = ?1"), [blob])
                    }
                    None => conn.execute(&format!("DELETE FROM {table}"), []),
                };
                result.map_err(|_| MlsError::StorageError)?;
            }
            Ok(())
        })
        .map_err(|error| error.to_string())
    }

    pub(crate) fn store_identity(
        &self,
        user_id: &str,
        identity_bytes: &[u8],
    ) -> Result<(), String> {
        self.storage
            .connection()
            .execute(
                &format!(
                    "INSERT OR REPLACE INTO {IDENTITY_TABLE} (id, user_id, identity_bytes)
                     VALUES (1, ?1, ?2)"
                ),
                rusqlite::params![user_id, identity_bytes],
            )
            .map_err(|e| format!("Store identity error: {e}"))?;
        Ok(())
    }

    pub(crate) fn load_identity(&self) -> Result<Option<(String, Vec<u8>)>, String> {
        self.storage
            .connection()
            .query_row(
                &format!("SELECT user_id, identity_bytes FROM {IDENTITY_TABLE} WHERE id = 1"),
                [],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()
            .map_err(|e| format!("Load identity error: {e}"))
    }

    pub(crate) fn delete_identity(&self) -> Result<(), String> {
        self.storage
            .connection()
            .execute(&format!("DELETE FROM {IDENTITY_TABLE}"), [])
            .map_err(|e| format!("Delete identity error: {e}"))?;
        Ok(())
    }

    /// Export all persisted SQLite rows for `group_id` across the 4 OpenMLS
    /// group tables as a deterministic UTF-8 JSON snapshot using this provider's
    /// active connection (zero cross-engine SQLite WAL overlap).
    /// Returns `Ok(None)` if `openmls_group_data` has no rows for `group_id`.
    pub(crate) fn export_group_snapshot_json(
        &self,
        group_id: &[u8],
    ) -> Result<Option<Vec<u8>>, String> {
        let storage_group_id = Self::encode_group_id_blob(group_id)?;
        let conn = self.storage.connection();

        let mut group_data = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT provider_version, data_type, group_data
                     FROM openmls_group_data
                     WHERE group_id = ?1
                     ORDER BY data_type ASC",
                )
                .map_err(|e| format!("Prepare group_data export error: {e}"))?;
            let rows = stmt
                .query_map([storage_group_id.as_slice()], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                })
                .map_err(|e| format!("Query group_data export error: {e}"))?;
            for row in rows {
                let (provider_version, data_type, bytes) =
                    row.map_err(|e| format!("Read group_data row error: {e}"))?;
                group_data.push(GroupDataSnapshotRow {
                    provider_version,
                    data_type,
                    group_data_b64: encode_base64_standard(&bytes),
                });
            }
        }
        if group_data.is_empty() {
            return Ok(None);
        }

        let mut epoch_key_pairs = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT provider_version, epoch_id, leaf_index, key_pairs
                     FROM openmls_epoch_keys_pairs
                     WHERE group_id = ?1
                     ORDER BY epoch_id ASC, leaf_index ASC",
                )
                .map_err(|e| format!("Prepare epoch_keys_pairs export error: {e}"))?;
            let rows = stmt
                .query_map([storage_group_id.as_slice()], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                    ))
                })
                .map_err(|e| format!("Query epoch_keys_pairs export error: {e}"))?;
            for row in rows {
                let (provider_version, epoch_id, leaf_index, key_pairs) =
                    row.map_err(|e| format!("Read epoch_keys_pairs row error: {e}"))?;
                epoch_key_pairs.push(EpochKeyPairSnapshotRow {
                    provider_version,
                    epoch_id_b64: encode_base64_standard(&epoch_id),
                    leaf_index,
                    key_pairs_b64: encode_base64_standard(&key_pairs),
                });
            }
        }

        let mut proposals = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT provider_version, proposal_ref, proposal
                     FROM openmls_proposals
                     WHERE group_id = ?1
                     ORDER BY proposal_ref ASC",
                )
                .map_err(|e| format!("Prepare proposals export error: {e}"))?;
            let rows = stmt
                .query_map([storage_group_id.as_slice()], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                })
                .map_err(|e| format!("Query proposals export error: {e}"))?;
            for row in rows {
                let (provider_version, proposal_ref, proposal) =
                    row.map_err(|e| format!("Read proposals row error: {e}"))?;
                proposals.push(ProposalSnapshotRow {
                    provider_version,
                    proposal_ref_b64: encode_base64_standard(&proposal_ref),
                    proposal_b64: encode_base64_standard(&proposal),
                });
            }
        }

        let mut own_leaf_nodes = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT provider_version, leaf_node
                     FROM openmls_own_leaf_nodes
                     WHERE group_id = ?1
                     ORDER BY id ASC",
                )
                .map_err(|e| format!("Prepare own_leaf_nodes export error: {e}"))?;
            let rows = stmt
                .query_map([storage_group_id.as_slice()], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .map_err(|e| format!("Query own_leaf_nodes export error: {e}"))?;
            for row in rows {
                let (provider_version, leaf_node) =
                    row.map_err(|e| format!("Read own_leaf_nodes row error: {e}"))?;
                own_leaf_nodes.push(OwnLeafNodeSnapshotRow {
                    provider_version,
                    leaf_node_b64: encode_base64_standard(&leaf_node),
                });
            }
        }

        let snapshot = GroupStateSnapshot {
            group_data,
            epoch_key_pairs,
            proposals,
            own_leaf_nodes,
        };
        let encoded = serde_json::to_vec(&snapshot)
            .map_err(|e| format!("Serialize group snapshot error: {e}"))?;
        Ok(Some(encoded))
    }

    /// Atomically replace the 4 OpenMLS group tables for `group_id` from a
    /// previously exported UTF-8 JSON snapshot using a `SAVEPOINT` on this
    /// provider's active connection. Returns `Ok(false)` if `payload` is empty,
    /// malformed JSON/base64, or contains no `groupData` rows (without mutating
    /// existing storage).
    pub(crate) fn restore_group_snapshot_json(
        &self,
        group_id: &[u8],
        payload: &[u8],
    ) -> Result<bool, String> {
        if payload.is_empty() {
            return Ok(false);
        }
        let snapshot: GroupStateSnapshot = match serde_json::from_slice(payload) {
            Ok(parsed) => parsed,
            Err(_) => return Ok(false),
        };
        if snapshot.group_data.is_empty() {
            return Ok(false);
        }

        // Decode and validate every base64 blob BEFORE opening the SAVEPOINT.
        let mut decoded_group_data = Vec::with_capacity(snapshot.group_data.len());
        for row in &snapshot.group_data {
            let Ok(bytes) = decode_base64_standard(&row.group_data_b64) else {
                return Ok(false);
            };
            decoded_group_data.push((row.provider_version, row.data_type.as_str(), bytes));
        }

        let mut decoded_epoch_keys = Vec::with_capacity(snapshot.epoch_key_pairs.len());
        for row in &snapshot.epoch_key_pairs {
            let (Ok(epoch_id), Ok(key_pairs)) = (
                decode_base64_standard(&row.epoch_id_b64),
                decode_base64_standard(&row.key_pairs_b64),
            ) else {
                return Ok(false);
            };
            decoded_epoch_keys.push((row.provider_version, epoch_id, row.leaf_index, key_pairs));
        }

        let mut decoded_proposals = Vec::with_capacity(snapshot.proposals.len());
        for row in &snapshot.proposals {
            let (Ok(proposal_ref), Ok(proposal)) = (
                decode_base64_standard(&row.proposal_ref_b64),
                decode_base64_standard(&row.proposal_b64),
            ) else {
                return Ok(false);
            };
            decoded_proposals.push((row.provider_version, proposal_ref, proposal));
        }

        let mut decoded_leaf_nodes = Vec::with_capacity(snapshot.own_leaf_nodes.len());
        for row in &snapshot.own_leaf_nodes {
            let Ok(leaf_node) = decode_base64_standard(&row.leaf_node_b64) else {
                return Ok(false);
            };
            decoded_leaf_nodes.push((row.provider_version, leaf_node));
        }

        let storage_group_id = Self::encode_group_id_blob(group_id)?;
        self.transaction(|provider| {
            let conn = provider.storage.connection();
            for table in &[
                "openmls_group_data",
                "openmls_epoch_keys_pairs",
                "openmls_proposals",
                "openmls_own_leaf_nodes",
            ] {
                conn.execute(
                    &format!("DELETE FROM {table} WHERE group_id = ?1"),
                    [storage_group_id.as_slice()],
                )
                .map_err(|_| MlsError::StorageError)?;
            }

            for (provider_version, data_type, group_data) in &decoded_group_data {
                conn.execute(
                    "INSERT INTO openmls_group_data (provider_version, group_id, data_type, group_data)
                     VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![
                        provider_version,
                        storage_group_id.as_slice(),
                        data_type,
                        group_data.as_slice()
                    ],
                )
                .map_err(|_| MlsError::StorageError)?;
            }

            for (provider_version, epoch_id, leaf_index, key_pairs) in &decoded_epoch_keys {
                conn.execute(
                    "INSERT INTO openmls_epoch_keys_pairs (provider_version, group_id, epoch_id, leaf_index, key_pairs)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![
                        provider_version,
                        storage_group_id.as_slice(),
                        epoch_id.as_slice(),
                        leaf_index,
                        key_pairs.as_slice()
                    ],
                )
                .map_err(|_| MlsError::StorageError)?;
            }

            for (provider_version, proposal_ref, proposal) in &decoded_proposals {
                conn.execute(
                    "INSERT INTO openmls_proposals (provider_version, group_id, proposal_ref, proposal)
                     VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![
                        provider_version,
                        storage_group_id.as_slice(),
                        proposal_ref.as_slice(),
                        proposal.as_slice()
                    ],
                )
                .map_err(|_| MlsError::StorageError)?;
            }

            for (provider_version, leaf_node) in &decoded_leaf_nodes {
                conn.execute(
                    "INSERT INTO openmls_own_leaf_nodes (provider_version, group_id, leaf_node)
                     VALUES (?1, ?2, ?3)",
                    rusqlite::params![
                        provider_version,
                        storage_group_id.as_slice(),
                        leaf_node.as_slice()
                    ],
                )
                .map_err(|_| MlsError::StorageError)?;
            }

            Ok(true)
        })
        .map_err(|e| e.to_string())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GroupDataSnapshotRow {
    provider_version: i64,
    data_type: String,
    #[serde(rename = "groupDataB64", alias = "groupData")]
    group_data_b64: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EpochKeyPairSnapshotRow {
    provider_version: i64,
    #[serde(rename = "epochIdB64", alias = "epochId")]
    epoch_id_b64: String,
    leaf_index: i64,
    #[serde(rename = "keyPairsB64", alias = "keyPairs")]
    key_pairs_b64: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProposalSnapshotRow {
    provider_version: i64,
    #[serde(rename = "proposalRefB64", alias = "proposalRef")]
    proposal_ref_b64: String,
    #[serde(rename = "proposalB64", alias = "proposal")]
    proposal_b64: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OwnLeafNodeSnapshotRow {
    provider_version: i64,
    #[serde(rename = "leafNodeB64", alias = "leafNode")]
    leaf_node_b64: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GroupStateSnapshot {
    group_data: Vec<GroupDataSnapshotRow>,
    epoch_key_pairs: Vec<EpochKeyPairSnapshotRow>,
    proposals: Vec<ProposalSnapshotRow>,
    own_leaf_nodes: Vec<OwnLeafNodeSnapshotRow>,
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn encode_base64_standard(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(BASE64_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(BASE64_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(BASE64_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(BASE64_ALPHABET[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn decode_base64_char(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64_standard(input: &str) -> Result<Vec<u8>, ()> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if cleaned.len() % 4 != 0 {
        return Err(());
    }
    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    let last_chunk_idx = cleaned.len() / 4 - 1;
    for (idx, chunk) in cleaned.chunks_exact(4).enumerate() {
        let c0 = decode_base64_char(chunk[0]).ok_or(())?;
        let c1 = decode_base64_char(chunk[1]).ok_or(())?;
        if chunk[2] == b'=' {
            if chunk[3] != b'=' || idx != last_chunk_idx {
                return Err(());
            }
            out.push((c0 << 2) | (c1 >> 4));
        } else if chunk[3] == b'=' {
            if idx != last_chunk_idx {
                return Err(());
            }
            let c2 = decode_base64_char(chunk[2]).ok_or(())?;
            out.push((c0 << 2) | (c1 >> 4));
            out.push((c1 << 4) | (c2 >> 2));
        } else {
            let c2 = decode_base64_char(chunk[2]).ok_or(())?;
            let c3 = decode_base64_char(chunk[3]).ok_or(())?;
            out.push((c0 << 2) | (c1 >> 4));
            out.push((c1 << 4) | (c2 >> 2));
            out.push((c2 << 6) | c3);
        }
    }
    Ok(out)
}

impl OpenMlsProvider for PersistentCryptoProvider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = SqliteStorageProvider<JsonCodec, Connection>;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

#[cfg(test)]
mod atomicity_tests {
    use super::*;
    use crate::{Group, Identity, Provider};
    use openmls::prelude::{MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn, StagedWelcome};
    use tls_codec::Deserialize;

    #[test]
    fn helper_writes_and_reads_share_the_operation_connection(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let provider = Provider::new();
        let guard = provider.lock()?;
        let result: crate::MlsResult<()> = guard.transaction(|persistent| {
            persistent
                .store_identity("first", b"durable")
                .map_err(|_| MlsError::StorageError)?;
            assert_eq!(
                persistent
                    .load_identity()
                    .map_err(|_| MlsError::StorageError)?,
                Some(("first".into(), b"durable".to_vec()))
            );
            Err(MlsError::InvalidState)
        });
        assert!(matches!(result, Err(MlsError::InvalidState)));
        assert_eq!(guard.load_identity()?, None);
        // A nested helper savepoint must not commit the outer operation.
        let result: crate::MlsResult<()> = guard.transaction(|persistent| {
            persistent
                .store_identity("outer", b"value")
                .map_err(|_| MlsError::StorageError)?;
            persistent
                .delete_all_groups()
                .map_err(|_| MlsError::StorageError)?;
            Err(MlsError::InvalidState)
        });
        assert!(result.is_err());
        assert_eq!(guard.load_identity()?, None);
        Ok(())
    }

    #[test]
    fn lost_transaction_and_failed_commit_make_provider_unavailable(
    ) -> Result<(), Box<dyn std::error::Error>> {
        for success in [false, true] {
            let provider = Provider::new();
            {
                let guard = provider.lock()?;
                let result = guard.transaction(|persistent| {
                    persistent
                        .storage
                        .connection()
                        .execute_batch("ROLLBACK")
                        .map_err(|_| MlsError::StorageError)?;
                    if success {
                        Ok(())
                    } else {
                        Err(MlsError::InvalidState)
                    }
                });
                assert!(matches!(result, Err(MlsError::StorageError)));
            }
            assert!(matches!(
                provider.load_identity(),
                Err(MlsError::StorageError)
            ));
            assert!(matches!(
                provider.group_count(),
                Err(MlsError::StorageError)
            ));
        }
        Ok(())
    }

    #[test]
    fn poisoned_provider_never_recovers_mutated_state() -> Result<(), Box<dyn std::error::Error>> {
        let provider = Provider::new();
        let mutex = provider.inner_for_poison_test()?;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Ok(_guard) = mutex.lock() {
                panic!("intentional mutex poison injection");
            }
        }));
        assert!(result.is_err());
        assert!(matches!(
            provider.load_identity(),
            Err(MlsError::StorageError)
        ));
        Ok(())
    }

    #[test]
    fn crash_child() -> Result<(), Box<dyn std::error::Error>> {
        let Some(path) = std::env::var_os("LOR_CRASH_DATABASE") else {
            return Ok(());
        };
        let welcome_path = std::env::var_os("LOR_CRASH_WELCOME").ok_or("missing child fixture")?;
        let provider = Provider::new_with_path(path.to_string_lossy().into())?;
        let welcome =
            match MlsMessageIn::tls_deserialize_exact(&std::fs::read(welcome_path)?)?.extract() {
                MlsMessageBodyIn::Welcome(welcome) => welcome,
                _ => return Err("wrong fixture".into()),
            };
        let guard = provider.lock()?;
        guard.transaction(|persistent| {
            let staged = StagedWelcome::new_from_welcome(
                persistent,
                &MlsGroupJoinConfig::default(),
                welcome,
                None,
            )
            .map_err(|_| MlsError::InternalError)?;
            let _group = staged
                .into_group(persistent)
                .map_err(|_| MlsError::InternalError)?;
            // Simulate process death after KP deletion and every group write,
            // before the provider publishes a committed Group.
            std::process::exit(73);
        })?;
        Ok(())
    }

    #[test]
    fn process_death_before_commit_restores_private_bundle_after_restart(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("crash.sqlite");
        let welcome_path = tmp.path().join("welcome.bin");
        let provider = Provider::new_with_path(path.to_string_lossy().into())?;
        let bob = Identity::new(&provider, "bob".into())?;
        let identity_bytes = bob.to_bytes()?;
        let kp = bob.key_package(&provider)?;
        let reference = kp.hash_ref(&provider)?;
        let inviter_provider = Provider::new();
        let inviter = Identity::new(&inviter_provider, "alice".into())?;
        let group = Group::create_with_cid(&inviter_provider, &inviter, "team:crash".into())?;
        let welcome = group
            .add_members(&inviter_provider, &inviter, vec![kp])?
            .welcome
            .ok_or("no Welcome")?;
        std::fs::write(&welcome_path, &welcome)?;
        drop(provider);
        let result = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "storage::atomicity_tests::crash_child",
                "--nocapture",
            ])
            .env("LOR_CRASH_DATABASE", &path)
            .env("LOR_CRASH_WELCOME", &welcome_path)
            .output()?;
        assert_eq!(
            result.status.code(),
            Some(73),
            "child must exit at the crash point"
        );
        let provider = Provider::new_with_path(path.to_string_lossy().into())?;
        let bob = Identity::from_bytes(&provider, identity_bytes)?;
        assert!(bob.owns_key_package_ref(&provider, reference.clone())?);
        assert_eq!(provider.group_count()?, 0);
        Group::join_with_welcome(&provider, welcome, None)?;
        assert!(!bob.owns_key_package_ref(&provider, reference)?);
        Ok(())
    }

    #[test]
    fn group_snapshot_export_and_restore_preserves_wal_and_sender_ratchet_across_restart(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let alice_db = tmp.path().join("alice_openmls.db");
        let bob_db = tmp.path().join("bob_openmls.db");
        let alice_wal = tmp.path().join("alice_openmls.db-wal");

        let alice_provider = Provider::new_with_path(alice_db.to_string_lossy().into())?;
        let bob_provider = Provider::new_with_path(bob_db.to_string_lossy().into())?;
        let alice = Identity::new(&alice_provider, "alice".into())?;
        let alice_bytes = alice.to_bytes()?;
        alice_provider.store_identity("alice".into(), alice_bytes.clone())?;
        let bob = Identity::new(&bob_provider, "bob".into())?;
        let bob_kp = bob.key_package(&bob_provider)?;

        let alice_group =
            Group::create_with_cid(&alice_provider, &alice, "dm:wal-snapshot".into())?;
        let welcome = alice_group
            .add_members(&alice_provider, &alice, vec![bob_kp])?
            .welcome
            .ok_or("missing welcome")?;
        alice_group.merge_pending_commit(&alice_provider)?;
        alice_group.save_state(&alice_provider)?;
        let group_id = alice_group.group_id();

        let bob_group = Group::join_with_welcome(&bob_provider, welcome, None)?;
        bob_group.save_state(&bob_provider)?;

        // Send 2 messages from Alice, exporting an LKG snapshot after each send (matching
        // Android's `outbound_commit` -> `captureVerifiedLkgBackup` path).
        let ct0 = alice_group.create_message(&alice_provider, &alice, b"msg-0".to_vec())?;
        alice_group.save_state(&alice_provider)?;
        let snap0 = alice_provider
            .export_group_snapshot_json(group_id.clone())?
            .ok_or("expected snapshot after msg-0")?;
        assert!(
            alice_wal.exists(),
            "WAL sidecar must remain linked on disk after native snapshot export"
        );

        let ct1 = alice_group.create_message(&alice_provider, &alice, b"msg-1".to_vec())?;
        alice_group.save_state(&alice_provider)?;
        let snap1 = alice_provider
            .export_group_snapshot_json(group_id.clone())?
            .ok_or("expected snapshot after msg-1")?;
        assert_ne!(
            snap0, snap1,
            "snapshot must reflect live WAL sender ratchet advancement (not frozen base DB)"
        );
        assert!(alice_wal.exists(), "WAL sidecar must still exist");

        // Bob decrypts msg-0 and msg-1 (consuming generations 0 and 1).
        assert_eq!(
            bob_group.process_message(&bob_provider, ct0)?.content,
            Some(b"msg-0".to_vec())
        );
        assert_eq!(
            bob_group.process_message(&bob_provider, ct1)?.content,
            Some(b"msg-1".to_vec())
        );
        bob_group.save_state(&bob_provider)?;

        // Simulate full Alice process restart by dropping Provider & Group and re-opening from disk.
        drop(alice_group);
        drop(alice);
        drop(alice_provider);

        let alice_reopened = Provider::new_with_path(alice_db.to_string_lossy().into())?;
        let alice_reloaded = Identity::from_bytes(&alice_reopened, alice_bytes)?;
        let alice_group_reloaded =
            Group::load_from_storage_with_group_id(&alice_reopened, group_id.clone())?;

        // Next send MUST use generation 2 (never roll back to 0/1 -> MessageAlreadyConsumed).
        let ct2 = alice_group_reloaded.create_message(
            &alice_reopened,
            &alice_reloaded,
            b"msg-2-after-restart".to_vec(),
        )?;
        alice_group_reloaded.save_state(&alice_reopened)?;

        // Also test receive-side rollback via `restore_group_snapshot_json`:
        let bob_pre_snap = bob_provider
            .export_group_snapshot_json(group_id.clone())?
            .ok_or("expected bob pre-decrypt snapshot")?;
        assert_eq!(
            bob_group.process_message(&bob_provider, ct2.clone())?.content,
            Some(b"msg-2-after-restart".to_vec())
        );
        bob_group.save_state(&bob_provider)?;

        // Verify iOS-style field names (without `B64` suffix) also deserialize cleanly on restore.
        let ios_compat_json = String::from_utf8(bob_pre_snap)?
            .replace("groupDataB64", "groupData")
            .replace("epochIdB64", "epochId")
            .replace("keyPairsB64", "keyPairs")
            .replace("proposalRefB64", "proposalRef")
            .replace("proposalB64", "proposal")
            .replace("leafNodeB64", "leafNode");
        assert!(bob_provider.restore_group_snapshot_json(
            group_id.clone(),
            ios_compat_json.into_bytes(),
        )?);

        // Reloading Bob's group must be able to decrypt `ct2` again (proving rollback succeeded).
        let bob_rolled_back = Group::load_from_storage_with_group_id(&bob_provider, group_id)?;
        assert_eq!(
            bob_rolled_back.process_message(&bob_provider, ct2)?.content,
            Some(b"msg-2-after-restart".to_vec())
        );

        // Malformed or empty snapshot must return Ok(false) without mutating stored rows.
        assert!(!bob_provider.restore_group_snapshot_json(
            bob_rolled_back.group_id(),
            b"not-json".to_vec(),
        )?);
        assert!(!bob_provider.restore_group_snapshot_json(
            bob_rolled_back.group_id(),
            br#"{"groupData":[],"epochKeyPairs":[],"proposals":[],"ownLeafNodes":[]}"#.to_vec(),
        )?);
        assert!(bob_provider
            .export_group_snapshot_json(bob_rolled_back.group_id())?
            .is_some());
        Ok(())
    }
}
