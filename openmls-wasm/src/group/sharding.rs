//! Per-group sharding for WebAssembly `MemoryStorage`.
//!
//! Partitions OpenMLS `MemoryStorage` keys into:
//! - 4 account-scoped labels (`KeyPackage`, `Psk`, `EncryptionKeyPair`, `SignatureKeyPair`)
//! - 15 group-scoped labels (`Tree`, `GroupContext`, `ApplicationExportTree`,
//!   `InterimTranscriptHash`, `ConfirmationTag`, `MlsGroupJoinConfig`, `OwnLeafNodes`,
//!   `GroupState`, `ProposalQueueRefs`, `OwnLeafNodeIndex`, `EpochSecrets`,
//!   `ResumptionPsk`, `MessageSecrets`, `QueuedProposal`, `EpochKeyPairs`).
//!
//! Every key in `MemoryStorage` must classify deterministically into either the
//! account bundle or exactly one group bundle; unknown labels fail closed with
//! `StorageCorruption` so no state can be silently dropped during sharded persistence.

use std::collections::{BTreeSet, HashMap};
use std::sync::RwLock;

use openmls::group::GroupId;
use openmls_rust_crypto::{MemoryStorage, OpenMlsRustCrypto};
use openmls_traits::OpenMlsProvider;
use serde::Deserialize;
use wasm_bindgen::prelude::*;

use crate::{MlsError, MlsErrorCode, Provider};

const ACCOUNT_LABELS: &[&[u8]] = &[
    b"KeyPackage",
    b"Psk",
    b"EncryptionKeyPair",
    b"SignatureKeyPair",
];

const SIMPLE_GROUP_LABELS: &[&[u8]] = &[
    b"Tree",
    b"GroupContext",
    b"ApplicationExportTree",
    b"InterimTranscriptHash",
    b"ConfirmationTag",
    b"MlsGroupJoinConfig",
    b"OwnLeafNodes",
    b"GroupState",
    b"ProposalQueueRefs",
    b"OwnLeafNodeIndex",
    b"EpochSecrets",
    b"ResumptionPsk",
    b"MessageSecrets",
];

const QUEUED_PROPOSAL_LABEL: &[u8] = b"QueuedProposal";
const EPOCH_KEY_PAIRS_LABEL: &[u8] = b"EpochKeyPairs";

#[derive(Debug, Clone, PartialEq, Eq)]
enum StorageKeyOwner {
    Account,
    Group(Vec<u8>),
}

fn classify_storage_key(key: &[u8]) -> Result<StorageKeyOwner, MlsError> {
    if key.len() < 3 {
        return Err(MlsError::new(
            MlsErrorCode::StorageCorruption,
            "Storage key is truncated",
        ));
    }
    let body_without_version = &key[..key.len() - 2];

    for label in ACCOUNT_LABELS {
        if body_without_version.starts_with(label) && body_without_version.len() > label.len() {
            return Ok(StorageKeyOwner::Account);
        }
    }

    for label in SIMPLE_GROUP_LABELS {
        if let Some(payload) = body_without_version.strip_prefix(*label) {
            let group_id: GroupId = serde_json::from_slice(payload).map_err(|_| {
                MlsError::new(
                    MlsErrorCode::StorageCorruption,
                    "Failed to decode GroupId for simple group storage key",
                )
            })?;
            return Ok(StorageKeyOwner::Group(group_id.as_slice().to_vec()));
        }
    }

    if let Some(payload) = body_without_version.strip_prefix(QUEUED_PROPOSAL_LABEL) {
        let (group_id, _proposal_ref): (GroupId, serde_json::Value) =
            serde_json::from_slice(payload).map_err(|_| {
                MlsError::new(
                    MlsErrorCode::StorageCorruption,
                    "Failed to decode GroupId for QueuedProposal storage key",
                )
            })?;
        return Ok(StorageKeyOwner::Group(group_id.as_slice().to_vec()));
    }

    if let Some(payload) = body_without_version.strip_prefix(EPOCH_KEY_PAIRS_LABEL) {
        let mut deserializer = serde_json::Deserializer::from_slice(payload);
        let group_id = GroupId::deserialize(&mut deserializer).map_err(|_| {
            MlsError::new(
                MlsErrorCode::StorageCorruption,
                "Failed to decode GroupId for EpochKeyPairs storage key",
            )
        })?;
        return Ok(StorageKeyOwner::Group(group_id.as_slice().to_vec()));
    }

    Err(MlsError::new(
        MlsErrorCode::StorageCorruption,
        "Unrecognized OpenMLS storage key label",
    ))
}

/// Deterministic `MemoryStorage` binary encoding (sorted by key bytes for stable digests).
pub(crate) fn encode_storage_map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut sorted: Vec<(&[u8], &[u8])> = entries
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();
    sorted.sort_unstable_by(|a, b| a.0.cmp(b.0));

    let total_bytes: usize = 8 + sorted
        .iter()
        .map(|(k, v)| 16 + k.len() + v.len())
        .sum::<usize>();
    let mut out = Vec::with_capacity(total_bytes);
    out.extend_from_slice(&(sorted.len() as u64).to_be_bytes());
    for (k, v) in sorted {
        out.extend_from_slice(&(k.len() as u64).to_be_bytes());
        out.extend_from_slice(&(v.len() as u64).to_be_bytes());
        out.extend_from_slice(k);
        out.extend_from_slice(v);
    }
    out
}

/// Strict decoder for `MemoryStorage` binary bundles (rejects truncated/duplicate/trailing bytes).
pub fn decode_storage_map(bytes: &[u8]) -> Result<HashMap<Vec<u8>, Vec<u8>>, MlsError> {
    fn invalid() -> MlsError {
        MlsError::new(
            MlsErrorCode::StorageCorruption,
            "Sharded storage bundle is corrupt",
        )
    }
    fn read_len(bytes: &[u8], offset: &mut usize) -> Result<usize, MlsError> {
        let end = offset.checked_add(8).ok_or_else(invalid)?;
        let raw: [u8; 8] = bytes
            .get(*offset..end)
            .ok_or_else(invalid)?
            .try_into()
            .map_err(|_| invalid())?;
        *offset = end;
        usize::try_from(u64::from_be_bytes(raw)).map_err(|_| invalid())
    }

    let mut offset = 0usize;
    let count = read_len(bytes, &mut offset)?;
    if count > bytes.len().saturating_sub(offset) / 16 {
        return Err(invalid());
    }
    let mut map = HashMap::with_capacity(count);
    for _ in 0..count {
        let k_len = read_len(bytes, &mut offset)?;
        let v_len = read_len(bytes, &mut offset)?;
        let k_end = offset.checked_add(k_len).ok_or_else(invalid)?;
        let v_end = k_end.checked_add(v_len).ok_or_else(invalid)?;
        let k = bytes.get(offset..k_end).ok_or_else(invalid)?;
        let v = bytes.get(k_end..v_end).ok_or_else(invalid)?;
        if k.is_empty() || map.insert(k.to_vec(), v.to_vec()).is_some() {
            return Err(invalid());
        }
        offset = v_end;
    }
    if offset != bytes.len() {
        return Err(invalid());
    }
    Ok(map)
}

impl Provider {
    /// Rust-native helper returning sorted unique stored group IDs.
    pub fn list_stored_group_ids_raw(&self) -> Result<Vec<Vec<u8>>, MlsError> {
        let values = self.0.storage().values.read().map_err(|_| {
            MlsError::new(MlsErrorCode::StorageError, "Provider storage lock poisoned")
        })?;
        let mut group_ids: BTreeSet<Vec<u8>> = BTreeSet::new();
        for key in values.keys() {
            if let StorageKeyOwner::Group(gid) = classify_storage_key(key)? {
                group_ids.insert(gid);
            }
        }
        Ok(group_ids.into_iter().collect())
    }

    /// Rust-native helper reconstructing a `Provider` from an account bundle and
    /// zero or more per-group bundles in a single pass.
    pub fn from_sharded_bundles_raw(
        account_bundle: &[u8],
        group_bundles: &[Vec<u8>],
    ) -> Result<Provider, MlsError> {
        let mut merged = HashMap::new();
        if !account_bundle.is_empty() {
            let account_map = decode_storage_map(account_bundle)?;
            for (k, v) in account_map {
                if classify_storage_key(&k)? != StorageKeyOwner::Account {
                    return Err(MlsError::new(
                        MlsErrorCode::StorageCorruption,
                        "Account bundle contains non-account storage key",
                    ));
                }
                merged.insert(k, v);
            }
        }
        for bundle in group_bundles {
            if bundle.is_empty() {
                continue;
            }
            let group_map = decode_storage_map(bundle)?;
            let mut expected_gid: Option<Vec<u8>> = None;
            for (k, v) in group_map {
                match classify_storage_key(&k)? {
                    StorageKeyOwner::Group(gid) => {
                        if let Some(prev) = &expected_gid {
                            if prev != &gid {
                                return Err(MlsError::new(
                                    MlsErrorCode::StorageCorruption,
                                    "Group bundle mixes keys from multiple groups",
                                ));
                            }
                        } else {
                            expected_gid = Some(gid);
                        }
                        if merged.insert(k, v).is_some() {
                            return Err(MlsError::new(
                                MlsErrorCode::StorageCorruption,
                                "Duplicate storage key across sharded bundles",
                            ));
                        }
                    }
                    StorageKeyOwner::Account => {
                        return Err(MlsError::new(
                            MlsErrorCode::StorageCorruption,
                            "Group bundle contains account-scoped storage key",
                        ));
                    }
                }
            }
        }
        Ok(Provider(OpenMlsRustCrypto::new_with_storage(
            MemoryStorage {
                values: RwLock::new(merged),
            },
        )))
    }
}

#[wasm_bindgen]
impl Provider {
    /// Export only the 4 account-scoped storage key classes (`KeyPackage`, `Psk`,
    /// `EncryptionKeyPair`, `SignatureKeyPair`) as a deterministic binary bundle.
    pub fn export_account_bundle(&self) -> Result<Vec<u8>, MlsError> {
        let values = self.0.storage().values.read().map_err(|_| {
            MlsError::new(MlsErrorCode::StorageError, "Provider storage lock poisoned")
        })?;
        let mut entries = Vec::new();
        for (k, v) in values.iter() {
            if classify_storage_key(k)? == StorageKeyOwner::Account {
                entries.push((k.clone(), v.clone()));
            }
        }
        Ok(encode_storage_map(&entries))
    }

    /// Export all 15 group-scoped storage key classes belonging to `group_id`.
    /// Returns `StorageError` if no keys exist for `group_id`.
    pub fn export_group_bundle(&self, group_id: &[u8]) -> Result<Vec<u8>, MlsError> {
        let values = self.0.storage().values.read().map_err(|_| {
            MlsError::new(MlsErrorCode::StorageError, "Provider storage lock poisoned")
        })?;
        let mut entries = Vec::new();
        for (k, v) in values.iter() {
            if let StorageKeyOwner::Group(gid) = classify_storage_key(k)? {
                if gid.as_slice() == group_id {
                    entries.push((k.clone(), v.clone()));
                }
            }
        }
        if entries.is_empty() {
            return Err(MlsError::new(
                MlsErrorCode::StorageError,
                "No stored state found for requested group_id",
            ));
        }
        Ok(encode_storage_map(&entries))
    }

    /// Atomically replace all storage keys scoped to `group_id` with `bundle`.
    /// Rejects corrupt bundles and cross-group or account-key injection.
    pub fn import_group_bundle(&mut self, group_id: &[u8], bundle: &[u8]) -> Result<(), MlsError> {
        let incoming = decode_storage_map(bundle)?;
        for key in incoming.keys() {
            match classify_storage_key(key)? {
                StorageKeyOwner::Group(gid) if gid.as_slice() == group_id => {}
                _ => {
                    return Err(MlsError::new(
                        MlsErrorCode::StorageCorruption,
                        "Imported group bundle contains key outside target group_id",
                    ));
                }
            }
        }

        let mut values = self.0.storage().values.write().map_err(|_| {
            MlsError::new(MlsErrorCode::StorageError, "Provider storage lock poisoned")
        })?;

        let keys_to_remove: Vec<Vec<u8>> = values
            .keys()
            .filter_map(|k| match classify_storage_key(k) {
                Ok(StorageKeyOwner::Group(gid)) if gid.as_slice() == group_id => Some(k.clone()),
                _ => None,
            })
            .collect();
        for old_key in keys_to_remove {
            values.remove(&old_key);
        }
        for (k, v) in incoming {
            values.insert(k, v);
        }
        Ok(())
    }

    /// Delete all storage keys belonging to `group_id`, returning the removed key count.
    pub fn delete_group_bundle(&mut self, group_id: &[u8]) -> Result<u32, MlsError> {
        let mut values = self.0.storage().values.write().map_err(|_| {
            MlsError::new(MlsErrorCode::StorageError, "Provider storage lock poisoned")
        })?;
        let keys_to_remove: Vec<Vec<u8>> = values
            .keys()
            .filter_map(|k| match classify_storage_key(k) {
                Ok(StorageKeyOwner::Group(gid)) if gid.as_slice() == group_id => Some(k.clone()),
                _ => None,
            })
            .collect();
        let removed = keys_to_remove.len() as u32;
        for old_key in keys_to_remove {
            values.remove(&old_key);
        }
        Ok(removed)
    }

    /// List all unique group IDs currently persisted in `MemoryStorage` as `Uint8Array[]`.
    pub fn list_stored_group_ids(&self) -> Result<js_sys::Array, MlsError> {
        let gids = self.list_stored_group_ids_raw()?;
        let arr = js_sys::Array::new_with_length(gids.len() as u32);
        for (idx, gid) in gids.into_iter().enumerate() {
            arr.set(idx as u32, js_sys::Uint8Array::from(gid.as_slice()).into());
        }
        Ok(arr)
    }

    /// Reconstruct a `Provider` from an account bundle and an array of per-group bundles.
    pub fn from_sharded_bundles(
        account_bundle: &[u8],
        group_bundles: js_sys::Array,
    ) -> Result<Provider, MlsError> {
        let mut raw_groups = Vec::with_capacity(group_bundles.length() as usize);
        for idx in 0..group_bundles.length() {
            let val = group_bundles.get(idx);
            let arr = val.dyn_into::<js_sys::Uint8Array>().map_err(|_| {
                MlsError::new(
                    MlsErrorCode::InvalidMessage,
                    "group_bundles entries must be Uint8Array",
                )
            })?;
            raw_groups.push(arr.to_vec());
        }
        Self::from_sharded_bundles_raw(account_bundle, &raw_groups)
    }
}
