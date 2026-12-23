//! Binding-neutral thread-safe provider handle.

use std::sync::Mutex;

use openmls_traits::OpenMlsProvider;

use crate::{errors::MlsError, storage::PersistentCryptoProvider};

/// MLS crypto provider backed by SQLite.
pub struct Provider {
    inner: Option<Mutex<PersistentCryptoProvider>>,
}

impl Provider {
    fn storage_error(operation: &'static str) -> MlsError {
        mls_error!("[MLS] storage operation failed: {operation}");
        MlsError::StorageError
    }

    /// Create a new isolated in-memory provider.
    pub fn new() -> Self {
        Self {
            // Legacy infallible constructor keeps its ABI; failed initialization
            // produces an unavailable handle whose operations return StorageError.
            inner: PersistentCryptoProvider::new_in_memory()
                .ok()
                .map(Mutex::new),
        }
    }

    /// Create a persistent provider backed by a SQLite file at `db_path`.
    pub fn new_with_path(db_path: String) -> crate::MlsResult<Self> {
        let persistent = PersistentCryptoProvider::new_with_path(&db_path)
            .map_err(|_| Self::storage_error("provider_open"))?;
        Ok(Self {
            inner: Some(Mutex::new(persistent)),
        })
    }

    /// List all group IDs stored in the SQLite database.
    pub fn stored_group_ids(&self) -> crate::MlsResult<Vec<String>> {
        self.lock()?
            .stored_group_ids()
            .map_err(|_| Self::storage_error("stored_group_ids"))
    }

    /// Count groups stored in the SQLite database.
    pub fn group_count(&self) -> crate::MlsResult<u32> {
        self.lock()?
            .group_count()
            .map_err(|_| Self::storage_error("group_count"))
    }

    /// Atomically delete all persisted state scoped to one group.
    pub fn delete_group(&self, cid: String) -> crate::MlsResult<()> {
        self.lock()?
            .delete_group(&cid)
            .map_err(|_| Self::storage_error("delete_group"))
    }

    /// Atomically delete all persisted group state.
    pub fn delete_all_groups(&self) -> crate::MlsResult<()> {
        self.lock()?
            .delete_all_groups()
            .map_err(|_| Self::storage_error("delete_all_groups"))
    }

    /// Store serialized identity bytes, replacing the previous identity.
    pub fn store_identity(&self, user_id: String, identity_bytes: Vec<u8>) -> crate::MlsResult<()> {
        self.lock()?
            .store_identity(&user_id, &identity_bytes)
            .map_err(|_| Self::storage_error("store_identity"))
    }

    /// Load serialized identity bytes, if present.
    pub fn load_identity(&self) -> crate::MlsResult<Option<Vec<u8>>> {
        self.lock()?
            .load_identity()
            .map(|value| value.map(|(_, bytes)| bytes))
            .map_err(|_| Self::storage_error("load_identity"))
    }

    /// Delete the stored identity.
    pub fn delete_identity(&self) -> crate::MlsResult<()> {
        self.lock()?
            .delete_identity()
            .map_err(|_| Self::storage_error("delete_identity"))
    }

    /// Atomically persist multiple groups' current states in ONE SQLite
    /// `SAVEPOINT` transaction. Locks groups in deterministic pointer order
    /// BEFORE acquiring the provider mutex to guarantee AB-BA deadlock freedom.
    pub fn save_group_states_batch(&self, groups: &[&crate::group::Group]) -> crate::MlsResult<()> {
        if groups.is_empty() {
            return Ok(());
        }
        let mut ordered: Vec<&crate::group::Group> = groups.to_vec();
        ordered.sort_by_key(|group| group.group_lock_ptr());
        ordered.dedup_by_key(|group| group.group_lock_ptr());

        let locked_groups: Vec<_> = ordered.iter().map(|group| group.lock_group()).collect();
        let prov_guard = self.lock()?;
        prov_guard.transaction(|persistent| {
            for group in &locked_groups {
                group
                    .store(persistent.storage())
                    .map_err(|_| MlsError::StorageError)?;
            }
            Ok(())
        })
    }

    /// Export all persisted SQLite rows for `group_id` across the 4 OpenMLS
    /// group tables as a UTF-8 JSON snapshot using this provider's live SQLite
    /// connection (avoids cross-engine WAL unlink hazards).
    pub fn export_group_snapshot_json(&self, group_id: Vec<u8>) -> crate::MlsResult<Option<Vec<u8>>> {
        self.lock()?
            .export_group_snapshot_json(&group_id)
            .map_err(|_| Self::storage_error("export_group_snapshot_json"))
    }

    /// Atomically restore the 4 OpenMLS group tables for `group_id` from a
    /// UTF-8 JSON snapshot inside a `SAVEPOINT` on this provider's live SQLite
    /// connection. Returns `Ok(false)` on empty/malformed snapshots.
    pub fn restore_group_snapshot_json(
        &self,
        group_id: Vec<u8>,
        payload: Vec<u8>,
    ) -> crate::MlsResult<bool> {
        self.lock()?
            .restore_group_snapshot_json(&group_id, &payload)
            .map_err(|_| Self::storage_error("restore_group_snapshot_json"))
    }

    #[cfg(test)]
    pub(crate) fn inner_for_poison_test(
        &self,
    ) -> crate::MlsResult<&Mutex<PersistentCryptoProvider>> {
        self.inner.as_ref().ok_or(MlsError::StorageError)
    }

    pub(crate) fn lock(
        &self,
    ) -> crate::MlsResult<std::sync::MutexGuard<'_, PersistentCryptoProvider>> {
        let mutex = self
            .inner
            .as_ref()
            .ok_or_else(|| Self::storage_error("provider_unavailable"))?;
        let guard = mutex
            .lock()
            .map_err(|_| Self::storage_error("provider_poisoned"))?;
        if !guard.is_available() {
            return Err(Self::storage_error("provider_unavailable"));
        }
        Ok(guard)
    }
}

impl Default for Provider {
    fn default() -> Self {
        Self::new()
    }
}
