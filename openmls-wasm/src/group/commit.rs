//! Commit APIs for finalizing proposals

use std::collections::HashSet;

use js_sys::Uint8Array;
use openmls::framing::MlsMessageOut;
use openmls::messages::group_info::GroupInfo;
use openmls::prelude::LeafNodeIndex;
use openmls_traits::OpenMlsProvider;
use sha2::{Digest, Sha256};
use tls_codec::Serialize;
use wasm_bindgen::{prelude::*, JsCast};

use crate::{
    errors::{MlsError, MlsErrorCode},
    identity::{Identity, KeyPackage},
    Group, Provider,
};

/// Bundle containing commit message and optional welcome
#[wasm_bindgen]
pub struct CommitBundle {
    commit: Vec<u8>,
    welcome: Option<Vec<u8>>,
    group_info: Option<Vec<u8>>,
}

#[wasm_bindgen]
impl CommitBundle {
    /// Get the commit message bytes
    #[wasm_bindgen(getter)]
    pub fn commit(&self) -> Vec<u8> {
        self.commit.clone()
    }

    /// Get the welcome message bytes (if any new members were added)
    #[wasm_bindgen(getter)]
    pub fn welcome(&self) -> Option<Vec<u8>> {
        self.welcome.clone()
    }

    /// Get the group info bytes
    #[wasm_bindgen(getter)]
    pub fn group_info(&self) -> Option<Vec<u8>> {
        self.group_info.clone()
    }

    /// Check if this commit includes a welcome (new members added)
    pub fn has_welcome(&self) -> bool {
        self.welcome.is_some()
    }

    /// Get commit as Uint8Array
    pub fn commit_as_uint8array(&self) -> Uint8Array {
        unsafe { Uint8Array::new(&Uint8Array::view(&self.commit)) }
    }

    /// Get welcome as Uint8Array (returns empty if no welcome)
    pub fn welcome_as_uint8array(&self) -> Uint8Array {
        match &self.welcome {
            Some(w) => unsafe { Uint8Array::new(&Uint8Array::view(w)) },
            None => Uint8Array::new_with_length(0),
        }
    }
}

/// Result of committing group changes with optional signature-key-hash evictions.
#[wasm_bindgen]
pub struct CommitGroupChangesResult {
    commit_bundle: Option<CommitBundle>,
    removed_hashes: Vec<Vec<u8>>,
    not_found_hashes: Vec<Vec<u8>>,
}

#[wasm_bindgen]
impl CommitGroupChangesResult {
    /// Take the generated CommitBundle (or `undefined` when all requested
    /// signature-key hashes were already absent and no other operations applied).
    #[wasm_bindgen(getter)]
    pub fn commit_bundle(&mut self) -> Option<CommitBundle> {
        self.commit_bundle.take()
    }

    /// Whether a commit bundle was produced.
    #[wasm_bindgen(getter)]
    pub fn has_commit(&self) -> bool {
        self.commit_bundle.is_some()
    }

    /// Array of 32-byte Uint8Array SHA-256 signature-key hashes removed by this commit.
    pub fn removed_hashes(&self) -> js_sys::Array {
        bytes_vec_to_js_array(&self.removed_hashes)
    }

    /// Array of 32-byte Uint8Array SHA-256 signature-key hashes not found in the tree.
    pub fn not_found_hashes(&self) -> js_sys::Array {
        bytes_vec_to_js_array(&self.not_found_hashes)
    }
}

impl CommitGroupChangesResult {
    /// Pure-Rust accessor for native unit tests and Rust consumers.
    pub fn commit_bundle_ref(&self) -> Option<&CommitBundle> {
        self.commit_bundle.as_ref()
    }

    /// Pure-Rust accessor for removed signature-key hashes.
    pub fn removed_hashes_vec(&self) -> &[Vec<u8>] {
        &self.removed_hashes
    }

    /// Pure-Rust accessor for absent signature-key hashes.
    pub fn not_found_hashes_vec(&self) -> &[Vec<u8>] {
        &self.not_found_hashes
    }
}

fn bytes_vec_to_js_array(items: &[Vec<u8>]) -> js_sys::Array {
    let arr = js_sys::Array::new_with_length(items.len() as u32);
    for (idx, bytes) in items.iter().enumerate() {
        arr.set(idx as u32, Uint8Array::from(bytes.as_slice()).into());
    }
    arr
}

impl CommitBundle {
    pub(crate) fn try_new_typed(
        commit: &MlsMessageOut,
        welcome: Option<&MlsMessageOut>,
        group_info: Option<GroupInfo>,
    ) -> Result<Self, MlsError> {
        let mut commit_bytes = vec![];
        commit
            .tls_serialize(&mut commit_bytes)
            .map_err(|_| MlsError::new(MlsErrorCode::SerializationError, "Commit serialization failed"))?;

        let welcome_bytes = welcome
            .map(|w| {
                let mut bytes = vec![];
                w.tls_serialize(&mut bytes).map_err(|_| {
                    MlsError::new(MlsErrorCode::SerializationError, "Welcome serialization failed")
                })?;
                Ok::<_, MlsError>(bytes)
            })
            .transpose()?;

        let group_info_bytes = group_info
            .map(|gi| {
                let mls_msg: MlsMessageOut = gi.into();
                let mut bytes = vec![];
                mls_msg.tls_serialize(&mut bytes).map_err(|_| {
                    MlsError::new(
                        MlsErrorCode::SerializationError,
                        "GroupInfo serialization failed",
                    )
                })?;
                Ok::<_, MlsError>(bytes)
            })
            .transpose()?;

        Ok(Self {
            commit: commit_bytes,
            welcome: welcome_bytes,
            group_info: group_info_bytes,
        })
    }

    pub(crate) fn try_new(
        commit: &MlsMessageOut,
        welcome: Option<&MlsMessageOut>,
        group_info: Option<GroupInfo>,
    ) -> Result<Self, JsError> {
        Self::try_new_typed(commit, welcome, group_info)
            .map_err(|err| JsError::new(&format!("[{}] {}", err.code_name(), err.message())))
    }
    pub(crate) fn new(
        commit: &MlsMessageOut,
        welcome: Option<&MlsMessageOut>,
        group_info: Option<GroupInfo>,
    ) -> Self {
        let mut commit_bytes = vec![];
        commit.tls_serialize(&mut commit_bytes).unwrap();

        let welcome_bytes = welcome.map(|w| {
            let mut bytes = vec![];
            w.tls_serialize(&mut bytes).unwrap();
            bytes
        });

        // IMPORTANT: GroupInfo must be wrapped as MlsMessageOut before serialization.
        // join_external() deserializes via MlsMessageIn::tls_deserialize(), which expects
        // an MlsMessageOut-wrapped GroupInfo (not raw GroupInfo bytes).
        // Converting GroupInfo → MlsMessageOut via Into trait produces the correct wire format.
        let group_info_bytes = group_info.map(|gi| {
            let mls_msg: MlsMessageOut = gi.into();
            let mut bytes = vec![];
            mls_msg.tls_serialize(&mut bytes).unwrap();
            bytes
        });

        Self {
            commit: commit_bytes,
            welcome: welcome_bytes,
            group_info: group_info_bytes,
        }
    }

    /// Create from tuple (commit, welcome, group_info)
    pub(crate) fn from_add_tuple(
        commit: MlsMessageOut,
        welcome: MlsMessageOut,
        group_info: Option<GroupInfo>,
    ) -> Self {
        Self::new(&commit, Some(&welcome), group_info)
    }

    /// Create from tuple (commit, optional_welcome, group_info)
    pub(crate) fn from_remove_tuple(
        commit: MlsMessageOut,
        welcome: Option<MlsMessageOut>,
        group_info: Option<GroupInfo>,
    ) -> Self {
        Self::new(&commit, welcome.as_ref(), group_info)
    }
}

// Commit methods for Group
#[wasm_bindgen]
impl Group {
    /// Commit all pending proposals
    ///
    /// This creates a commit message that includes all queued proposals.
    /// Use `merge_pending_commit` after the DS confirms the commit.
    pub fn commit_pending_proposals(
        &mut self,
        provider: &Provider,
        sender: &Identity,
    ) -> Result<CommitBundle, JsError> {
        // Auto-clear stale pending commit from a previous failed operation
        if self.mls_group.pending_commit().is_some() {
            self.mls_group
                .clear_pending_commit(provider.0.storage())
                .map_err(|e| JsError::new(&format!("Failed to clear pending commit: {e}")))?;
        }

        let (commit_msg, welcome_msg, group_info) = self
            .mls_group
            .commit_to_pending_proposals(provider.as_ref(), &sender.keypair)?;

        Ok(CommitBundle::new(
            &commit_msg,
            welcome_msg.as_ref(),
            group_info,
        ))
    }

    /// Merge the pending commit after DS confirmation
    pub fn merge_pending_commit(&mut self, provider: &mut Provider) -> Result<(), JsError> {
        self.mls_group
            .merge_pending_commit(provider.as_mut())
            .map_err(|e| JsError::new(&format!("Failed to merge pending commit: {e}")))
    }

    /// Discard the pending commit (rollback)
    pub fn clear_pending_commit(&mut self, provider: &mut Provider) -> Result<(), JsError> {
        self.mls_group
            .clear_pending_commit(provider.0.storage())
            .map_err(|e| JsError::new(&format!("Failed to clear pending commit: {e}")))
    }

    /// Add members and commit immediately (convenience method)
    ///
    /// Use this when you want to add members without batching.
    /// For batch operations, use `propose_add_member` + `commit_pending_proposals`.
    pub fn add_members(
        &mut self,
        provider: &Provider,
        sender: &Identity,
        new_members: Vec<KeyPackage>,
    ) -> Result<CommitBundle, JsError> {
        // Auto-clear stale pending commit from a previous failed operation
        if self.mls_group.pending_commit().is_some() {
            self.mls_group
                .clear_pending_commit(provider.0.storage())
                .map_err(|e| JsError::new(&format!("Failed to clear pending commit: {e}")))?;
        }

        // Collect existing members' signature keys to filter duplicates
        let existing_sig_keys: std::collections::HashSet<Vec<u8>> = self
            .mls_group
            .members()
            .map(|m| m.signature_key.clone())
            .collect();

        let key_packages: Vec<_> = new_members
            .iter()
            .filter(|kp| {
                let sig_key = kp.0.leaf_node().signature_key().as_slice().to_vec();
                !existing_sig_keys.contains(&sig_key)
            })
            .map(|kp| kp.0.clone())
            .collect();

        if key_packages.is_empty() {
            return Err(JsError::new("All members already in group, nothing to add"));
        }

        let (commit_msg, welcome_msg, group_info) =
            self.mls_group
                .add_members(provider.as_ref(), &sender.keypair, &key_packages)?;

        Ok(CommitBundle::from_add_tuple(
            commit_msg,
            welcome_msg,
            group_info,
        ))
    }

    /// Add a user with multiple devices and commit immediately
    ///
    /// Each KeyPackage represents one device of the same user.
    /// All devices are added in a single commit.
    pub fn add_user(
        &mut self,
        provider: &Provider,
        sender: &Identity,
        device_key_packages: Vec<KeyPackage>,
    ) -> Result<CommitBundle, JsError> {
        if device_key_packages.is_empty() {
            return Err(JsError::new("At least one KeyPackage is required"));
        }
        self.add_members(provider, sender, device_key_packages)
    }

    /// Remove members and commit immediately (convenience method)
    pub fn remove_members(
        &mut self,
        provider: &Provider,
        sender: &Identity,
        member_indices: &[u32],
    ) -> Result<CommitBundle, JsError> {
        let leaf_indices: Vec<_> = member_indices
            .iter()
            .map(|i| LeafNodeIndex::new(*i))
            .collect();

        let (commit_msg, welcome_msg, group_info) =
            self.mls_group
                .remove_members(provider.as_ref(), &sender.keypair, &leaf_indices)?;

        Ok(CommitBundle::from_remove_tuple(
            commit_msg,
            welcome_msg,
            group_info,
        ))
    }

    /// Remove ALL devices of a user by user_id and commit immediately
    ///
    /// A user with N devices will have N leaf nodes in the group.
    /// This method finds all of them and removes them in a single commit.
    pub fn remove_user(
        &mut self,
        provider: &Provider,
        sender: &Identity,
        user_id: &str,
    ) -> Result<CommitBundle, JsError> {
        let member_indices: Vec<u32> = self
            .members_by_user_id(user_id)
            .iter()
            .map(|m| m.index())
            .collect();

        if member_indices.is_empty() {
            return Err(JsError::new(&format!(
                "No members found for user_id: {user_id}"
            )));
        }

        self.remove_members(provider, sender, &member_indices)
    }

    /// Remove multiple users (all their devices) and commit immediately
    ///
    /// Each user_id may have multiple leaf nodes (devices).
    /// This method finds ALL leaf nodes for ALL specified users
    /// and removes them in a single commit.
    pub fn remove_users(
        &mut self,
        provider: &Provider,
        sender: &Identity,
        user_ids: Vec<String>,
    ) -> Result<CommitBundle, JsError> {
        let mut member_indices: Vec<u32> = Vec::new();

        for user_id in &user_ids {
            let indices: Vec<u32> = self
                .members_by_user_id(user_id)
                .iter()
                .map(|m| m.index())
                .collect();
            member_indices.extend(indices);
        }

        // Deduplicate in case of overlapping queries
        member_indices.sort();
        member_indices.dedup();

        if member_indices.is_empty() {
            return Err(JsError::new(&format!(
                "No members found for user_ids: {:?}",
                user_ids
            )));
        }

        self.remove_members(provider, sender, &member_indices)
    }

    /// Create one inline commit containing removals, adds, and/or a self-update.
    ///
    /// This API uses `commit_builder().consume_proposal_store(false)` so the
    /// resulting commit contains only the changes requested by this call. The
    /// remove/add proposals are owned by the commit and encoded by value, which
    /// avoids receivers depending on standalone proposal messages being delivered
    /// before the commit.
    pub fn commit_group_changes(
        &mut self,
        provider: &Provider,
        sender: &Identity,
        remove_user_ids: Vec<String>,
        add_members: Vec<KeyPackage>,
        force_self_update: bool,
    ) -> Result<CommitBundle, JsError> {
        if self.mls_group.pending_commit().is_some() {
            self.mls_group
                .clear_pending_commit(provider.0.storage())
                .map_err(|e| JsError::new(&format!("Failed to clear pending commit: {e}")))?;
        }

        let own_leaf_index = self.mls_group.own_leaf_index().u32();
        let mut remove_indices: Vec<u32> = Vec::new();

        for user_id in &remove_user_ids {
            for member in self.members_by_user_id(user_id) {
                if member.index() == own_leaf_index {
                    return Err(JsError::new(
                        "commit_group_changes cannot remove the sender's own leaf",
                    ));
                }
                remove_indices.push(member.index());
            }
        }

        remove_indices.sort_unstable();
        remove_indices.dedup();

        let removed_index_set: HashSet<u32> = remove_indices.iter().copied().collect();
        let existing_sig_keys: HashSet<Vec<u8>> = self
            .mls_group
            .members()
            .filter(|member| !removed_index_set.contains(&member.index.u32()))
            .map(|member| member.signature_key.clone())
            .collect();

        let key_packages: Vec<_> = add_members
            .iter()
            .filter(|kp| {
                let sig_key = kp.0.leaf_node().signature_key().as_slice().to_vec();
                !existing_sig_keys.contains(&sig_key)
            })
            .map(|kp| kp.0.clone())
            .collect();

        if remove_indices.is_empty() && key_packages.is_empty() && !force_self_update {
            return Err(JsError::new(
                "commit_group_changes requires at least one remove, add, or self-update operation",
            ));
        }

        let leaf_indices = remove_indices.into_iter().map(LeafNodeIndex::new);
        let commit_bundle = self
            .mls_group
            .commit_builder()
            .consume_proposal_store(false)
            .propose_removals(leaf_indices)
            .propose_adds(key_packages)
            .force_self_update(force_self_update)
            .load_psks(provider.0.storage())?
            .build(provider.0.rand(), provider.0.crypto(), &sender.keypair, |_| true)?
            .stage_commit(provider.as_ref())?;

        let (commit_msg, welcome, group_info) = commit_bundle.into_contents();
        let welcome_msg = welcome
            .map(|w| MlsMessageOut::from_welcome(w, openmls::prelude::ProtocolVersion::Mls10));

        Ok(CommitBundle::try_new(
            &commit_msg,
            welcome_msg.as_ref(),
            group_info,
        )?)
    }

    /// Create one inline commit containing removals (by user ID and/or by
    /// `SHA-256(signature_key)`), adds, and/or a self-update.
    ///
    /// `remove_signature_key_hashes` is a JS Array of 32-byte `Uint8Array` digests.
    /// When `remove_signature_key_hashes` is non-empty and all target hashes are
    /// already absent from the ratchet tree (with no other removals, adds, or
    /// `force_self_update`), returns `CommitGroupChangesResult` with `has_commit = false`
    /// and populated `not_found_hashes` without mutating group state.
    pub fn commit_group_changes_with_signature_key_hashes(
        &mut self,
        provider: &Provider,
        sender: &Identity,
        remove_user_ids: Vec<String>,
        remove_signature_key_hashes: js_sys::Array,
        add_members: Vec<KeyPackage>,
        force_self_update: bool,
    ) -> Result<CommitGroupChangesResult, JsError> {
        let mut hashes = Vec::with_capacity(remove_signature_key_hashes.length() as usize);
        for idx in 0..remove_signature_key_hashes.length() {
            let val = remove_signature_key_hashes.get(idx);
            let arr = val.dyn_into::<Uint8Array>().map_err(|_| {
                JsError::new("remove_signature_key_hashes entries must be Uint8Array")
            })?;
            hashes.push(arr.to_vec());
        }
        self.commit_group_changes_with_signature_key_hashes_vec(
            provider,
            sender,
            remove_user_ids,
            hashes,
            add_members,
            force_self_update,
        )
        .map_err(|err| JsError::new(&format!("[{}] {}", err.code_name(), err.message())))
    }

    /// Create one inline commit that removes stale members and adds new members.
    ///
    /// This is an intent-specific wrapper for SDK callsites. It intentionally
    /// shares the implementation of `commit_group_changes` so duplicate
    /// add/remove validation cannot drift.
    pub fn commit_member_add_with_removals(
        &mut self,
        provider: &Provider,
        sender: &Identity,
        remove_user_ids: Vec<String>,
        add_members: Vec<KeyPackage>,
    ) -> Result<CommitBundle, JsError> {
        self.commit_group_changes(provider, sender, remove_user_ids, add_members, false)
    }

    /// Create one inline commit that removes stale members and rotates the sender leaf.
    pub fn commit_self_update_with_removals(
        &mut self,
        provider: &Provider,
        sender: &Identity,
        remove_user_ids: Vec<String>,
    ) -> Result<CommitBundle, JsError> {
        self.commit_group_changes(provider, sender, remove_user_ids, vec![], true)
    }

    /// Create one inline commit that removes one or more members.
    pub fn commit_member_removals(
        &mut self,
        provider: &Provider,
        sender: &Identity,
        remove_user_ids: Vec<String>,
    ) -> Result<CommitBundle, JsError> {
        self.commit_group_changes(provider, sender, remove_user_ids, vec![], false)
    }

    /// Key rotation with immediate commit (convenience method)
    pub fn self_update(
        &mut self,
        provider: &Provider,
        sender: &Identity,
    ) -> Result<CommitBundle, JsError> {
        let bundle = self.mls_group.self_update(
            provider.as_ref(),
            &sender.keypair,
            openmls::prelude::LeafNodeParameters::default(),
        )?;

        let (commit_msg, welcome, group_info) = bundle.into_contents();
        let welcome_msg = welcome
            .map(|w| MlsMessageOut::from_welcome(w, openmls::prelude::ProtocolVersion::Mls10));

        Ok(CommitBundle::from_remove_tuple(
            commit_msg,
            welcome_msg,
            group_info,
        ))
    }

    /// Combined propose and commit for adding a single member
    /// This is kept for backwards compatibility with demo code
    pub fn propose_and_commit_add(
        &mut self,
        provider: &Provider,
        sender: &Identity,
        new_member: &KeyPackage,
    ) -> Result<AddMessages, JsError> {
        let (proposal_msg, _proposal_ref) =
            self.mls_group
                .propose_add_member(provider.as_ref(), &sender.keypair, &new_member.0)?;

        let (commit_msg, welcome_msg, group_info) = self
            .mls_group
            .commit_to_pending_proposals(&provider.0, &sender.keypair)?;

        let welcome_msg = welcome_msg.ok_or_else(|| MlsError::no_welcome())?;

        let proposal = mls_message_to_uint8array(&proposal_msg);
        let commit = mls_message_to_uint8array(&commit_msg);
        let welcome = mls_message_to_uint8array(&welcome_msg);

        let group_info_bytes = group_info.map(|gi| {
            let mut bytes = vec![];
            gi.tls_serialize(&mut bytes).unwrap();
            bytes
        });

        Ok(AddMessages {
            proposal,
            commit,
            welcome,
            group_info: group_info_bytes,
        })
    }
}

/// Messages generated when adding a member (legacy format)
#[wasm_bindgen]
pub struct AddMessages {
    proposal: Uint8Array,
    commit: Uint8Array,
    welcome: Uint8Array,
    group_info: Option<Vec<u8>>,
}

#[wasm_bindgen]
impl AddMessages {
    #[wasm_bindgen(getter)]
    pub fn proposal(&self) -> Uint8Array {
        self.proposal.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn commit(&self) -> Uint8Array {
        self.commit.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn welcome(&self) -> Uint8Array {
        self.welcome.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn group_info(&self) -> Option<Vec<u8>> {
        self.group_info.clone()
    }
}

fn mls_message_to_uint8array(msg: &MlsMessageOut) -> Uint8Array {
    let mut serialized = vec![];
    msg.tls_serialize(&mut serialized).unwrap();
    unsafe { Uint8Array::new(&Uint8Array::view(&serialized)) }
}

impl Group {
    /// Native-safe pure-Rust implementation of `commit_group_changes_with_signature_key_hashes`
    /// returning typed `MlsError` without touching `wasm_bindgen::JsError`.
    pub fn commit_group_changes_with_signature_key_hashes_vec(
        &mut self,
        provider: &Provider,
        sender: &Identity,
        remove_user_ids: Vec<String>,
        remove_signature_key_hashes: Vec<Vec<u8>>,
        add_members: Vec<KeyPackage>,
        force_self_update: bool,
    ) -> Result<CommitGroupChangesResult, MlsError> {
        let mut seen_hashes: HashSet<[u8; 32]> = HashSet::new();
        let mut unique_hashes: Vec<[u8; 32]> = Vec::new();
        for raw_hash in remove_signature_key_hashes {
            let hash: [u8; 32] = raw_hash.try_into().map_err(|_| {
                MlsError::new(
                    MlsErrorCode::SerializationError,
                    "Invalid signature key hash length (expected 32 bytes)",
                )
            })?;
            if seen_hashes.insert(hash) {
                unique_hashes.push(hash);
            }
        }

        let own_leaf_index = self.mls_group.own_leaf_index().u32();
        let mut remove_indices: Vec<u32> = Vec::new();

        for user_id in &remove_user_ids {
            for member in self.members_by_user_id(user_id) {
                if member.index() == own_leaf_index {
                    return Err(MlsError::new(
                        MlsErrorCode::InvalidState,
                        "commit_group_changes_with_signature_key_hashes cannot remove the sender's own leaf",
                    ));
                }
                remove_indices.push(member.index());
            }
        }

        let mut removed_hashes: Vec<Vec<u8>> = Vec::new();
        let mut not_found_hashes: Vec<Vec<u8>> = Vec::new();

        if !unique_hashes.is_empty() {
            let member_hashes: Vec<(u32, [u8; 32])> = self
                .mls_group
                .members()
                .map(|member| {
                    let digest: [u8; 32] = Sha256::digest(&member.signature_key).into();
                    (member.index.u32(), digest)
                })
                .collect();

            for target_hash in &unique_hashes {
                let mut matched_any = false;
                for (leaf_idx, sig_hash) in &member_hashes {
                    if sig_hash != target_hash {
                        continue;
                    }
                    if *leaf_idx == own_leaf_index {
                        return Err(MlsError::new(
                            MlsErrorCode::InvalidState,
                            "commit_group_changes_with_signature_key_hashes cannot remove the sender's own leaf",
                        ));
                    }
                    remove_indices.push(*leaf_idx);
                    matched_any = true;
                }
                if matched_any {
                    removed_hashes.push(target_hash.to_vec());
                } else {
                    not_found_hashes.push(target_hash.to_vec());
                }
            }
        }

        remove_indices.sort_unstable();
        remove_indices.dedup();

        let removed_index_set: HashSet<u32> = remove_indices.iter().copied().collect();
        let existing_sig_keys: HashSet<Vec<u8>> = self
            .mls_group
            .members()
            .filter(|member| !removed_index_set.contains(&member.index.u32()))
            .map(|member| member.signature_key.clone())
            .collect();

        if !seen_hashes.is_empty() {
            for kp in &add_members {
                let add_sig_hash: [u8; 32] =
                    Sha256::digest(kp.0.leaf_node().signature_key().as_slice()).into();
                if seen_hashes.contains(&add_sig_hash) {
                    return Err(MlsError::new(
                        MlsErrorCode::InvalidState,
                        "commit_group_changes_with_signature_key_hashes cannot re-add a targeted eviction signer",
                    ));
                }
            }
        }

        let key_packages: Vec<_> = add_members
            .iter()
            .filter(|kp| {
                let sig_key = kp.0.leaf_node().signature_key().as_slice().to_vec();
                !existing_sig_keys.contains(&sig_key)
            })
            .map(|kp| kp.0.clone())
            .collect();

        if remove_indices.is_empty() && key_packages.is_empty() && !force_self_update {
            if !unique_hashes.is_empty() {
                return Ok(CommitGroupChangesResult {
                    commit_bundle: None,
                    removed_hashes,
                    not_found_hashes,
                });
            }
            return Err(MlsError::new(
                MlsErrorCode::InvalidState,
                "commit_group_changes_with_signature_key_hashes requires at least one remove, add, or self-update operation",
            ));
        }

        if self.mls_group.pending_commit().is_some() {
            return Err(MlsError::new(
                MlsErrorCode::InvalidState,
                "commit_group_changes_with_signature_key_hashes refused while an unresolved pending commit exists",
            ));
        }

        let leaf_indices = remove_indices.into_iter().map(LeafNodeIndex::new);
        let commit_bundle = self
            .mls_group
            .commit_builder()
            .consume_proposal_store(false)
            .propose_removals(leaf_indices)
            .propose_adds(key_packages)
            .force_self_update(force_self_update)
            .load_psks(provider.0.storage())
            .map_err(|_| {
                MlsError::new(
                    MlsErrorCode::StorageError,
                    "Failed to load PSKs for signature-key-hash commit",
                )
            })?
            .build(
                provider.0.rand(),
                provider.0.crypto(),
                &sender.keypair,
                |_| true,
            )
            .map_err(|_| {
                MlsError::new(
                    MlsErrorCode::CryptoError,
                    "Failed to build signature-key-hash commit",
                )
            })?
            .stage_commit(provider.as_ref())
            .map_err(|_| {
                MlsError::new(
                    MlsErrorCode::StorageError,
                    "Failed to stage signature-key-hash commit",
                )
            })?;

        let (commit_msg, welcome, group_info) = commit_bundle.into_contents();
        let welcome_msg = welcome
            .map(|w| MlsMessageOut::from_welcome(w, openmls::prelude::ProtocolVersion::Mls10));

        let bundle = CommitBundle::try_new_typed(&commit_msg, welcome_msg.as_ref(), group_info)?;
        Ok(CommitGroupChangesResult {
            commit_bundle: Some(bundle),
            removed_hashes,
            not_found_hashes,
        })
    }
}
