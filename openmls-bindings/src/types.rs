//! Binding-neutral shared MLS types
use openmls::treesync::RatchetTreeIn;
use tls_codec::{Deserialize, Serialize};

use crate::errors::MlsError;
use crate::group::Group;

// ============================================================================
// Opaque wrapper types
// ============================================================================

/// Ratchet tree for group state synchronization
pub struct RatchetTree {
    pub(crate) inner: RatchetTreeIn,
}

impl Clone for RatchetTree {
    fn clone(&self) -> Self {
        RatchetTree {
            inner: self.inner.clone(),
        }
    }
}

impl RatchetTree {
    /// Serialize this ratchet tree to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.tls_serialize_detached().unwrap()
    }

    /// Deserialize a ratchet tree from bytes
    pub fn from_bytes(data: Vec<u8>) -> crate::MlsResult<RatchetTree> {
        let mut s = data.as_slice();
        let tree =
            RatchetTreeIn::tls_deserialize(&mut s).map_err(|_| MlsError::DeserializationError)?;
        Ok(RatchetTree { inner: tree })
    }
}

// ============================================================================
// Data transfer types (transparent — all fields pub)
// ============================================================================

/// Type of processed message
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    /// Application message (encrypted user content)
    ApplicationMessage,
    /// Proposal message (add/remove/update)
    Proposal,
    /// Commit message (finalizing proposals)
    Commit,
}

/// Information about a group member
pub struct MemberInfo {
    pub index: u32,
    pub user_id: String,
    pub encryption_key: Vec<u8>,
    pub signature_key: Vec<u8>,
}

/// Bundle containing commit message and optional welcome
pub struct CommitBundle {
    pub commit: Vec<u8>,
    pub welcome: Option<Vec<u8>>,
    pub group_info: Option<Vec<u8>>,
}

/// Result of committing group changes with optional signature-key-hash evictions.
///
/// When `remove_signature_key_hashes` was non-empty and every requested hash had
/// already been removed from the ratchet tree (with no other adds/removals/self-update),
/// `commit_bundle` is `None` and `not_found_hashes` lists the absent hashes so callers
/// can close obligations idempotently without generating an empty commit.
pub struct CommitGroupChangesResult {
    pub commit_bundle: Option<CommitBundle>,
    pub removed_hashes: Vec<Vec<u8>>,
    pub not_found_hashes: Vec<Vec<u8>>,
}

/// A proposal message that can be sent to other group members
pub struct ProposalMessage {
    pub bytes: Vec<u8>,
    pub proposal_ref: Vec<u8>,
}

/// Result of processing an incoming message
#[derive(Debug, Clone)]
pub struct ProcessedMessage {
    pub message_type: MessageType,
    pub content: Option<Vec<u8>>,
    pub sender_index: u32,
    pub epoch: u64,
    pub aad: Vec<u8>,
}

/// Private MLS epoch material and its independently verifiable member snapshot.
pub struct ExportedEpochArchiveV2 {
    pub archive_bytes: Vec<u8>,
    pub snapshot_bytes: Vec<u8>,
    pub snapshot_hash: Vec<u8>,
}

/// Authenticated application plaintext recovered from an archived MLS epoch.
pub struct ArchivedMessage {
    pub content: Vec<u8>,
    pub sender_index: u32,
    pub generation: u32,
    pub epoch: u64,
    pub aad: Vec<u8>,
    pub own_message: bool,
}

/// Result of an external join (self-join with GroupInfo).
///
/// Opaque because it contains the opaque `Group` type.
/// Use `group()`, `commit_bytes()`, `is_resync()`, and `removed_own_leaf_index()` accessors.
pub struct ExternalJoinResult {
    pub(crate) group: Group,
    pub(crate) commit: Vec<u8>,
    pub(crate) is_resync: bool,
    pub(crate) removed_own_leaf_index: Option<u32>,
}

impl ExternalJoinResult {
    /// Get the newly joined Group.
    ///
    /// Returns a handle that shares the same underlying MLS state
    /// (cheap Arc clone, not a deep copy).
    pub fn group(&self) -> Group {
        self.group.clone()
    }

    /// Get the commit bytes to send to the server.
    pub fn commit_bytes(&self) -> Vec<u8> {
        self.commit.clone()
    }

    /// Returns `true` if this external join replaced an existing leaf with the
    /// same signature key (RFC 9420 §12.4.3.2 resync).
    pub fn is_resync(&self) -> bool {
        self.is_resync
    }

    /// Returns the removed own leaf index when `is_resync()` is `true`.
    pub fn removed_own_leaf_index(&self) -> Option<u32> {
        self.removed_own_leaf_index
    }
}
/// Immutable bytes committed atomically with the sender ratchet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationSendArtifact {
    pub ciphertext: Vec<u8>,
    pub epoch: u64,
}

/// Output of lock-free deferred batch decryption for a single MLS group.
///
/// Decryption stops at the first error so the caller can durably persist the
/// healthy decrypted prefix `[0..messages.len()]` and handle `failed_index`
/// through the single-message path with exact structured error semantics.
#[derive(Debug, Clone)]
pub struct BatchDecryptOutput {
    pub messages: Vec<ProcessedMessage>,
    pub failed_index: Option<u32>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
}
