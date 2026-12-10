//! Message encryption and processing

use openmls::{
    framing::{MlsMessageBodyIn, MlsMessageIn},
    group::{
        decrypt_with_epoch_archive as openmls_decrypt_with_epoch_archive,
        decrypt_with_epoch_archive_v2 as openmls_decrypt_with_epoch_archive_v2,
        peek_sender_data_from_archive as openmls_peek_sender_data_from_archive, MlsGroup,
        RecoveryDecryptOptions,
    },
};
use openmls_traits::OpenMlsProvider;
use tls_codec::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

use crate::{
    errors::{MlsError, MlsErrorCode},
    identity::Identity,
    Group, Provider,
};

/// Type of processed message
#[wasm_bindgen]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    /// Application message (encrypted user content)
    ApplicationMessage,
    /// Proposal message (add/remove/update)
    Proposal,
    /// Commit message (finalizing proposals)
    Commit,
}

/// Result of processing an incoming message
#[wasm_bindgen]
pub struct ProcessedMessage {
    message_type: MessageType,
    content: Option<Vec<u8>>,
    sender_index: u32,
    epoch: u64,
    aad: Vec<u8>,
}

/// Sender data decoded from an archived epoch.
#[wasm_bindgen]
pub struct ArchivedSenderData {
    sender_index: u32,
    generation: u32,
    epoch: u64,
    content_type: String,
    own_message: bool,
}

#[wasm_bindgen]
impl ArchivedSenderData {
    /// Get the sender's leaf index.
    #[wasm_bindgen(getter)]
    pub fn sender_index(&self) -> u32 {
        self.sender_index
    }

    /// Get the sender ratchet generation.
    #[wasm_bindgen(getter)]
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// Get the MLS epoch.
    #[wasm_bindgen(getter)]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Get the MLS content type.
    #[wasm_bindgen(getter)]
    pub fn content_type(&self) -> String {
        self.content_type.clone()
    }

    /// Whether this message was sent by the archive owner's own leaf.
    #[wasm_bindgen(getter)]
    pub fn own_message(&self) -> bool {
        self.own_message
    }
}

/// Application plaintext recovered from an archived epoch.
#[wasm_bindgen]
pub struct ArchivedMessage {
    content: Vec<u8>,
    sender_index: u32,
    generation: u32,
    epoch: u64,
    aad: Vec<u8>,
    own_message: bool,
}

#[wasm_bindgen]
impl ArchivedMessage {
    /// Get the decrypted application content.
    #[wasm_bindgen(getter)]
    pub fn content(&self) -> Vec<u8> {
        self.content.clone()
    }

    /// Get the sender's leaf index.
    #[wasm_bindgen(getter)]
    pub fn sender_index(&self) -> u32 {
        self.sender_index
    }

    /// Get the sender ratchet generation.
    #[wasm_bindgen(getter)]
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// Get the MLS epoch.
    #[wasm_bindgen(getter)]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Get the additional authenticated data.
    #[wasm_bindgen(getter)]
    pub fn aad(&self) -> Vec<u8> {
        self.aad.clone()
    }

    /// Whether this message was sent by the archive owner's own leaf.
    #[wasm_bindgen(getter)]
    pub fn own_message(&self) -> bool {
        self.own_message
    }
}

#[wasm_bindgen]
impl ProcessedMessage {
    /// Get the type of message
    #[wasm_bindgen(getter)]
    pub fn message_type(&self) -> MessageType {
        self.message_type
    }

    /// Get the decrypted content (only for ApplicationMessage)
    #[wasm_bindgen(getter)]
    pub fn content(&self) -> Option<Vec<u8>> {
        self.content.clone()
    }

    /// Get the sender's leaf index
    #[wasm_bindgen(getter)]
    pub fn sender_index(&self) -> u32 {
        self.sender_index
    }

    /// Get the epoch this message belongs to
    #[wasm_bindgen(getter)]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Get the Additional Authenticated Data (AAD) from the message
    /// This is the metadata that was bound to the ciphertext during encryption
    #[wasm_bindgen(getter)]
    pub fn aad(&self) -> Vec<u8> {
        self.aad.clone()
    }

    /// Check if this is an application message
    pub fn is_application_message(&self) -> bool {
        self.message_type == MessageType::ApplicationMessage
    }

    /// Check if this is a proposal
    pub fn is_proposal(&self) -> bool {
        self.message_type == MessageType::Proposal
    }

    /// Check if this is a commit
    pub fn is_commit(&self) -> bool {
        self.message_type == MessageType::Commit
    }
}

/// Decrypt sender data using an archived epoch without consuming the message ratchet.
#[wasm_bindgen]
pub fn peek_sender_data_from_archive(
    provider: &Provider,
    archive: &[u8],
    ciphertext: &[u8],
) -> Result<ArchivedSenderData, JsError> {
    let sender_data =
        openmls_peek_sender_data_from_archive(provider.0.crypto(), archive, ciphertext)
            .map_err(|e| JsError::new(&format!("Peek archived sender data error: {e}")))?;
    Ok(ArchivedSenderData {
        sender_index: sender_data.sender_index,
        generation: sender_data.generation,
        epoch: sender_data.epoch,
        content_type: format!("{:?}", sender_data.content_type),
        own_message: sender_data.own_message,
    })
}

/// Decrypt and verify an MLS private message using archived epoch state.
///
/// `max_forward_distance` uses `0` as "use archive default".
#[wasm_bindgen]
pub fn decrypt_with_epoch_archive(
    provider: &Provider,
    archive: &[u8],
    ciphertext: &[u8],
    allow_own_messages: bool,
    max_forward_distance: u32,
) -> Result<ArchivedMessage, JsError> {
    let max_forward_distance = (max_forward_distance != 0).then_some(max_forward_distance);
    let plaintext = openmls_decrypt_with_epoch_archive(
        provider.0.crypto(),
        archive,
        ciphertext,
        RecoveryDecryptOptions {
            allow_own_messages,
            max_forward_distance,
        },
    )
    .map_err(|e| JsError::new(&format!("Decrypt with epoch archive error: {e}")))?;
    Ok(ArchivedMessage {
        content: plaintext.content,
        sender_index: plaintext.sender_index,
        generation: plaintext.generation,
        epoch: plaintext.epoch,
        aad: plaintext.aad,
        own_message: plaintext.own_message,
    })
}

/// Decrypt and verify an MLS private message using a V2 archive + snapshot.
#[wasm_bindgen]
pub fn decrypt_with_epoch_archive_v2(
    provider: &Provider,
    archive: &[u8],
    snapshot: &[u8],
    ciphertext: &[u8],
    allow_own_messages: bool,
    max_forward_distance: u32,
) -> Result<ArchivedMessage, JsError> {
    let max_forward_distance = (max_forward_distance != 0).then_some(max_forward_distance);
    let plaintext = openmls_decrypt_with_epoch_archive_v2(
        provider.0.crypto(),
        archive,
        snapshot,
        ciphertext,
        RecoveryDecryptOptions {
            allow_own_messages,
            max_forward_distance,
        },
    )
    .map_err(|e| JsError::new(&format!("Decrypt with epoch archive v2 error: {e}")))?;
    Ok(ArchivedMessage {
        content: plaintext.content,
        sender_index: plaintext.sender_index,
        generation: plaintext.generation,
        epoch: plaintext.epoch,
        aad: plaintext.aad,
        own_message: plaintext.own_message,
    })
}

// Messaging methods for Group
#[wasm_bindgen]
impl Group {
    /// Create an encrypted message
    ///
    /// # Arguments
    /// * `provider` - Crypto provider
    /// * `sender` - Identity of the sender
    /// * `plaintext` - The message content to encrypt
    ///1
    /// # Returns
    /// Serialized encrypted MLS message
    pub fn create_message(
        &mut self,
        provider: &Provider,
        sender: &Identity,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        let msg_out =
            &self
                .mls_group
                .create_message(provider.as_ref(), &sender.keypair, plaintext)?;
        let mut serialized = vec![];
        msg_out.tls_serialize(&mut serialized)?;
        Ok(serialized)
    }

    /// Set Additional Authenticated Data (AAD) for the next outgoing message
    ///
    /// AAD is authenticated but NOT encrypted - use for metadata that needs
    /// to be bound cryptographically to the ciphertext (e.g., sender_id, channel_id).
    /// AAD is automatically reset after create_message() is called.
    ///
    /// # Arguments
    /// * `aad` - Bytes to use as AAD (typically JSON-serialized metadata)
    pub fn set_aad(&mut self, aad: &[u8]) {
        self.mls_group.set_aad(aad.to_vec());
    }

    /// Create an encrypted message with AAD in one call
    ///
    /// This is a convenience method that sets AAD and creates the message.
    ///
    /// # Arguments
    /// * `provider` - Crypto provider
    /// * `sender` - Identity of the sender
    /// * `plaintext` - The message content to encrypt
    /// * `aad` - Additional authenticated data (metadata to bind to ciphertext)
    pub fn create_message_with_aad(
        &mut self,
        provider: &Provider,
        sender: &Identity,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        self.mls_group.set_aad(aad.to_vec());
        self.create_message(provider, sender, plaintext)
    }

    /// Process an incoming message (decrypt or handle proposal/commit)
    ///
    /// This method handles all MLS message types:
    /// - ApplicationMessage: Returns decrypted content
    /// - Proposal: Stores as pending proposal, returns empty content
    /// - Commit: Merges the staged commit, returns empty content
    pub fn process_message(
        &mut self,
        provider: &mut Provider,
        msg: &[u8],
    ) -> Result<ProcessedMessage, JsError> {
        self.process_message_for(provider, msg, None, false)
            .map_err(|error| JsError::new(&error.to_string()))
    }

    /// Application-only deferred validation: contextual AAD must pass before
    /// durable ratchet mutation. Any rejection reloads the previous durable group.
    pub fn process_application_message(
        &mut self,
        provider: &Provider,
        msg: &[u8],
        expected_aad: Option<Vec<u8>>,
    ) -> Result<ProcessedMessage, JsError> {
        let input = MlsMessageIn::tls_deserialize_exact(msg)
            .map_err(|_| JsError::new("Invalid application message encoding"))?;
        let group_epoch = self.mls_group.epoch().as_u64();
        let (msg_epoch, result) = match input.extract() {
            MlsMessageBodyIn::PrivateMessage(message) => {
                let proto = openmls::framing::ProtocolMessage::from(message);
                let ep = proto.epoch().as_u64();
                (
                    Some(ep),
                    self.mls_group
                        .process_message_deferred(provider.as_ref(), proto),
                )
            }
            _ => return Err(JsError::new("Expected a private application message")),
        };
        let processed = match result {
            Ok(message) => message,
            Err(error) => {
                let mapped = map_process_error_with_epochs(error, Some(group_epoch), msg_epoch);
                self.restore_durable_group_after_historical_failure(provider)?;
                return Err(JsError::new(&mapped.to_string()));
            }
        };
        let aad = processed.aad().to_vec();
        let epoch = processed.epoch().as_u64();
        let sender_index = match processed.sender() {
            openmls::prelude::Sender::Member(index) => index.u32(),
            _ => {
                self.restore_durable_group_after_historical_failure(provider)?;
                return Err(JsError::new("Expected a member application message"));
            }
        };
        if expected_aad.is_some_and(|expected| expected != aad) {
            self.restore_durable_group_after_historical_failure(provider)?;
            return Err(JsError::new("MLS AAD mismatch"));
        }
        let content = match processed.into_content() {
            openmls::framing::ProcessedMessageContent::ApplicationMessage(message) => {
                message.into_bytes()
            }
            _ => {
                self.restore_durable_group_after_historical_failure(provider)?;
                return Err(JsError::new("Expected an application message"));
            }
        };
        if let Err(error) = self.save_state(provider) {
            self.restore_durable_group_after_historical_failure(provider)?;
            return Err(error);
        }
        Ok(ProcessedMessage {
            message_type: MessageType::ApplicationMessage,
            content: Some(content),
            sender_index,
            epoch,
            aad,
        })
    }

    /// Process a durable handshake event using the trusted Bellboy acceptance
    /// timestamp. Application messages must continue to use `process_message`.
    pub fn process_message_at(
        &mut self,
        provider: &mut Provider,
        msg: &[u8],
        server_accepted_at_seconds: u64,
    ) -> Result<ProcessedMessage, JsError> {
        self.process_message_for(provider, msg, Some(server_accepted_at_seconds), false)
            .map_err(|error| JsError::new(&error.to_string()))
    }

    /// Context-verified handshake processing for both live and history lanes.
    pub fn process_message_with_context(
        &mut self,
        provider: &mut Provider,
        msg: &[u8],
        context_json: &str,
        event_id: &str,
        cid: &str,
        group_generation: u64,
        event_epoch: u64,
        defer_secret_persistence: bool,
    ) -> Result<ProcessedMessage, MlsError> {
        use openmls::framing::{AcceptanceBinding, AcceptanceContext, AcceptanceContextError};
        let context = AcceptanceContext::from_json(context_json).map_err(|_| {
            MlsError::new(
                MlsErrorCode::AcceptanceMetadataInvalid,
                "Acceptance metadata rejected",
            )
        })?;
        let accepted_at = context
            .validate(
                AcceptanceBinding {
                    event_id,
                    cid,
                    group_generation,
                    epoch: event_epoch,
                },
                msg,
            )
            .map_err(|error| {
                MlsError::new(
                    match error {
                        AcceptanceContextError::InvalidClock => MlsErrorCode::InvalidClock,
                        _ => MlsErrorCode::AcceptanceMetadataInvalid,
                    },
                    "Acceptance metadata rejected",
                )
            })?;
        let protocol = MlsMessageIn::tls_deserialize_exact(msg)
            .map_err(|_| {
                MlsError::new(
                    MlsErrorCode::DeserializationError,
                    "Invalid handshake encoding",
                )
            })?
            .try_into_protocol_message()
            .map_err(|_| MlsError::new(MlsErrorCode::InvalidMessage, "Expected handshake"))?;
        if !protocol.is_handshake_message() {
            return Err(MlsError::new(
                MlsErrorCode::InvalidMessage,
                "Expected handshake",
            ));
        }
        self.process_message_for(provider, msg, Some(accepted_at), defer_secret_persistence)
    }

    fn process_message_for(
        &mut self,
        provider: &mut Provider,
        msg: &[u8],
        server_accepted_at_seconds: Option<u64>,
        defer_secret_persistence: bool,
    ) -> Result<ProcessedMessage, MlsError> {
        let mut msg_slice = msg;
        let mls_msg = MlsMessageIn::tls_deserialize(&mut msg_slice).map_err(|_| {
            MlsError::new(
                MlsErrorCode::DeserializationError,
                "Message deserialization failed",
            )
        })?;

        if !msg_slice.is_empty() {
            return Err(MlsError::new(
                MlsErrorCode::InvalidMessage,
                "Trailing message bytes",
            ));
        }
        let processed_msg = match mls_msg.extract() {
            MlsMessageBodyIn::PublicMessage(msg) => {
                let result = match server_accepted_at_seconds {
                    Some(accepted_at) if defer_secret_persistence => self
                        .mls_group
                        .process_message_deferred_at(provider.as_ref(), msg, accepted_at),
                    Some(accepted_at) => {
                        self.mls_group
                            .process_message_at(provider.as_ref(), msg, accepted_at)
                    }
                    None => self.mls_group.process_message(provider.as_ref(), msg),
                };
                if result.is_err() && server_accepted_at_seconds.is_some() {
                    self.restore_durable_group_after_historical_failure(provider)
                        .map_err(|_| {
                            MlsError::new(MlsErrorCode::StorageError, "Durable group reload failed")
                        })?;
                }
                result.map_err(map_process_error)?
            }
            MlsMessageBodyIn::PrivateMessage(msg) => {
                let proto = openmls::framing::ProtocolMessage::from(msg);
                let msg_epoch = proto.epoch().as_u64();
                let group_epoch = self.mls_group.epoch().as_u64();
                let result = match server_accepted_at_seconds {
                    Some(accepted_at) if defer_secret_persistence => self
                        .mls_group
                        .process_message_deferred_at(provider.as_ref(), proto, accepted_at),
                    Some(accepted_at) => {
                        self.mls_group
                            .process_message_at(provider.as_ref(), proto, accepted_at)
                    }
                    None => self.mls_group.process_message(provider.as_ref(), proto),
                };
                if result.is_err() && server_accepted_at_seconds.is_some() {
                    self.restore_durable_group_after_historical_failure(provider)
                        .map_err(|_| {
                            MlsError::new(MlsErrorCode::StorageError, "Durable group reload failed")
                        })?;
                }
                result.map_err(|err| map_process_error_with_epochs(err, Some(group_epoch), Some(msg_epoch)))?
            }
            MlsMessageBodyIn::Welcome(_) => {
                return Err(MlsError::new(
                    MlsErrorCode::InvalidMessage,
                    "Use Group::join_with_welcome for Welcome messages",
                ));
            }
            MlsMessageBodyIn::GroupInfo(_) => {
                return Err(MlsError::new(
                    MlsErrorCode::InvalidMessage,
                    "Use Group::join_external for GroupInfo messages",
                ));
            }
            MlsMessageBodyIn::KeyPackage(_) => {
                return Err(MlsError::new(
                    MlsErrorCode::InvalidMessage,
                    "KeyPackage should be processed separately",
                ));
            }
        };

        // Get epoch info
        let epoch = processed_msg.epoch().as_u64();

        // Get sender index - use a default if sender is not a member (external sender)
        let sender_index = if let openmls::prelude::Sender::Member(idx) = processed_msg.sender() {
            idx.u32()
        } else {
            0 // Default for external senders
        };

        // Extract AAD before into_content() consumes the message
        let aad = processed_msg.aad().to_vec();

        match processed_msg.into_content() {
            openmls::framing::ProcessedMessageContent::ApplicationMessage(app_msg) => {
                Ok(ProcessedMessage {
                    message_type: MessageType::ApplicationMessage,
                    content: Some(app_msg.into_bytes()),
                    sender_index,
                    epoch,
                    aad,
                })
            }
            openmls::framing::ProcessedMessageContent::ProposalMessage(proposal)
            | openmls::framing::ProcessedMessageContent::ExternalJoinProposalMessage(proposal) => {
                self.mls_group
                    .store_pending_proposal(provider.0.storage(), *proposal)
                    .map_err(|_| {
                        MlsError::new(MlsErrorCode::StorageError, "Proposal persistence failed")
                    })?;
                Ok(ProcessedMessage {
                    message_type: MessageType::Proposal,
                    content: None,
                    sender_index,
                    epoch,
                    aad,
                })
            }
            openmls::framing::ProcessedMessageContent::StagedCommitMessage(staged_commit) => {
                self.mls_group
                    .merge_staged_commit(provider.as_mut(), *staged_commit)
                    .map_err(|_| {
                        MlsError::new(MlsErrorCode::StorageError, "Commit persistence failed")
                    })?;
                Ok(ProcessedMessage {
                    message_type: MessageType::Commit,
                    content: None,
                    sender_index,
                    epoch,
                    aad,
                })
            }
        }
    }

    /// Process message and return raw bytes (legacy API, for backwards compatibility)
    ///
    /// Returns decrypted bytes for application messages, empty for proposals/commits.
    pub fn process_message_raw(
        &mut self,
        provider: &mut Provider,
        msg: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        let processed = self.process_message(provider, msg)?;
        Ok(processed.content.unwrap_or_default())
    }
}

impl Group {
    fn restore_durable_group_after_historical_failure(
        &mut self,
        provider: &Provider,
    ) -> Result<(), JsError> {
        let group_id = self.mls_group.group_id().clone();
        let durable_group = MlsGroup::load(provider.0.storage(), &group_id)
            .map_err(|error| {
                JsError::new(&format!(
                    "Historical protocol validation failed and durable group reload failed: {error}"
                ))
            })?
            .ok_or_else(|| {
                JsError::new(
                    "Historical protocol validation failed and no durable group state was found",
                )
            })?;
        self.mls_group = durable_group;
        Ok(())
    }
}

const LIVE_GROUP_MAX_PAST_EPOCHS: u64 = 16;

fn map_process_error<E>(error: openmls::prelude::ProcessMessageError<E>) -> MlsError {
    map_process_error_with_epochs(error, None, None)
}

fn map_process_error_with_epochs<E>(
    error: openmls::prelude::ProcessMessageError<E>,
    group_epoch: Option<u64>,
    msg_epoch: Option<u64>,
) -> MlsError {
    use openmls::framing::errors::{MessageDecryptionError, SecretTreeError};
    use openmls::prelude::{ProcessMessageError, ValidationError};
    let (code, detail) = match error {
        ProcessMessageError::StorageError(_) => (MlsErrorCode::StorageError, "Storage operation failed"),
        ProcessMessageError::ValidationError(ValidationError::WrongEpoch) => (
            MlsErrorCode::WrongEpoch,
            "Message epoch differs from the group's epoch.",
        ),
        ProcessMessageError::ValidationError(ValidationError::NoPastEpochData) => (
            MlsErrorCode::NoPastEpochData,
            "The message is from an epoch too far in the past.",
        ),
        ProcessMessageError::ValidationError(ValidationError::CannotDecryptOwnMessage) => (
            MlsErrorCode::CannotDecryptOwnMessage,
            "Cannot decrypt own messages.",
        ),
        ProcessMessageError::ValidationError(ValidationError::UnableToDecrypt(dec_error)) => {
            match dec_error {
                MessageDecryptionError::SecretTreeError(SecretTreeError::SecretReuseError) => (
                    MlsErrorCode::MessageAlreadyConsumed,
                    "The requested secret was deleted to preserve forward secrecy.",
                ),
                MessageDecryptionError::SecretTreeError(SecretTreeError::TooDistantInThePast) => {
                    if let (Some(g_ep), Some(m_ep)) = (group_epoch, msg_epoch) {
                        if g_ep.saturating_sub(m_ep) > LIVE_GROUP_MAX_PAST_EPOCHS {
                            return MlsError::new(
                                MlsErrorCode::NoPastEpochData,
                                "The message is from an epoch too far in the past.",
                            );
                        }
                    }
                    (
                        MlsErrorCode::TooDistantInThePast,
                        "Generation is too old to be processed.",
                    )
                }
                MessageDecryptionError::SecretTreeError(SecretTreeError::TooDistantInTheFuture) => (
                    MlsErrorCode::TooDistantInTheFuture,
                    "Generation is too far in the future to be processed.",
                ),
                MessageDecryptionError::AeadError => (
                    MlsErrorCode::AeadDecryptionError,
                    "An error occurred during AEAD decryption.",
                ),
                _ => (MlsErrorCode::InvalidMessage, "Protocol validation failed"),
            }
        }
        _ => (MlsErrorCode::InvalidMessage, "Protocol validation failed"),
    };
    MlsError::new(code, detail)
}
