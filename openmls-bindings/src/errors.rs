//! Binding-neutral error types for OpenMLS mobile adapters

use std::fmt;

/// Stable error categories mapped by each binding adapter.
#[derive(Debug, Clone)]
pub enum MlsError {
    SerializationError,
    DeserializationError,
    MemberNotFound,
    InvalidMessage,
    MessageAlreadyConsumed,
    InvalidCid,
    InvalidGroupId,
    StorageError,
    GroupNotFound,
    CryptoError,
    InvalidState,
    ExternalCommitError,
    InternalError,
    NoMatchingKeyPackage,
    // Append-only codes: preserve every existing variant ordinal.
    LifetimeRangeInvalid,
    LeafNotYetValid,
    KeyPackageExpired,
    InvalidClock,
    StorageCorruption,
    GroupInfoInvalid,
    EpochConflict,
    TransportUnknown,
    AcceptanceMetadataInvalid,
    TooDistantInThePast,
    TooDistantInTheFuture,
    WrongEpoch,
    NoPastEpochData,
    CannotDecryptOwnMessage,
    AeadDecryptionError,
}

impl fmt::Display for MlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MlsError::SerializationError => {
                write!(f, "MLS_SERIALIZATION_ERROR: Serialization error")
            }
            MlsError::DeserializationError => {
                write!(f, "MLS_DESERIALIZATION_ERROR: Deserialization error")
            }
            MlsError::MemberNotFound => write!(f, "MLS_MEMBER_NOT_FOUND: Member not found"),
            MlsError::InvalidMessage => write!(f, "MLS_INVALID_MESSAGE: Invalid message"),
            MlsError::MessageAlreadyConsumed => {
                write!(
                    f,
                    "MLS_MESSAGE_ALREADY_CONSUMED: Message ratchet secret was already consumed"
                )
            }
            MlsError::InvalidCid => write!(f, "MLS_INVALID_CID: Invalid CID format"),
            MlsError::InvalidGroupId => {
                write!(f, "MLS_INVALID_GROUP_ID: Invalid MLS GroupId")
            }
            MlsError::StorageError => write!(f, "MLS_STORAGE_ERROR: Storage operation failed"),
            MlsError::GroupNotFound => {
                write!(f, "MLS_GROUP_NOT_FOUND: Group not found in storage")
            }
            MlsError::CryptoError => write!(f, "MLS_CRYPTO_ERROR: Crypto operation failed"),
            MlsError::InvalidState => write!(f, "MLS_INVALID_STATE: Invalid state"),
            MlsError::ExternalCommitError => {
                write!(f, "MLS_EXTERNAL_COMMIT_ERROR: External commit failed")
            }
            MlsError::InternalError => write!(f, "MLS_INTERNAL_ERROR: Internal error"),
            MlsError::LifetimeRangeInvalid => {
                write!(f, "MLS_LIFETIMERANGEINVALID: LifetimeRangeInvalid")
            }
            MlsError::LeafNotYetValid => write!(f, "MLS_LEAFNOTYETVALID: LeafNotYetValid"),
            MlsError::KeyPackageExpired => write!(f, "MLS_KEYPACKAGEEXPIRED: KeyPackageExpired"),
            MlsError::InvalidClock => write!(f, "MLS_INVALIDCLOCK: InvalidClock"),
            MlsError::StorageCorruption => write!(f, "MLS_STORAGECORRUPTION: StorageCorruption"),
            MlsError::GroupInfoInvalid => write!(f, "MLS_GROUPINFOINVALID: GroupInfoInvalid"),
            MlsError::EpochConflict => write!(f, "MLS_EPOCHCONFLICT: EpochConflict"),
            MlsError::TransportUnknown => write!(f, "MLS_TRANSPORTUNKNOWN: TransportUnknown"),
            MlsError::AcceptanceMetadataInvalid => write!(
                f,
                "MLS_ACCEPTANCE_METADATA_INVALID: Acceptance metadata rejected"
            ),
            MlsError::NoMatchingKeyPackage => {
                write!(f, "MLS_NO_MATCHING_KEY_PACKAGE: No matching key package")
            }
            MlsError::TooDistantInThePast => {
                write!(f, "MLS_TOO_DISTANT_IN_THE_PAST: Generation is too old to be processed")
            }
            MlsError::TooDistantInTheFuture => {
                write!(f, "MLS_TOO_DISTANT_IN_THE_FUTURE: Generation is too far in the future to be processed")
            }
            MlsError::WrongEpoch => {
                write!(f, "MLS_WRONG_EPOCH: Message epoch differs from the group's epoch")
            }
            MlsError::NoPastEpochData => {
                write!(f, "MLS_NO_PAST_EPOCH_DATA: The message is from an epoch too far in the past")
            }
            MlsError::CannotDecryptOwnMessage => {
                write!(f, "MLS_CANNOT_DECRYPT_OWN_MESSAGE: Cannot decrypt own messages")
            }
            MlsError::AeadDecryptionError => {
                write!(f, "MLS_AEAD_DECRYPTION_ERROR: An error occurred during AEAD decryption")
            }
        }
    }
}

impl std::error::Error for MlsError {}

impl MlsError {
    /// Stable PascalCase variant name matching UniFFI `MlsError` enum names.
    pub fn variant_name(&self) -> &'static str {
        match self {
            MlsError::SerializationError => "SerializationError",
            MlsError::DeserializationError => "DeserializationError",
            MlsError::MemberNotFound => "MemberNotFound",
            MlsError::InvalidMessage => "InvalidMessage",
            MlsError::MessageAlreadyConsumed => "MessageAlreadyConsumed",
            MlsError::InvalidCid => "InvalidCid",
            MlsError::InvalidGroupId => "InvalidGroupId",
            MlsError::StorageError => "StorageError",
            MlsError::GroupNotFound => "GroupNotFound",
            MlsError::CryptoError => "CryptoError",
            MlsError::InvalidState => "InvalidState",
            MlsError::ExternalCommitError => "ExternalCommitError",
            MlsError::InternalError => "InternalError",
            MlsError::NoMatchingKeyPackage => "NoMatchingKeyPackage",
            MlsError::LifetimeRangeInvalid => "LifetimeRangeInvalid",
            MlsError::LeafNotYetValid => "LeafNotYetValid",
            MlsError::KeyPackageExpired => "KeyPackageExpired",
            MlsError::InvalidClock => "InvalidClock",
            MlsError::StorageCorruption => "StorageCorruption",
            MlsError::GroupInfoInvalid => "GroupInfoInvalid",
            MlsError::EpochConflict => "EpochConflict",
            MlsError::TransportUnknown => "TransportUnknown",
            MlsError::AcceptanceMetadataInvalid => "AcceptanceMetadataInvalid",
            MlsError::TooDistantInThePast => "TooDistantInThePast",
            MlsError::TooDistantInTheFuture => "TooDistantInTheFuture",
            MlsError::WrongEpoch => "WrongEpoch",
            MlsError::NoPastEpochData => "NoPastEpochData",
            MlsError::CannotDecryptOwnMessage => "CannotDecryptOwnMessage",
            MlsError::AeadDecryptionError => "AeadDecryptionError",
        }
    }

    pub(crate) fn from_leaf_validation(
        error: openmls::treesync::errors::LeafNodeValidationError,
    ) -> Self {
        use openmls::treesync::errors::{LeafNodeValidationError, LifetimeError};
        match error {
            LeafNodeValidationError::Lifetime(
                LifetimeError::RangeTooBig | LifetimeError::InvalidRange,
            ) => Self::LifetimeRangeInvalid,
            LeafNodeValidationError::Lifetime(LifetimeError::NotYetValid) => Self::LeafNotYetValid,
            LeafNodeValidationError::Lifetime(LifetimeError::NotCurrent) => Self::KeyPackageExpired,
            LeafNodeValidationError::Lifetime(LifetimeError::InvalidClock) => Self::InvalidClock,
            _ => Self::GroupInfoInvalid,
        }
    }

    pub(crate) fn from_creation<StorageError>(
        error: openmls::prelude::CreationFromExternalError<StorageError>,
    ) -> Self {
        use openmls::prelude::CreationFromExternalError;
        match error {
            CreationFromExternalError::LeafNodeValidation(error) => {
                Self::from_leaf_validation(error)
            }
            CreationFromExternalError::WriteToStorageError(_) => Self::StorageError,
            _ => Self::GroupInfoInvalid,
        }
    }

    pub(crate) fn from_welcome<StorageError>(
        error: openmls::group::WelcomeError<StorageError>,
    ) -> Self {
        use openmls::group::WelcomeError;
        match error {
            WelcomeError::NoMatchingKeyPackage => Self::NoMatchingKeyPackage,
            WelcomeError::StorageError(_) => Self::StorageError,
            WelcomeError::PublicGroupError(error) => Self::from_creation(error),
            WelcomeError::LeafNodeValidation(error) => Self::from_leaf_validation(error),
            _ => Self::GroupInfoInvalid,
        }
    }
}
