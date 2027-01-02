//! Binding-neutral identity and KeyPackage management

use openmls_traits::storage::StorageProvider;

use openmls::{
    credentials::{BasicCredential, CredentialWithKey},
    key_packages::KeyPackage as OpenMlsKeyPackage,
    prelude::SignatureScheme,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use tls_codec::{Deserialize, Serialize};

use crate::{errors::MlsError, provider::Provider};

/// The ciphersuite used for all operations
pub static CIPHERSUITE: openmls_traits::types::Ciphersuite =
    openmls_traits::types::Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

// ============================================================================
// Identity
// ============================================================================

/// Represents a user's MLS identity with credentials and signing keys
pub struct Identity {
    pub(crate) credential_with_key: CredentialWithKey,
    pub(crate) keypair: SignatureKeyPair,
    pub(crate) user_id: String,
}

impl Identity {
    /// Create a new identity for a user
    pub fn new(provider: &Provider, user_id: String) -> crate::MlsResult<Self> {
        let signature_scheme = SignatureScheme::ED25519;
        let identity_bytes: Vec<u8> = user_id.bytes().collect();
        let credential = BasicCredential::new(identity_bytes);
        let keypair = SignatureKeyPair::new(signature_scheme).map_err(|_| MlsError::CryptoError)?;

        let guard = provider.lock()?;
        keypair
            .store(guard.storage())
            .map_err(|_| MlsError::StorageError)?;

        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: keypair.public().into(),
        };

        Ok(Identity {
            credential_with_key,
            keypair,
            user_id,
        })
    }

    /// Get the user_id from this identity
    pub fn user_id(&self) -> String {
        self.user_id.clone()
    }

    /// Signs only a validated, domain-separated LOR control request.
    pub fn lor_request_signature(&self, context_json: String) -> crate::MlsResult<Vec<u8>> {
        use openmls_traits::signatures::Signer;
        let context = ermis_lor_request_proof::SigningContext::parse(&context_json)
            .map_err(|_| MlsError::SerializationError)?;
        let payload = context.payload(&self.user_id, CIPHERSUITE as u16)
            .map_err(|_| MlsError::SerializationError)?;
        self.keypair.sign(&payload).map_err(|_| MlsError::CryptoError)
    }

    pub fn signature_public_key(&self) -> Vec<u8> {
        self.keypair.public().to_vec()
    }

    /// Domain-bound proof for logical registration; never signs arbitrary app data.
    pub fn device_registration_signature(
        &self,
        device_id: String,
        project_id: String,
        issued_at: i64,
    ) -> crate::MlsResult<Vec<u8>> {
        use openmls_traits::signatures::Signer;
        if device_id.is_empty()
            || device_id.len() > 256
            || device_id.chars().any(char::is_control)
            || issued_at <= 0
            || project_id.len() != 36
        {
            return Err(MlsError::SerializationError);
        }
        let payload = serde_json::to_vec(&(
            "ermis.mls-device-registration.v1",
            &self.user_id,
            project_id,
            device_id,
            CIPHERSUITE as u16,
            issued_at,
        ))
        .map_err(|_| MlsError::SerializationError)?;
        self.keypair
            .sign(&payload)
            .map_err(|_| MlsError::CryptoError)
    }

    /// Inspect the private bundle without consuming it or exposing private keys.
    /// Storage errors are distinct from an absent or foreign signing identity.
    pub fn owns_key_package_ref(
        &self,
        provider: &Provider,
        reference: Vec<u8>,
    ) -> crate::MlsResult<bool> {
        use openmls::prelude::{KeyPackageBundle, KeyPackageRef};
        if reference.len() != 32 {
            return Err(MlsError::SerializationError);
        }
        let encoded = tls_codec::VLBytes::new(reference)
            .tls_serialize_detached()
            .map_err(|_| MlsError::SerializationError)?;
        let reference = KeyPackageRef::tls_deserialize_exact(&encoded)
            .map_err(|_| MlsError::SerializationError)?;
        let guard = provider.lock()?;
        let bundle: Option<KeyPackageBundle> = guard
            .storage()
            .key_package(&reference)
            .map_err(|_| MlsError::StorageError)?;
        let Some(bundle) = bundle else {
            return Ok(false);
        };
        // Verify the bundle reference before using its signing identity. A
        // corrupt/foreign row is uncertain and must never authorize retirement.
        let actual_reference = bundle
            .key_package()
            .hash_ref(guard.crypto())
            .map_err(|_| MlsError::CryptoError)?;
        if actual_reference != reference {
            return Err(MlsError::StorageCorruption);
        }
        Ok(bundle.key_package().leaf_node().signature_key().as_slice() == self.keypair.public())
    }

    /// Generate a single key package for this identity (default 30-day lifetime)
    pub fn key_package(&self, provider: &Provider) -> crate::MlsResult<KeyPackage> {
        self.key_package_with_lifetime(provider, None)
    }

    /// Generate a single key package with an optional lifetime in seconds
    /// (defaults to 30 days / `2_592_000s` when `None`).
    pub fn key_package_with_lifetime(
        &self,
        provider: &Provider,
        lifetime_secs: Option<u64>,
    ) -> crate::MlsResult<KeyPackage> {
        let guard = provider.lock()?;
        self.key_package_in_with_lifetime(&guard, lifetime_secs)
    }

    pub(crate) fn key_package_in_with_lifetime(
        &self,
        guard: &crate::storage::PersistentCryptoProvider,
        lifetime_secs: Option<u64>,
    ) -> crate::MlsResult<KeyPackage> {
        let builder = OpenMlsKeyPackage::builder()
            .key_package_lifetime_secs(lifetime_secs)
            .map_err(|error| match error {
                openmls::key_packages::LifetimeCreationError::InvalidClock => MlsError::InvalidClock,
                openmls::key_packages::LifetimeCreationError::InvalidRange => {
                    MlsError::LifetimeRangeInvalid
                }
            })?;
        Ok(KeyPackage {
            inner: builder
                .build(
                    CIPHERSUITE,
                    guard,
                    &self.keypair,
                    self.credential_with_key.clone(),
                )
                .map_err(|error| match error {
                    openmls::prelude::KeyPackageNewError::LifetimeCreation(
                        openmls::key_packages::LifetimeCreationError::InvalidClock,
                    ) => MlsError::InvalidClock,
                    openmls::prelude::KeyPackageNewError::LifetimeCreation(_) => {
                        MlsError::LifetimeRangeInvalid
                    }
                    openmls::prelude::KeyPackageNewError::StorageError => MlsError::StorageError,
                    _ => MlsError::CryptoError,
                })?
                .key_package()
                .clone(),
        })
    }

    /// Generate multiple key packages (default 30-day lifetime)
    pub fn key_packages(
        &self,
        provider: &Provider,
        count: u32,
    ) -> crate::MlsResult<Vec<KeyPackage>> {
        self.key_packages_with_lifetime(provider, count, None)
    }

    /// Generate multiple key packages with an optional lifetime in seconds
    /// (defaults to 30 days / `2_592_000s` when `None`).
    pub fn key_packages_with_lifetime(
        &self,
        provider: &Provider,
        count: u32,
        lifetime_secs: Option<u64>,
    ) -> crate::MlsResult<Vec<KeyPackage>> {
        (0..count)
            .map(|_| self.key_package_with_lifetime(provider, lifetime_secs))
            .collect()
    }

    /// Serialize identity for storage
    pub fn to_bytes(&self) -> crate::MlsResult<Vec<u8>> {
        let user_id_bytes = self.user_id.as_bytes();
        let keypair_bytes = self
            .keypair
            .tls_serialize_detached()
            .map_err(|_| MlsError::SerializationError)?;

        let mut result = Vec::new();
        result.extend_from_slice(&(user_id_bytes.len() as u32).to_be_bytes());
        result.extend_from_slice(user_id_bytes);
        result.extend_from_slice(&keypair_bytes);

        Ok(result)
    }

    /// Restore identity from bytes
    pub fn from_bytes(provider: &Provider, data: Vec<u8>) -> crate::MlsResult<Self> {
        if data.len() < 4 {
            return Err(MlsError::DeserializationError);
        }

        let user_id_len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
        if data.len() < 4 + user_id_len {
            return Err(MlsError::DeserializationError);
        }

        let user_id = String::from_utf8(data[4..4 + user_id_len].to_vec())
            .map_err(|_| MlsError::DeserializationError)?;

        let mut keypair_slice = &data[4 + user_id_len..];
        let keypair = SignatureKeyPair::tls_deserialize(&mut keypair_slice)
            .map_err(|_| MlsError::DeserializationError)?;

        let guard = provider.lock()?;
        // Delete any existing entry first — SqliteStorageProvider uses INSERT
        // (not INSERT OR REPLACE), so re-storing the same public key would
        // violate the UNIQUE constraint.
        let _ = guard
            .storage()
            .delete_signature_key_pair::<openmls_basic_credential::StorageId>(&keypair.id());
        keypair
            .store(guard.storage())
            .map_err(|_| MlsError::StorageError)?;

        let identity_bytes: Vec<u8> = user_id.bytes().collect();
        let credential = BasicCredential::new(identity_bytes);

        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: keypair.public().into(),
        };

        Ok(Identity {
            credential_with_key,
            keypair,
            user_id,
        })
    }
}

// ============================================================================
// KeyPackage
// ============================================================================

/// A KeyPackage for joining groups
pub struct KeyPackage {
    pub(crate) inner: OpenMlsKeyPackage,
}

impl Clone for KeyPackage {
    fn clone(&self) -> Self {
        KeyPackage {
            inner: self.inner.clone(),
        }
    }
}

impl KeyPackage {
    /// Serialize this KeyPackage to bytes
    pub fn to_bytes(&self) -> crate::MlsResult<Vec<u8>> {
        self.inner
            .tls_serialize_detached()
            .map_err(|_| MlsError::SerializationError)
    }

    /// Deserialize a KeyPackage from bytes
    pub fn from_bytes(data: Vec<u8>) -> crate::MlsResult<Self> {
        let mut s = data.as_slice();
        let kp_in = openmls::key_packages::KeyPackageIn::tls_deserialize(&mut s)
            .map_err(|_| MlsError::DeserializationError)?;
        let kp = kp_in
            .validate(
                &openmls_rust_crypto::RustCrypto::default(),
                openmls::prelude::ProtocolVersion::Mls10,
            )
            .map_err(|_| MlsError::DeserializationError)?;
        Ok(KeyPackage { inner: kp })
    }

    /// Get the hash reference of this key package
    pub fn hash_ref(&self, provider: &Provider) -> crate::MlsResult<Vec<u8>> {
        let guard = provider.lock()?;
        let hash_ref = self
            .inner
            .hash_ref(guard.crypto())
            .map_err(|_| MlsError::CryptoError)?;
        Ok(hash_ref.as_slice().to_vec())
    }

    /// Return the KeyPackage leaf lifetime `not_before` Unix timestamp in seconds.
    pub fn lifetime_not_before(&self) -> u64 {
        self.inner.life_time().not_before()
    }

    /// Return the KeyPackage leaf lifetime `not_after` Unix timestamp in seconds.
    pub fn lifetime_not_after(&self) -> u64 {
        self.inner.life_time().not_after()
    }
}

// ============================================================================
// Free functions
// ============================================================================

/// Validate raw key package bytes without constructing a KeyPackage object.
///
/// Performs full validation: TLS deserialization, signature verification,
/// protocol version check, lifetime check, init_key ≠ encryption_key.
///
/// Returns `true` if the KeyPackage is valid, `false` otherwise.
pub fn validate_key_package_bytes(data: Vec<u8>) -> bool {
    KeyPackage::from_bytes(data).is_ok()
}

/// Compute the deterministic channel_id for E2EE Messaging (DM) channels.
///
/// Replicates the server-side `hash_channel_id()` in bellboy/src/util/check.rs.
/// Only needed for E2EE DM creation — standard (non-E2EE) Messaging channels
/// have their channel_id computed server-side.
pub fn hash_channel_id(project_id: String, user_ids: Vec<String>) -> String {
    use sha2::{Digest, Sha256};

    let mut sorted_ids = user_ids;
    sorted_ids.sort();
    let concatenated = sorted_ids.join("");

    let mut hasher = Sha256::new();
    hasher.update(concatenated.as_bytes());
    let hash_hex = hex::encode(hasher.finalize());

    format!("{}:{}", project_id, &hash_hex[..36])
}
