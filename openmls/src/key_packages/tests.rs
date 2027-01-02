use crate::{prelude::ExtensionTypeNotValidInLeafNodeError, test_utils::*};
use openmls_basic_credential::SignatureKeyPair;

use tls_codec::Deserialize;

use crate::{extensions::errors::*, extensions::*, key_packages::*, storage::OpenMlsProvider};

/// Helper function to generate key packages
pub(crate) fn key_package(
    ciphersuite: Ciphersuite,
    provider: &impl OpenMlsProvider,
) -> (KeyPackageBundle, Credential, SignatureKeyPair) {
    let credential = BasicCredential::new(b"Sasha".to_vec());
    let signer = SignatureKeyPair::new(ciphersuite.signature_algorithm()).unwrap();

    // Generate a valid KeyPackage.
    let key_package = KeyPackage::builder()
        .build(
            ciphersuite,
            provider,
            &signer,
            CredentialWithKey {
                credential: credential.clone().into(),
                signature_key: signer.to_public_vec().into(),
            },
        )
        .expect("An unexpected error occurred.");

    (key_package, credential.into(), signer)
}

/// Ensure that invalid leaf node extensions cannot be added to the KeyPackage
#[test]
fn key_package_builder_leaf_node_extensions_validation() {
    // create an extension that is invalid in the leaf node
    let extension = Extension::ExternalSenders(ExternalSendersExtension::new());
    assert!(!extension.extension_type().is_valid_in_leaf_node());

    let extensions_result: Result<Extensions<LeafNode>, _> = Extensions::single(extension);
    let err = extensions_result
        .expect_err("expected validation to fail because this type is not valid in leaf nodes");

    assert_eq!(
        err,
        InvalidExtensionError::ExtensionTypeNotValidInLeafNode(
            ExtensionTypeNotValidInLeafNodeError(ExtensionType::ExternalSenders)
        ),
    );
}

#[openmls_test::openmls_test]
fn generate_key_package() {
    let provider = &Provider::default();
    let (key_package, _credential, _signature_keys) = key_package(ciphersuite, provider);

    let kpi = KeyPackageIn::from(key_package.key_package().clone());
    assert!(kpi
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .is_ok());
}

#[openmls_test::openmls_test]
fn serialization() {
    let provider = &Provider::default();
    let (key_package, _, _) = key_package(ciphersuite, provider);

    let encoded = key_package
        .key_package()
        .tls_serialize_detached()
        .expect("An unexpected error occurred.");

    let decoded_key_package = KeyPackage::from(
        KeyPackageIn::tls_deserialize(&mut encoded.as_slice())
            .expect("An unexpected error occurred."),
    );
    assert_eq!(key_package.key_package(), &decoded_key_package);
}

#[openmls_test::openmls_test]
fn application_id_extension() {
    let provider = &Provider::default();
    let credential = BasicCredential::new(b"Sasha".to_vec());
    let signature_keys = SignatureKeyPair::new(ciphersuite.signature_algorithm()).unwrap();

    // Generate a valid KeyPackage.
    let id = b"application id" as &[u8];
    let key_package = KeyPackage::builder()
        .leaf_node_extensions(
            Extensions::single(Extension::ApplicationId(ApplicationIdExtension::new(id)))
                .expect("failed to create single-element extensions list"),
        )
        .build(
            ciphersuite,
            provider,
            &signature_keys,
            CredentialWithKey {
                signature_key: signature_keys.to_public_vec().into(),
                credential: credential.into(),
            },
        )
        .expect("An unexpected error occurred.");

    let kpi = KeyPackageIn::from(key_package.key_package().clone());
    assert!(kpi
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .is_ok());

    // Check ID
    assert_eq!(
        Some(id),
        key_package
            .key_package()
            .leaf_node()
            .extensions()
            .application_id()
            .map(|e| e.as_slice())
    );
}

/// Test that the key package is correctly validated:
/// - The protocol version is correct
/// - The init key is not equal to the encryption key
#[openmls_test::openmls_test]
fn key_package_validation() {
    let provider = &Provider::default();
    let (key_package_orig, _, _) = key_package(ciphersuite, provider);

    // === Protocol version ===

    let mut franken_key_package =
        frankenstein::FrankenKeyPackage::from(key_package_orig.key_package().clone());
    // Set an invalid protocol version
    franken_key_package.protocol_version = 999;

    let key_package_in = KeyPackageIn::from(franken_key_package);

    let err = key_package_in
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .unwrap_err();

    // Expect an invalid protocol version error
    assert_eq!(err, KeyPackageVerifyError::InvalidProtocolVersion);

    // === Init/encryption key ===

    let mut franken_key_package =
        frankenstein::FrankenKeyPackage::from(key_package_orig.key_package().clone());
    // Set an invalid init key
    franken_key_package.init_key = franken_key_package.leaf_node.encryption_key.clone();

    let key_package_in = KeyPackageIn::from(franken_key_package);

    let err = key_package_in
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .unwrap_err();

    // Expect an invalid init/encryption key error
    assert_eq!(err, KeyPackageVerifyError::InitKeyEqualsEncryptionKey);
}

/// Test that a key package is correctly built with a last resort extension when
/// the last resort flag is set during the build process.
#[openmls_test::openmls_test]
fn last_resort_key_package() {
    let provider = &Provider::default();
    let credential = Credential::from(BasicCredential::new(b"Sasha".to_vec()));
    let signature_keys = SignatureKeyPair::new(ciphersuite.signature_algorithm()).unwrap();

    // build without any other extensions
    let key_package = KeyPackage::builder()
        .mark_as_last_resort()
        .build(
            ciphersuite,
            provider,
            &signature_keys,
            CredentialWithKey {
                signature_key: signature_keys.to_public_vec().into(),
                credential: credential.clone(),
            },
        )
        .expect("An unexpected error occurred.");
    assert!(key_package.key_package().last_resort());

    // build with empty extensions
    let key_package = KeyPackage::builder()
        .key_package_extensions(Extensions::empty())
        .mark_as_last_resort()
        .build(
            ciphersuite,
            provider,
            &signature_keys,
            CredentialWithKey {
                signature_key: signature_keys.to_public_vec().into(),
                credential: credential.clone(),
            },
        )
        .expect("An unexpected error occurred.");
    assert!(key_package.key_package().last_resort());

    // build with extension
    let key_package = KeyPackage::builder()
        .key_package_extensions(
            Extensions::single(Extension::Unknown(0xFF00, UnknownExtension(vec![0x00])))
                .expect("failed to create single-element extensions list"),
        )
        .mark_as_last_resort()
        .build(
            ciphersuite,
            provider,
            &signature_keys,
            CredentialWithKey {
                signature_key: signature_keys.to_public_vec().into(),
                credential,
            },
        )
        .expect("An unexpected error occurred.");
    assert!(key_package.key_package().last_resort());
}

#[openmls_test::openmls_test]
fn b09_03_direct_builder_defaults_to_30_days_and_validates_legacy_84_day_key_package() {
    let provider = &Provider::default();
    let (credential_with_key, signature_keys) = test_utils::new_credential(
        provider,
        b"b09-default-ttl",
        ciphersuite.signature_algorithm(),
    );

    // 1. Direct KeyPackage::builder().build() without any lifetime setter defaults to 30d + 1h margin
    let Ok(default_bundle) = KeyPackage::builder().build(
        ciphersuite,
        provider,
        &signature_keys,
        credential_with_key.clone(),
    ) else {
        panic!("default KeyPackage::builder().build() must succeed");
    };
    let default_lt = default_bundle.key_package().life_time();
    assert_eq!(
        default_lt.not_after() - default_lt.not_before(),
        DEFAULT_ERMIS_KEY_PACKAGE_LIFETIME_SECONDS + 3600
    );

    // 2. Explicit custom lifetime override works
    let custom_secs = 7 * 24 * 60 * 60;
    let Ok(custom_builder) = KeyPackage::builder().key_package_lifetime_secs(Some(custom_secs)) else {
        panic!("7-day KeyPackage lifetime must be valid");
    };
    let Ok(custom_bundle) = custom_builder.build(
        ciphersuite,
        provider,
        &signature_keys,
        credential_with_key.clone(),
    ) else {
        panic!("custom KeyPackage build must succeed");
    };
    let custom_lt = custom_bundle.key_package().life_time();
    assert_eq!(
        custom_lt.not_after() - custom_lt.not_before(),
        custom_secs + 3600
    );

    // 3. Invalid ranges (0s and > 84d) fail closed
    assert_eq!(
        KeyPackage::builder()
            .key_package_lifetime_secs(Some(0))
            .err(),
        Some(LifetimeCreationError::InvalidRange)
    );
    assert_eq!(
        KeyPackage::builder()
            .key_package_lifetime_secs(Some(90 * 24 * 60 * 60))
            .err(),
        Some(LifetimeCreationError::InvalidRange)
    );

    // 4. Previously generated 84-day KeyPackages continue to serialize & validate cleanly
    let legacy_84d = 60 * 60 * 24 * 28 * 3;
    let Ok(legacy_lt) = Lifetime::try_new(legacy_84d) else {
        panic!("84-day legacy lifetime must remain within MAX_LEAF_NODE_LIFETIME_RANGE_SECONDS");
    };
    let Ok(legacy_bundle) = KeyPackage::builder()
        .key_package_lifetime(legacy_lt)
        .build(ciphersuite, provider, &signature_keys, credential_with_key)
    else {
        panic!("84-day legacy KeyPackage build must succeed");
    };
    let Ok(serialized) = legacy_bundle.key_package().tls_serialize_detached() else {
        panic!("legacy KeyPackage must serialize");
    };
    let Ok(kp_in) = KeyPackageIn::tls_deserialize_exact(&serialized) else {
        panic!("legacy KeyPackage must deserialize");
    };
    let Ok(validated) = kp_in.validate(provider.crypto(), ProtocolVersion::Mls10) else {
        panic!("legacy 84-day KeyPackage must remain valid");
    };
    assert_eq!(
        validated.life_time().not_after() - validated.life_time().not_before(),
        legacy_84d + 3600
    );
}
