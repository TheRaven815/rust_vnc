//! Priority-layered configuration registry, `config.toml` + SQLite persistence,
//! `.vnc` file parsing, OS Keyring / Master Password vault, and signed `.pkg` verification.

#![forbid(unsafe_code)]

pub mod credentials;
pub mod diagnostics;
pub mod error;
pub mod pkg;
pub mod registry;
pub mod secrets;
pub mod storage;
pub mod thumbnail;
pub mod updater;
pub mod vnc_file;

pub use credentials::{
    ConnectCredentialLookup, CredentialManager, MigrationFailure, MigrationReport,
    SETTING_KEYRING_HAS_SAVED, SETTING_SECRET_BACKEND, SETTING_VAULT_TIMEOUT_SECS, SecretBackend,
    account_key, canonical_host_port, legacy_account_keys, normalize_host, parse_stored_host_port,
};
pub use diagnostics::{
    DiagnosticsBundleInput, REDACTED_PLACEHOLDER, build_redacted_diagnostics_zip,
    redact_sensitive_text, write_redacted_diagnostics_zip,
};
pub use error::ConfigError;
pub use pkg::{SignatureAlgorithm, SignedConfigPackage};
pub use registry::{
    ConfigEntry, ConfigKind, ConfigPriority, ConfigRegistry, ConfigValue, ParamSpec,
};
pub use secrets::{
    Argon2Params, DEFAULT_ARGON2_M_KIB, DEFAULT_ARGON2_P_COST, DEFAULT_ARGON2_T_COST,
    MAX_ARGON2_M_KIB, MAX_ARGON2_P_COST, MAX_ARGON2_T_COST, MAX_VAULT_CIPHERTEXT_B64_LEN,
    MAX_VAULT_FILE_BYTES, MIN_ARGON2_M_KIB, MIN_ARGON2_P_COST, MIN_ARGON2_T_COST,
    MIN_MASTER_PASSWORD_CHARS, MasterPasswordVault, OsKeyringStore, PreparedPasswordChange,
    PreparedVaultInit, SecretStore, UnlockedVaultData,
};
pub use storage::{
    AppPaths, AppStore, BookmarkEntry, RecentEntry, TofuIdentityRecord, UnencryptedApprovalRecord,
    WindowPlacement,
};
pub use thumbnail::{decode_rgba_png, encode_rgba_png, encode_rgba_thumbnail_png};
pub use updater::{
    ReleaseAssetInfo, SemVer, SignedUpdateManifest, UpdateArtifact, UpdateInstallKind,
    UpdateManifest, is_trusted_release_url, parse_sha256_sums, select_release_asset,
    verify_artifact_file, verify_artifact_sha256,
};
pub use vnc_file::{
    VncConnectionFile, deobfuscate_vnc_password_hex, format_vnc_file, obfuscate_vnc_password_hex,
    parse_vnc_file,
};

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ed25519_dalek::SigningKey;
    use rsa::{PrivateKey, PublicKey};

    use super::*;

    #[test]
    fn config_registry_enforces_priority_layers_and_schema() -> Result<(), ConfigError> {
        let mut reg = ConfigRegistry::with_standard_defaults();
        assert_eq!(reg.get_str("Encryption"), Some("PreferOn"));

        // User setting (20) overrides Default (0)
        assert!(reg.set(
            "Encryption",
            ConfigValue::String("AlwaysMaximum".to_owned()),
            ConfigPriority::UserSetting,
            "config.toml",
        )?);
        assert_eq!(reg.get_str("Encryption"), Some("AlwaysMaximum"));

        // Admin policy (50) overrides User setting (20)
        assert!(reg.set(
            "Encryption",
            ConfigValue::String("AlwaysMaximum".to_owned()),
            ConfigPriority::AdminCloud,
            "admin.pkg",
        )?);

        // CLI (40) cannot downgrade Admin policy (50)
        assert!(!reg.set(
            "Encryption",
            ConfigValue::String("AlwaysOff".to_owned()),
            ConfigPriority::CliArg,
            "cli",
        )?);
        assert_eq!(reg.get_str("Encryption"), Some("AlwaysMaximum"));
        assert_eq!(
            reg.entry("Encryption").map(|e| e.source.as_str()),
            Some("admin.pkg")
        );

        // Schema rejects invalid range & invalid enum string
        assert!(
            reg.set(
                "ListenPort",
                ConfigValue::Int(70_000),
                ConfigPriority::CliArg,
                "cli",
            )
            .is_err()
        );
        assert!(
            reg.set(
                "Encryption",
                ConfigValue::String("ROT13".to_owned()),
                ConfigPriority::UserSetting,
                "config.toml",
            )
            .is_err()
        );

        // TOML round-trip
        let toml_text = reg.export_user_toml()?;
        let mut reg2 = ConfigRegistry::with_standard_defaults();
        let applied = reg2.load_toml_str(&toml_text, ConfigPriority::UserSetting, "config.toml")?;
        assert!(applied > 0);
        Ok(())
    }

    #[test]
    fn sqlite_app_store_persists_bookmarks_recents_tofu_and_thumbnails() -> Result<(), ConfigError>
    {
        let store = AppStore::open_in_memory()?;

        let bm = BookmarkEntry {
            id: "lab-pi".to_owned(),
            host: "192.0.2.10".to_owned(),
            port: 5900,
            friendly_name: "Lab Server".to_owned(),
            username: Some("testuser".to_owned()),
            labels: "home,linux".to_owned(),
            encryption: "AlwaysMaximum".to_owned(),
            view_only: false,
            shared: true,
            favorite: true,
            last_connected_unix: Some(1_700_000_000),
            quality: "Auto".to_owned(),
            scaling: "Fit".to_owned(),
            scope: "Local".to_owned(),
        };
        store.upsert_bookmark(&bm)?;
        assert_eq!(store.list_bookmarks()?, vec![bm]);

        let rgba = [120u8, 200, 90, 255].repeat(16 * 8);
        let png = encode_rgba_thumbnail_png(16, 8, &rgba, 8, 4)?;
        let (tw, th, decoded) = decode_rgba_png(&png)?;
        assert_eq!((tw, th), (8, 4));
        assert_eq!(decoded.len(), 8 * 4 * 4);
        assert_eq!(&decoded[0..4], &[120, 200, 90, 255]);

        store.save_thumbnail("lab-pi", &png)?;
        assert_eq!(store.load_thumbnail("lab-pi")?, Some(png));
        assert_eq!(store.list_thumbnails()?.len(), 1);
        store.clear_all_thumbnails()?;
        assert_eq!(store.load_thumbnail("lab-pi")?, None);

        let placement = WindowPlacement {
            x: 120,
            y: 80,
            width: 1280,
            height: 760,
            maximized: false,
        };
        store.save_window_placement("main", placement)?;
        assert_eq!(store.load_window_placement("main")?, Some(placement));

        store.record_recent("192.0.2.10:5900", Some("testuser"))?;
        store.record_recent("192.0.2.10:5900", None)?;
        let recents = store.list_recents(10)?;
        assert_eq!(recents.len(), 1);
        assert_eq!(recents[0].connect_count, 2);
        assert_eq!(recents[0].username.as_deref(), Some("testuser"));

        store.save_tofu_fingerprint(
            "192.0.2.10:5900",
            "rsa",
            "AA:BB:CC",
            "amber-anchor-atlas-aurora-badger-beacon",
        )?;
        assert_eq!(
            store.get_tofu_fingerprint("192.0.2.10:5900", "rsa")?,
            Some("AA:BB:CC".to_owned())
        );
        assert!(!store.is_unencrypted_allowed("192.0.2.10:5900")?);
        store.allow_unencrypted("192.0.2.10:5900")?;
        assert!(store.is_unencrypted_allowed("192.0.2.10:5900")?);
        assert_eq!(store.list_unencrypted_approvals()?.len(), 1);
        assert!(store.delete_unencrypted_approval("192.0.2.10:5900")?);
        assert!(!store.is_unencrypted_allowed("192.0.2.10:5900")?);
        assert_eq!(store.list_unencrypted_approvals()?, []);

        // RSA identity alone does NOT prove prior encryption, while X.509 or encrypted_hosts does.
        assert!(!store.has_encrypted_host("192.0.2.10:5900")?);
        store.record_encrypted_host("192.0.2.10:5900")?;
        assert!(store.has_encrypted_host("192.0.2.10:5900")?);
        assert!(store.delete_tofu_identity("192.0.2.10:5900", "rsa")?);
        assert!(
            !store.has_encrypted_host("192.0.2.10:5900")?,
            "removing the server's last identity clears encrypted-session evidence"
        );

        // Legacy X.509 row counts as encrypted evidence even without an encrypted_hosts row.
        store.save_tofu_fingerprint(
            "legacy.example:5900",
            "x509",
            "11:22:33",
            "amber-anchor-atlas-aurora-badger-beacon",
        )?;
        assert!(store.has_encrypted_host("legacy.example:5900")?);
        assert!(store.delete_tofu_identity("legacy.example:5900", "x509")?);
        assert!(!store.has_encrypted_host("legacy.example:5900")?);

        assert_eq!(store.get_setting("locale")?, None);
        store.set_setting("locale", "en_US")?;
        assert_eq!(store.get_setting("locale")?, Some("en_US".to_owned()));
        store.set_setting("locale", "tr_TR")?;
        assert_eq!(store.get_setting("locale")?, Some("tr_TR".to_owned()));
        Ok(())
    }

    #[test]
    fn vnc_file_roundtrip_and_password_obfuscation() -> Result<(), ConfigError> {
        let obf = obfuscate_vnc_password_hex("s3cr3t");
        assert_eq!(obf.len(), 16);
        let plain = deobfuscate_vnc_password_hex(&obf)?;
        assert_eq!(plain.as_str(), "s3cr3t");

        let vnc = VncConnectionFile {
            host: "192.0.2.10".to_owned(),
            port: Some(5900),
            friendly_name: Some("Office Desktop".to_owned()),
            username: Some("testuser".to_owned()),
            encryption: Some("AlwaysMaximum".to_owned()),
            view_only: Some(false),
            shared: Some(true),
            password: Some(zeroize::Zeroizing::new("s3cr3t".to_owned())),
            ..VncConnectionFile::default()
        };
        let rendered = format_vnc_file(&vnc, true);
        let parsed = parse_vnc_file(&rendered)?;
        assert_eq!(parsed.effective_target(), "192.0.2.10:5900");
        assert_eq!(parsed.username.as_deref(), Some("testuser"));
        assert_eq!(parsed.encryption.as_deref(), Some("AlwaysMaximum"));
        assert_eq!(parsed.password.as_ref().map(|p| p.as_str()), Some("s3cr3t"));
        Ok(())
    }

    #[test]
    fn master_password_vault_encrypts_locks_and_wipes() -> Result<(), ConfigError> {
        let dir = std::env::temp_dir().join(format!("rustvnc_vault_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let vault_path = dir.join("vault.json");

        let mut vault = MasterPasswordVault::new(&vault_path, Some(Duration::from_secs(60)));
        vault.initialize("Master#Pass123")?;
        vault.set_secret("192.0.2.10:5900", "test-password")?;
        vault.lock();
        assert!(!vault.is_unlocked());
        assert!(matches!(
            vault.get_secret("192.0.2.10:5900"),
            Err(ConfigError::VaultLocked)
        ));

        // Wrong password fails
        assert!(vault.unlock("WrongPass").is_err());

        // Correct password unlocks & reads back
        vault.unlock("Master#Pass123")?;
        assert_eq!(
            vault
                .get_secret("192.0.2.10:5900")?
                .as_ref()
                .map(|s| s.as_str()),
            Some("test-password")
        );

        // Wipe deletes file and locks
        vault.wipe_all()?;
        assert!(!vault.exists());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn signed_pkg_verifies_ed25519_rsa_pss_and_expiry() -> Result<(), ConfigError> {
        let mut rng = rand::rng();
        let ed_key = SigningKey::generate(&mut rng);
        let pkg =
            SignedConfigPackage::sign_ed25519(&ed_key, "Encryption = \"AlwaysMaximum\"\n", 2_000);
        assert_eq!(
            pkg.verify_ed25519(&ed_key.verifying_key(), 1_000)?,
            "Encryption = \"AlwaysMaximum\"\n"
        );
        // Expired
        assert!(matches!(
            pkg.verify_ed25519(&ed_key.verifying_key(), 2_000),
            Err(ConfigError::PackageExpired { .. })
        ));
        // Tampered
        let mut tampered = pkg.clone();
        tampered.payload.push_str("# evil");
        assert!(matches!(
            tampered.verify_ed25519(&ed_key.verifying_key(), 1_000),
            Err(ConfigError::InvalidSignature(_))
        ));

        // RSA-PSS-SHA256
        let rsa_priv = PrivateKey::new(&mut rng, 1024)
            .map_err(|e| ConfigError::InvalidSignature(e.to_string()))?;
        let rsa_pub = PublicKey::from(&rsa_priv);
        let rsa_pkg =
            SignedConfigPackage::sign_rsa_pss_sha256(&rsa_priv, "ViewOnly = true\n", 5_000)?;
        assert_eq!(
            rsa_pkg.verify_rsa_pss_sha256(&rsa_pub, 4_000)?,
            "ViewOnly = true\n"
        );
        Ok(())
    }
}
