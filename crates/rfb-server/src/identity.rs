//! Creation and storage of the server's TLS and RSA keys.
//!
//! Viewers remember these keys and warn when they change. They are kept in one PEM file, so
//! that warning keeps its meaning instead of appearing after every restart.

use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use rfb_core::branding;
use rsa::PrivateKey;
use rsa::pkcs1::{EncodeRsaPrivateKey, LineEnding};
use zeroize::Zeroizing;

use crate::auth::ServerIdentity;
use crate::error::ServerError;

/// Name of the file holding the certificate and both private keys.
pub const IDENTITY_FILE_NAME: &str = "server-identity.pem";
/// Name of the current log file.
pub const LOG_FILE_NAME: &str = "rustvnc-server.log";

/// Per-user location of the identity file, next to the application's other data.
#[must_use]
pub fn default_identity_path() -> Option<PathBuf> {
    ProjectDirs::from("org", "rustvnc", branding::APP_NAME)
        .map(|dirs| dirs.data_local_dir().join(IDENTITY_FILE_NAME))
}

/// Per-user location of the log file, next to the one of the viewer.
#[must_use]
pub fn default_log_path() -> Option<PathBuf> {
    default_identity_path().map(|path| path.with_file_name("logs").join(LOG_FILE_NAME))
}

impl ServerIdentity {
    /// Generates a fresh self-signed X.509 TLS certificate (`rcgen`) and RSA keypair
    /// (`rsa_bits`, default 2048) without storing them.
    pub fn generate(san_names: &[String], rsa_bits: usize) -> Result<Self, ServerError> {
        Self::from_pem(generate_pem(san_names, rsa_bits)?.as_bytes())
    }

    /// Loads the identity stored at `path`, creating the file on first use.
    ///
    /// An existing file that cannot be used is an error: silently replacing it would make every
    /// known viewer report a changed identity. `san_names` and `rsa_bits` only matter for a new
    /// identity.
    pub fn load_or_create(
        path: &Path,
        san_names: &[String],
        rsa_bits: usize,
    ) -> Result<Self, ServerError> {
        if let Some(identity) = load(path)? {
            return Ok(identity);
        }
        let pem = generate_pem(san_names, rsa_bits)?;
        match save_new(path, pem.as_bytes()) {
            Ok(()) => {
                tracing::info!(target: "RfbServer", path = %path.display(), "Created a new server identity");
            }
            // Another server created the file first; both must present the same identity.
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                if let Some(identity) = load(path)? {
                    return Ok(identity);
                }
            }
            Err(err) => {
                tracing::warn!(
                    target: "RfbServer",
                    path = %path.display(),
                    %err,
                    "Could not store the server identity; viewers will see a changed identity after a restart"
                );
            }
        }
        Self::from_pem(pem.as_bytes())
    }
}

fn load(path: &Path) -> Result<Option<ServerIdentity>, ServerError> {
    let unusable = |err: String| {
        ServerError::Config(format!(
            "the server identity file '{}' cannot be used ({err}); restore it, or delete it to create a new identity that viewers must trust again",
            path.display()
        ))
    };
    match std::fs::read(path).map(Zeroizing::new) {
        Ok(pem) => ServerIdentity::from_pem(&pem)
            .map(Some)
            .map_err(|err| unusable(err.to_string())),
        Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            Ok(None)
        }
        Err(err) => Err(unusable(err.to_string())),
    }
}

/// Writes `pem` to `path` in one step, never replacing an existing file. On Unix only the owner
/// can read it; on Windows it inherits the access rules of its folder.
fn save_new(path: &Path, pem: &[u8]) -> std::io::Result<()> {
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(dir)?;
    let mut file = tempfile::Builder::new()
        .prefix(".server-identity-")
        .tempfile_in(dir)?;
    file.write_all(pem)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path)?;
    Ok(())
}

fn generate_pem(san_names: &[String], rsa_bits: usize) -> Result<Zeroizing<String>, ServerError> {
    let names = if san_names.is_empty() {
        vec!["localhost".to_owned(), "127.0.0.1".to_owned()]
    } else {
        san_names.to_vec()
    };
    let tls = rcgen::generate_simple_self_signed(names)
        .map_err(|e| ServerError::Tls(format!("failed to generate self-signed X.509 cert: {e}")))?;
    let rsa = PrivateKey::new(&mut rand::rng(), rsa_bits.clamp(1024, 4096))
        .map_err(|e| ServerError::Tls(format!("RSA keygen failed: {e}")))?
        .to_pkcs1_pem(LineEnding::LF)
        .map_err(|e| ServerError::Tls(format!("failed to encode the RSA key: {e}")))?;
    let tls_key = Zeroizing::new(tls.signing_key.serialize_pem());

    let mut pem = Zeroizing::new(String::with_capacity(8 * 1024));
    for part in [tls.cert.pem().as_str(), tls_key.as_str(), rsa.as_str()] {
        pem.push_str(part);
        if !part.ends_with('\n') {
            pem.push('\n');
        }
    }
    Ok(pem)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_survives_restarts_and_is_never_replaced_silently()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("data").join(IDENTITY_FILE_NAME);
        let names = ["localhost".to_owned()];

        let first = ServerIdentity::load_or_create(&path, &names, 1024)?;
        let again = ServerIdentity::load_or_create(&path, &["renamed-host".to_owned()], 2048)?;
        assert_eq!(first.tls_cert_sha256, again.tls_cert_sha256);
        assert_eq!(first.rsa_public_wire, again.rsa_public_wire);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path)?.permissions().mode() & 0o077, 0);
        }

        // A second server that lost the race must not overwrite the stored identity.
        let stored = std::fs::read(&path)?;
        let lost = save_new(&path, b"other").map_err(|err| err.kind());
        assert_eq!(lost, Err(ErrorKind::AlreadyExists));
        assert_eq!(std::fs::read(&path)?, stored);
        assert_eq!(
            std::fs::read_dir(dir.path().join("data"))?.count(),
            1,
            "no temporary file may be left behind"
        );

        let damaged = &stored[..stored.len() / 2];
        std::fs::write(&path, damaged)?;
        assert!(ServerIdentity::load_or_create(&path, &names, 1024).is_err());
        assert_eq!(std::fs::read(&path)?, damaged);

        std::fs::remove_file(&path)?;
        let fresh = ServerIdentity::load_or_create(&path, &names, 1024)?;
        assert_ne!(first.tls_cert_sha256, fresh.tls_cert_sha256);
        Ok(())
    }

    #[test]
    fn unwritable_location_still_yields_a_usable_identity() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("not-a-folder");
        std::fs::write(&file, "x")?;
        let path = file.join(IDENTITY_FILE_NAME);
        ServerIdentity::load_or_create(&path, &[], 1024)?;
        assert_eq!(std::fs::read(&file)?, b"x");
        Ok(())
    }
}
