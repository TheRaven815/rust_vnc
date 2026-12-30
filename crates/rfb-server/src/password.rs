//! Passwords of the server, either as text or only as an Argon2id hash.

use std::fmt;

use argon2::{Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier};
use rand::Rng;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::ServerError;

/// How every Argon2id hash starts.
const HASH_PREFIX: &str = "$argon2id$";
/// Memory in KiB and rounds for new hashes, as recommended by OWASP.
const HASH_COST: (u32, u32) = (19_456, 2);
/// Highest memory in KiB and rounds accepted in a hash. Viewers cause this work before they are
/// logged in.
const MAX_HASH_COST: (u32, u32) = (262_144, 16);

/// Password that viewers need to know.
///
/// With only the hash, someone who can read the settings of the server does not learn the
/// password. `VncAuth` and `X509Vnc` need the text, so they are not available then.
#[derive(Clone, PartialEq, Eq)]
pub enum Password {
    /// The password itself.
    Text(Zeroizing<String>),
    /// Argon2id hash in the PHC format (`$argon2id$v=19$m=…`).
    Hash(String),
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Text(_) => "Text([REDACTED])",
            Self::Hash(_) => "Hash([REDACTED])",
        })
    }
}

impl From<Zeroizing<String>> for Password {
    fn from(text: Zeroizing<String>) -> Self {
        Self::Text(text)
    }
}

impl From<String> for Password {
    fn from(text: String) -> Self {
        Self::Text(Zeroizing::new(text))
    }
}

impl From<&str> for Password {
    fn from(text: &str) -> Self {
        text.to_owned().into()
    }
}

impl Password {
    /// Hashes `text` with a new random salt.
    pub fn hash(text: &str) -> Result<Self, ServerError> {
        let failed = |err: &dyn fmt::Display| {
            ServerError::Config(format!("the password could not be hashed: {err}"))
        };
        let mut salt = [0u8; 16];
        rand::rng().fill_bytes(&mut salt);
        let (memory, rounds) = HASH_COST;
        let params = Params::new(memory, rounds, 1, None).map_err(|err| failed(&err))?;
        let hash: PasswordHash = Argon2::from(params)
            .hash_password_with_salt(text.as_bytes(), &salt)
            .map_err(|err| failed(&err))?;
        Ok(Self::Hash(hash.to_string()))
    }

    /// Reads a stored password: an Argon2id hash if it looks like one, otherwise the text itself.
    pub fn from_stored(stored: Zeroizing<String>) -> Result<Self, ServerError> {
        if !stored.starts_with(HASH_PREFIX) {
            return Ok(Self::Text(stored));
        }
        let invalid = |err: &dyn fmt::Display| {
            ServerError::Config(format!("the password hash is not usable: {err}"))
        };
        let hash = PasswordHash::new(&stored).map_err(|err| invalid(&err))?;
        if hash.salt.is_none() || hash.hash.is_none() {
            return Err(invalid(&"it is incomplete"));
        }
        let params = Params::try_from(&hash).map_err(|err| invalid(&err))?;
        if (params.m_cost() > MAX_HASH_COST.0) || (params.t_cost() > MAX_HASH_COST.1) {
            return Err(invalid(&"it needs too much memory or time to check"));
        }
        Ok(Self::Hash(stored.to_string()))
    }

    /// The password itself, if it is known.
    #[must_use]
    pub fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            Self::Hash(_) => None,
        }
    }

    /// Whether nothing would have to be entered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.text().is_some_and(str::is_empty)
    }

    /// Compares in constant time. With a hash this takes tens of milliseconds.
    #[must_use]
    pub fn verify(&self, candidate: &str) -> bool {
        match self {
            Self::Text(text) => {
                text.len() == candidate.len()
                    && bool::from(text.as_bytes().ct_eq(candidate.as_bytes()))
            }
            Self::Hash(hash) => PasswordHash::new(hash).is_ok_and(|hash| {
                Argon2::default()
                    .verify_password(candidate.as_bytes(), &hash)
                    .is_ok()
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(text: &str) -> Result<Password, ServerError> {
        Password::from_stored(Zeroizing::new(text.to_owned()))
    }

    #[test]
    fn hash_accepts_only_its_password_and_never_itself() -> Result<(), ServerError> {
        let Password::Hash(hash) = Password::hash("gizli parola")? else {
            return Err(ServerError::Config("no hash".to_owned()));
        };
        assert!(hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        let password = stored(&hash)?;
        assert!(password.verify("gizli parola"));
        for wrong in ["", "gizli", "gizli parola ", hash.as_str()] {
            assert!(!password.verify(wrong), "{wrong}");
        }
        assert!(password.text().is_none() && !password.is_empty());
        assert_ne!(Password::hash("gizli parola")?, password, "salted");
        assert!(!format!("{password:?}").contains("argon2"));
        Ok(())
    }

    #[test]
    fn stored_text_stays_text_and_broken_hashes_are_refused() -> Result<(), ServerError> {
        assert_eq!(stored("$argon2 rocks")?.text(), Some("$argon2 rocks"));
        assert!(stored("")?.is_empty());
        for broken in [
            "$argon2id$",
            "$argon2id$v=19$m=19456,t=2,p=1",
            "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA",
            // 4 GiB of memory for each login attempt.
            "$argon2id$v=19$m=4194304,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$NPYQSfEPfNEYqWGyDyOVUUdlGtE1FbxoeBJ6r8DUyqI",
        ] {
            assert!(stored(broken).is_err(), "{broken}");
        }
        Ok(())
    }
}
