//! A hub's long-term identity: its Ed25519 signing key.

use std::fmt;

use ed25519_dalek::SigningKey;
use pill_link_protocol::auth::{CHALLENGE_LEN, sign_auth};
use pill_link_protocol::{HubAuth, HubId, HubKey};
use rand_core::OsRng;
use zeroize::Zeroizing;

/// A hub's Ed25519 key pair. Its public half is the hub's [`HubKey`].
pub struct HubIdentity {
    signing: SigningKey,
    key: HubKey,
}

impl HubIdentity {
    /// A new random identity.
    pub fn generate() -> Self {
        Self::from_signing(SigningKey::generate(&mut OsRng))
    }

    /// An identity from its 32-byte secret seed.
    pub fn from_secret_bytes(secret: &[u8; 32]) -> Self {
        Self::from_signing(SigningKey::from_bytes(secret))
    }

    fn from_signing(signing: SigningKey) -> Self {
        let key = HubKey::from(signing.verifying_key());
        Self { signing, key }
    }

    /// The 32-byte secret seed, to keep (in a file only the hub's user can
    /// read). Wiped from memory when dropped.
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing.to_bytes())
    }

    /// The hub's public key.
    pub fn hub_key(&self) -> HubKey {
        self.key
    }

    /// The id the relay routes this hub by.
    pub fn hub_id(&self) -> HubId {
        self.key.hub_id()
    }

    /// The signing key.
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing
    }

    /// Answers the challenge of the relay at `origin`: the canonical origin
    /// (`pill_link_protocol::canonical_origin`) of the address the hub
    /// dialed, never one the relay names.
    pub fn sign_auth(&self, origin: &str, challenge: &[u8; CHALLENGE_LEN], now_ms: u64) -> HubAuth {
        sign_auth(&self.signing, origin, challenge, now_ms)
    }
}

impl fmt::Debug for HubIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubIdentity")
            .field("hub_key", &self.key)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_round_trips() {
        let a = HubIdentity::generate();
        let b = HubIdentity::from_secret_bytes(&a.secret_bytes());
        assert_eq!(a.hub_key(), b.hub_key());
        assert_eq!(a.hub_id(), b.hub_id());
    }

    #[test]
    fn debug_hides_the_secret() {
        let id = HubIdentity::from_secret_bytes(&[0x41; 32]);
        let shown = format!("{id:?}");
        assert!(shown.contains("HubKey"));
        assert!(!shown.contains("65, 65"));
        assert!(!shown.to_lowercase().contains("4141"));
    }
}
