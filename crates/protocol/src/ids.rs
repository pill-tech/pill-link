//! Hub identity: the hub's Ed25519 public key and the id derived from it.
//!
//! - [`HubKey`] is the hub's Ed25519 public key, written as unpadded
//!   base64url (43 characters). It is what a pairing link carries in its
//!   fragment (`#k=<hub_key>`), so a screen can check, end to end, that it
//!   reached the hub that made the link.
//! - [`HubId`] is what the relay routes by: the first 20 bytes of
//!   `SHA-256("pill-link/v1/hub-id" || key)`, as lower-case unpadded
//!   base32 (32 characters, `a-z2-7`). It is public; knowing it lets one
//!   ask the relay for a tunnel, never read what goes through it.

use std::fmt;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

/// Domain separation for [`HubKey::hub_id`].
pub const HUB_ID_CONTEXT: &[u8] = b"pill-link/v1/hub-id";
/// Length of a [`HubId`] in characters.
pub const HUB_ID_LEN: usize = 32;
/// Length of a [`HubKey`] in characters (32 bytes, unpadded base64url).
pub const HUB_KEY_LEN: usize = 43;

/// A hub key or hub id that could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    /// Not 43 characters of base64url, or not 32 bytes once decoded.
    #[error("a hub key is 43 characters of unpadded base64url")]
    KeyEncoding,
    /// Decodes, but is not a usable Ed25519 public key.
    #[error("not a usable Ed25519 public key")]
    KeyInvalid,
    /// Not 32 characters of lower-case base32.
    #[error("a hub id is 32 characters of a-z and 2-7")]
    IdEncoding,
}

/// A hub's Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct HubKey([u8; 32]);

impl HubKey {
    /// Reads a key from its 32 bytes. Refused when the bytes are not a
    /// point on the curve, or are a small-order ("weak") point.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, IdError> {
        let key = VerifyingKey::from_bytes(bytes).map_err(|_| IdError::KeyInvalid)?;
        if key.is_weak() {
            return Err(IdError::KeyInvalid);
        }
        Ok(Self(*bytes))
    }

    /// Reads a key from its base64url text.
    pub fn parse(text: &str) -> Result<Self, IdError> {
        if text.len() != HUB_KEY_LEN {
            return Err(IdError::KeyEncoding);
        }
        let bytes = URL_SAFE_NO_PAD.decode(text).map_err(|_| IdError::KeyEncoding)?;
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| IdError::KeyEncoding)?;
        Self::from_bytes(&bytes)
    }

    /// The key's 32 bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The key, for checking signatures.
    pub fn verifying_key(&self) -> VerifyingKey {
        // Checked when the key was made.
        VerifyingKey::from_bytes(&self.0).expect("hub key was checked when it was read")
    }

    /// The id the relay routes this hub by.
    pub fn hub_id(&self) -> HubId {
        let digest = Sha256::new()
            .chain_update(HUB_ID_CONTEXT)
            .chain_update(self.0)
            .finalize();
        let text = data_encoding::BASE32_NOPAD.encode(&digest[..20]).to_ascii_lowercase();
        debug_assert_eq!(text.len(), HUB_ID_LEN);
        HubId(text)
    }
}

impl From<VerifyingKey> for HubKey {
    fn from(key: VerifyingKey) -> Self {
        Self(key.to_bytes())
    }
}

impl fmt::Display for HubKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&URL_SAFE_NO_PAD.encode(self.0))
    }
}

impl fmt::Debug for HubKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HubKey({self})")
    }
}

impl FromStr for HubKey {
    type Err = IdError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for HubKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for HubKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// The id a relay routes a hub by.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HubId(String);

impl HubId {
    /// Reads an id: exactly 32 characters of `a-z` and `2-7`.
    pub fn parse(text: &str) -> Result<Self, IdError> {
        let ok = text.len() == HUB_ID_LEN
            && text
                .bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b));
        if !ok {
            return Err(IdError::IdEncoding);
        }
        Ok(Self(text.to_owned()))
    }

    /// The id's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The first eight characters: enough to tell hubs apart in a log line
    /// without writing the whole id down.
    pub fn short(&self) -> &str {
        &self.0[..8]
    }
}

impl fmt::Display for HubId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for HubId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HubId({})", self.0)
    }
}

impl FromStr for HubId {
    type Err = IdError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for HubId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for HubId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn key(seed: u8) -> HubKey {
        HubKey::from(SigningKey::from_bytes(&[seed; 32]).verifying_key())
    }

    #[test]
    fn key_text_round_trips() {
        let k = key(7);
        let text = k.to_string();
        assert_eq!(text.len(), HUB_KEY_LEN);
        assert_eq!(HubKey::parse(&text).unwrap(), k);
        let json = serde_json::to_string(&k).unwrap();
        assert_eq!(serde_json::from_str::<HubKey>(&json).unwrap(), k);
    }

    #[test]
    fn key_rejects_bad_text() {
        assert_eq!(HubKey::parse("short"), Err(IdError::KeyEncoding));
        let mut text = key(1).to_string();
        text.replace_range(0..1, "+");
        assert_eq!(HubKey::parse(&text), Err(IdError::KeyEncoding));
        // The identity point is a valid encoding but a weak key.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert_eq!(HubKey::from_bytes(&identity), Err(IdError::KeyInvalid));
    }

    #[test]
    fn hub_id_is_stable_and_distinct() {
        let a = key(1).hub_id();
        assert_eq!(a, key(1).hub_id());
        assert_ne!(a, key(2).hub_id());
        assert_eq!(a.as_str().len(), HUB_ID_LEN);
        assert_eq!(HubId::parse(a.as_str()).unwrap(), a);
        assert_eq!(a.short().len(), 8);
    }

    #[test]
    fn hub_id_rejects_bad_text() {
        assert!(HubId::parse("").is_err());
        assert!(HubId::parse(&"A".repeat(32)).is_err());
        assert!(HubId::parse(&"a".repeat(31)).is_err());
        assert!(HubId::parse(&"1".repeat(32)).is_err());
        assert!(HubId::parse("../../../../../../etc/passwd/xx").is_err());
        assert!(HubId::parse(&"a".repeat(32)).is_ok());
    }

    #[test]
    fn off_curve_keys_are_refused_as_the_cf_relay_does() {
        // The same table as cf/test/auth.test.ts: y = n (x sign 0) is a
        // point on Ed25519 for exactly these n in 2..40.
        const ON: [u8; 25] = [
            3, 4, 5, 6, 9, 10, 14, 15, 16, 18, 19, 21, 23, 24, 25, 26, 27, 28, 29, 30, 32, 33, 35, 37, 39,
        ];
        for y in 2u8..40 {
            let mut bytes = [0u8; 32];
            bytes[0] = y;
            assert_eq!(HubKey::from_bytes(&bytes).is_ok(), ON.contains(&y), "y = {y}");
        }
    }
}
