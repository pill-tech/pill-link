//! How a hub proves to the relay that it holds its key.
//!
//! On `/v1/hub/connect` the relay first sends a [`Challenge`]: 32 fresh
//! random bytes and its clock. The hub answers with a [`HubAuth`]: its key,
//! the challenge echoed back, 16 random bytes of its own, its clock, and an
//! Ed25519 signature over
//!
//! ```text
//! "pill-link/v1/hub-auth\0" || challenge (32) || hub_nonce (16) || ts_ms (u64, big-endian) || hub_key (32)
//! ```
//!
//! The relay accepts it only once per challenge (a challenge is spent by
//! its first answer, right or wrong), only within [`AuthPolicy::challenge_ttl`]
//! of issuing it, and only when the hub's clock is within
//! [`AuthPolicy::max_skew`] of its own. The challenge is fresh for every
//! connection, so an answer recorded from one connection proves nothing on
//! another.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::PROTOCOL_VERSION;
use crate::control::RelayMessage;
use crate::ids::HubKey;

/// Domain separation for the hub's signature.
pub const AUTH_CONTEXT: &[u8] = b"pill-link/v1/hub-auth\0";
/// Bytes in the relay's challenge.
pub const CHALLENGE_LEN: usize = 32;
/// Bytes in the hub's own nonce.
pub const HUB_NONCE_LEN: usize = 16;

/// Why the relay refused a hub's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// The challenge was already answered once.
    #[error("challenge already used")]
    Replayed,
    /// The answer came after the challenge expired.
    #[error("challenge expired")]
    ChallengeExpired,
    /// The answer is for another challenge.
    #[error("answer is for another challenge")]
    NonceMismatch,
    /// The hub's clock is too far from the relay's.
    #[error("timestamp too far from the relay's clock")]
    StaleTimestamp,
    /// The answer names a version this relay does not speak.
    #[error("unsupported protocol version")]
    UnsupportedVersion,
    /// A field could not be read.
    #[error("malformed answer")]
    Malformed,
    /// The key could not be read or is not usable.
    #[error("bad hub key")]
    BadKey,
    /// The signature does not check out against the key.
    #[error("bad signature")]
    BadSignature,
}

/// Limits the relay holds a hub's answer to.
#[derive(Debug, Clone, Copy)]
pub struct AuthPolicy {
    /// How far the hub's clock may be from the relay's.
    pub max_skew: Duration,
    /// How long a challenge may wait for its answer.
    pub challenge_ttl: Duration,
}

impl Default for AuthPolicy {
    fn default() -> Self {
        Self {
            max_skew: Duration::from_secs(120),
            challenge_ttl: Duration::from_secs(30),
        }
    }
}

/// The hub's answer to a challenge, as sent in `{"t":"auth",…}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubAuth {
    /// Protocol version.
    pub v: u8,
    /// The hub's key, base64url.
    pub hub_key: String,
    /// The relay's challenge, echoed back, base64url.
    pub challenge: String,
    /// The hub's own random nonce, base64url.
    pub nonce: String,
    /// The hub's clock, milliseconds since the Unix epoch.
    pub ts: u64,
    /// Ed25519 signature over [`auth_message`], base64url.
    pub sig: String,
}

/// The bytes a hub signs.
pub fn auth_message(
    challenge: &[u8; CHALLENGE_LEN],
    hub_nonce: &[u8; HUB_NONCE_LEN],
    ts_ms: u64,
    hub_key: &HubKey,
) -> Vec<u8> {
    let mut message = Vec::with_capacity(AUTH_CONTEXT.len() + CHALLENGE_LEN + HUB_NONCE_LEN + 8 + 32);
    message.extend_from_slice(AUTH_CONTEXT);
    message.extend_from_slice(challenge);
    message.extend_from_slice(hub_nonce);
    message.extend_from_slice(&ts_ms.to_be_bytes());
    message.extend_from_slice(hub_key.as_bytes());
    message
}

/// Answers `challenge` as the hub holding `signing`, with a fresh nonce.
pub fn sign_auth(signing: &SigningKey, challenge: &[u8; CHALLENGE_LEN], ts_ms: u64) -> HubAuth {
    let mut nonce = [0u8; HUB_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    sign_auth_with(signing, challenge, &nonce, ts_ms)
}

/// Answers `challenge` with a given nonce (for tests and test vectors).
pub fn sign_auth_with(
    signing: &SigningKey,
    challenge: &[u8; CHALLENGE_LEN],
    hub_nonce: &[u8; HUB_NONCE_LEN],
    ts_ms: u64,
) -> HubAuth {
    let hub_key = HubKey::from(signing.verifying_key());
    let sig = signing.sign(&auth_message(challenge, hub_nonce, ts_ms, &hub_key));
    HubAuth {
        v: PROTOCOL_VERSION,
        hub_key: hub_key.to_string(),
        challenge: URL_SAFE_NO_PAD.encode(challenge),
        nonce: URL_SAFE_NO_PAD.encode(hub_nonce),
        ts: ts_ms,
        sig: URL_SAFE_NO_PAD.encode(sig.to_bytes()),
    }
}

/// Reads the 32 challenge bytes out of a `challenge` message's base64url.
pub fn decode_challenge(text: &str) -> Result<[u8; CHALLENGE_LEN], AuthError> {
    decode_fixed(text)
}

fn decode_fixed<const N: usize>(text: &str) -> Result<[u8; N], AuthError> {
    let bytes = URL_SAFE_NO_PAD.decode(text).map_err(|_| AuthError::Malformed)?;
    bytes.try_into().map_err(|_| AuthError::Malformed)
}

/// A challenge the relay issued on one connection. It is spent by its
/// first answer.
#[derive(Debug)]
pub struct Challenge {
    nonce: [u8; CHALLENGE_LEN],
    issued_at_ms: u64,
    spent: bool,
}

impl Challenge {
    /// A fresh challenge with random bytes.
    pub fn random(now_ms: u64) -> Self {
        let mut nonce = [0u8; CHALLENGE_LEN];
        OsRng.fill_bytes(&mut nonce);
        Self::new(nonce, now_ms)
    }

    /// A challenge with given bytes (for tests).
    pub fn new(nonce: [u8; CHALLENGE_LEN], now_ms: u64) -> Self {
        Self {
            nonce,
            issued_at_ms: now_ms,
            spent: false,
        }
    }

    /// The challenge's bytes.
    pub fn nonce(&self) -> &[u8; CHALLENGE_LEN] {
        &self.nonce
    }

    /// The message the relay sends for it.
    pub fn message(&self) -> RelayMessage {
        RelayMessage::Challenge {
            v: PROTOCOL_VERSION,
            challenge: URL_SAFE_NO_PAD.encode(self.nonce),
            ts: self.issued_at_ms,
        }
    }

    /// Checks a hub's answer and spends the challenge, whether the answer
    /// is accepted or not. Answers the hub's key when it is.
    pub fn verify(&mut self, auth: &HubAuth, now_ms: u64, policy: &AuthPolicy) -> Result<HubKey, AuthError> {
        if self.spent {
            return Err(AuthError::Replayed);
        }
        self.spent = true;
        let ttl = u64::try_from(policy.challenge_ttl.as_millis()).unwrap_or(u64::MAX);
        if now_ms.saturating_sub(self.issued_at_ms) > ttl {
            return Err(AuthError::ChallengeExpired);
        }
        if auth.v != PROTOCOL_VERSION {
            return Err(AuthError::UnsupportedVersion);
        }
        let echoed: [u8; CHALLENGE_LEN] = decode_fixed(&auth.challenge)?;
        if !bool::from(echoed.ct_eq(&self.nonce)) {
            return Err(AuthError::NonceMismatch);
        }
        let skew = u64::try_from(policy.max_skew.as_millis()).unwrap_or(u64::MAX);
        if now_ms.abs_diff(auth.ts) > skew {
            return Err(AuthError::StaleTimestamp);
        }
        let hub_key = HubKey::parse(&auth.hub_key).map_err(|_| AuthError::BadKey)?;
        let hub_nonce: [u8; HUB_NONCE_LEN] = decode_fixed(&auth.nonce)?;
        let sig: [u8; 64] = decode_fixed(&auth.sig)?;
        let sig = Signature::from_bytes(&sig);
        hub_key
            .verifying_key()
            .verify_strict(&auth_message(&self.nonce, &hub_nonce, auth.ts, &hub_key), &sig)
            .map_err(|_| AuthError::BadSignature)?;
        Ok(hub_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000_000;

    fn signing(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn valid_answer_is_accepted() {
        let key = signing(1);
        let mut challenge = Challenge::new([9; 32], NOW);
        let auth = sign_auth(&key, challenge.nonce(), NOW + 5);
        let got = challenge.verify(&auth, NOW + 10, &AuthPolicy::default()).unwrap();
        assert_eq!(got, HubKey::from(key.verifying_key()));
    }

    #[test]
    fn answer_signed_by_another_key_is_refused() {
        // Claims key 1, signs with key 2.
        let claimed = signing(1);
        let mut challenge = Challenge::new([9; 32], NOW);
        let mut auth = sign_auth(&signing(2), challenge.nonce(), NOW);
        auth.hub_key = HubKey::from(claimed.verifying_key()).to_string();
        assert_eq!(
            challenge.verify(&auth, NOW, &AuthPolicy::default()),
            Err(AuthError::BadSignature)
        );
    }

    #[test]
    fn tampered_fields_are_refused() {
        let key = signing(3);
        let policy = AuthPolicy::default();
        let fresh = || Challenge::new([4; 32], NOW);
        let good = sign_auth(&key, &[4; 32], NOW);

        let mut auth = good.clone();
        auth.ts += 1;
        assert_eq!(fresh().verify(&auth, NOW, &policy), Err(AuthError::BadSignature));

        let mut auth = good.clone();
        auth.nonce = URL_SAFE_NO_PAD.encode([0u8; HUB_NONCE_LEN]);
        assert_eq!(fresh().verify(&auth, NOW, &policy), Err(AuthError::BadSignature));

        let mut auth = good.clone();
        auth.sig = "AAAA".into();
        assert_eq!(fresh().verify(&auth, NOW, &policy), Err(AuthError::Malformed));

        let mut auth = good.clone();
        auth.hub_key = "not-a-key".into();
        assert_eq!(fresh().verify(&auth, NOW, &policy), Err(AuthError::BadKey));

        let mut auth = good;
        auth.v = 2;
        assert_eq!(fresh().verify(&auth, NOW, &policy), Err(AuthError::UnsupportedVersion));
    }

    #[test]
    fn stale_or_future_timestamp_is_refused() {
        let key = signing(1);
        let policy = AuthPolicy::default();
        let skew = policy.max_skew.as_millis() as u64;

        let mut challenge = Challenge::new([1; 32], NOW);
        let auth = sign_auth(&key, challenge.nonce(), NOW - skew - 1);
        assert_eq!(challenge.verify(&auth, NOW, &policy), Err(AuthError::StaleTimestamp));

        let mut challenge = Challenge::new([1; 32], NOW);
        let auth = sign_auth(&key, challenge.nonce(), NOW + skew + 1);
        assert_eq!(challenge.verify(&auth, NOW, &policy), Err(AuthError::StaleTimestamp));

        let mut challenge = Challenge::new([1; 32], NOW);
        let auth = sign_auth(&key, challenge.nonce(), NOW - skew);
        assert!(challenge.verify(&auth, NOW, &policy).is_ok());
    }

    #[test]
    fn answer_is_good_only_once() {
        let key = signing(1);
        let mut challenge = Challenge::new([5; 32], NOW);
        let auth = sign_auth(&key, challenge.nonce(), NOW);
        assert!(challenge.verify(&auth, NOW, &AuthPolicy::default()).is_ok());
        assert_eq!(
            challenge.verify(&auth, NOW, &AuthPolicy::default()),
            Err(AuthError::Replayed)
        );
    }

    #[test]
    fn a_wrong_first_answer_spends_the_challenge() {
        let key = signing(1);
        let mut challenge = Challenge::new([5; 32], NOW);
        let mut bad = sign_auth(&key, challenge.nonce(), NOW);
        bad.ts += 1;
        assert_eq!(
            challenge.verify(&bad, NOW, &AuthPolicy::default()),
            Err(AuthError::BadSignature)
        );
        let good = sign_auth(&key, challenge.nonce(), NOW);
        assert_eq!(
            challenge.verify(&good, NOW, &AuthPolicy::default()),
            Err(AuthError::Replayed)
        );
    }

    #[test]
    fn answer_recorded_for_another_challenge_is_refused() {
        let key = signing(1);
        let recorded = sign_auth(&key, &[1; 32], NOW);
        let mut challenge = Challenge::new([2; 32], NOW);
        assert_eq!(
            challenge.verify(&recorded, NOW, &AuthPolicy::default()),
            Err(AuthError::NonceMismatch)
        );

        // Even with the echo rewritten to the new challenge, the signature
        // covers the old one.
        let mut forged = recorded;
        forged.challenge = URL_SAFE_NO_PAD.encode([2u8; 32]);
        let mut challenge = Challenge::new([2; 32], NOW);
        assert_eq!(
            challenge.verify(&forged, NOW, &AuthPolicy::default()),
            Err(AuthError::BadSignature)
        );
    }

    #[test]
    fn late_answer_is_refused() {
        let key = signing(1);
        let policy = AuthPolicy::default();
        let mut challenge = Challenge::new([6; 32], NOW);
        let late = NOW + policy.challenge_ttl.as_millis() as u64 + 1;
        let auth = sign_auth(&key, challenge.nonce(), late);
        assert_eq!(challenge.verify(&auth, late, &policy), Err(AuthError::ChallengeExpired));
    }

    #[test]
    fn auth_json_shape() {
        let auth = sign_auth_with(&signing(1), &[0; 32], &[0; 16], 42);
        let json = serde_json::to_value(crate::HubMessage::Auth(auth)).unwrap();
        assert_eq!(json["t"], "auth");
        assert_eq!(json["v"], 1);
        assert_eq!(json["ts"], 42);
        for field in ["hub_key", "challenge", "nonce", "sig"] {
            assert!(json[field].is_string(), "{field}");
        }
    }
}
