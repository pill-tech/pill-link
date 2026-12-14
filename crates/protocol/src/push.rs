//! A hub's signed push: `POST /v1/push/send`.
//!
//! A hub wakes one of its paired phones by asking the relay to hand an
//! opaque, end-to-end encrypted envelope to Apple (APNs) or Google (FCM).
//! The hub dials out (no webhook, no inbound port) and signs the request
//! with its Ed25519 key over
//!
//! ```text
//! "pill.link push v1\0" || len(origin) (u16, big-endian) || origin || ts_ms (u64, big-endian)
//!     || nonce (16) || hub_key (32) || provider (1) || environment (1) || priority (1)
//!     || ttl_secs (u32, big-endian) || sha256(device_token) || sha256(ciphertext)
//!     || sha256(collapse_id or "") || sha256(topic or "")
//! ```
//!
//! The relay accepts it only for its own origin and only within
//! [`PUSH_MAX_SKEW_MS`] of its clock. It is stateless: it keeps no nonce,
//! so a request replayed inside that window is sent again (a duplicate
//! wake at worst: the envelope is the same, and the device drops what it
//! has already decrypted). It stores and logs nothing: no device token, no
//! ciphertext, no hub id.
//!
//! The relay on Cloudflare (`cf/src/push.ts`) checks exactly the same
//! things in the same order with the same error codes;
//! `push_vectors.json` holds byte-for-byte vectors both sides test against.
//! The full specification is `docs/push-protocol.md`.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::ids::{HubId, HubKey};
use crate::origin::MAX_ORIGIN;

/// The route a hub posts a push to.
pub const PUSH_PATH: &str = "/v1/push/send";
/// Domain separation for the hub's push signature.
pub const PUSH_CONTEXT: &[u8] = b"pill.link push v1\0";
/// The version in `v`.
pub const PUSH_VERSION: u8 = 1;
/// The largest request body, in bytes.
pub const MAX_PUSH_BODY: usize = 8192;
/// How far a hub's clock may be from the relay's for a push.
pub const PUSH_MAX_SKEW_MS: u64 = 30_000;
/// Bytes in the hub's nonce.
pub const PUSH_NONCE_LEN: usize = 16;
/// The smallest envelope, decoded: a sealed message's overhead and a byte.
pub const MIN_CIPHERTEXT: usize = 45;
/// The largest envelope, decoded. APNs and FCM cap a payload at 4 KiB, so
/// in practice an envelope must stay under about 2,900 bytes
/// (`docs/push-protocol.md`).
pub const MAX_CIPHERTEXT: usize = 3072;
/// Bounds of a device token, in characters.
pub const MIN_DEVICE_TOKEN: usize = 32;
/// See [`MIN_DEVICE_TOKEN`].
pub const MAX_DEVICE_TOKEN: usize = 512;
/// The longest collapse id.
pub const MAX_COLLAPSE_ID: usize = 64;
/// The longest topic.
pub const MAX_TOPIC: usize = 255;
/// FCM's ceiling for a message's time to live (28 days).
pub const MAX_TTL_SECS: u32 = 2_419_200;
/// The APNs topic (bundle id) a relay sends to by default.
pub const DEFAULT_APNS_TOPIC: &str = "dev.pill.app";

/// Who delivers the push.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PushProvider {
    /// Apple Push Notification service.
    Apns,
    /// Firebase Cloud Messaging (HTTP v1).
    Fcm,
}

impl PushProvider {
    /// Its byte in the signed message.
    pub fn tag(self) -> u8 {
        match self {
            Self::Apns => 0x01,
            Self::Fcm => 0x02,
        }
    }
}

/// Which of the provider's environments the device token belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PushEnvironment {
    /// Store and TestFlight builds.
    Production,
    /// Development builds (APNs' sandbox).
    Sandbox,
}

impl PushEnvironment {
    /// Its byte in the signed message.
    pub fn tag(self) -> u8 {
        match self {
            Self::Production => 0x01,
            Self::Sandbox => 0x02,
        }
    }
}

/// How the push is shown and how urgently it is delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PushPriority {
    /// A visible notification, delivered now.
    High,
    /// A visible notification, delivered when it suits the device.
    Normal,
    /// A background wake with nothing shown.
    Silent,
}

impl PushPriority {
    /// Its byte in the signed message.
    pub fn tag(self) -> u8 {
        match self {
            Self::High => 0x01,
            Self::Normal => 0x02,
            Self::Silent => 0x03,
        }
    }
}

/// The body of `POST /v1/push/send`. Unknown fields are refused. Its
/// `Debug` shows `<redacted>` for the device token and the envelope, so a
/// stray `{:?}` in a hub or a dispatcher cannot leak them.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushSendRequest {
    /// [`PUSH_VERSION`].
    pub v: u8,
    /// The canonical origin of the relay the hub posts to.
    pub origin: String,
    /// The hub's key, base64url.
    pub hub_key: String,
    /// The hub's clock, milliseconds since the Unix epoch.
    pub ts: u64,
    /// 16 random bytes, base64url.
    pub nonce: String,
    /// APNs or FCM.
    pub provider: PushProvider,
    /// The token's environment.
    pub environment: PushEnvironment,
    /// The provider's device token (hex for APNs).
    pub device_token: String,
    /// The opaque end-to-end encrypted envelope, unpadded base64url.
    pub ciphertext: String,
    /// Replaces an earlier push with the same id still waiting on the device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collapse_id: Option<String>,
    /// How it is delivered.
    pub priority: PushPriority,
    /// How long the provider may hold it for an offline device; 0: now or never.
    pub ttl_secs: u32,
    /// The APNs topic (bundle id); the relay's default when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    /// Ed25519 signature over [`push_sign_message`], base64url.
    pub sig: String,
}

/// What the relay answers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushSendResponse {
    /// Whether the provider took the push.
    pub ok: bool,
    /// Why not: one of the codes in `docs/push-protocol.md`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The token is dead (uninstalled, expired, another app's): forget it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub drop_token: bool,
    /// The provider's own reason word, when it gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl PushSendResponse {
    /// A push the provider took.
    pub fn delivered() -> Self {
        Self {
            ok: true,
            ..Self::default()
        }
    }

    /// A refusal with `error`.
    pub fn refused(error: &str) -> Self {
        Self {
            ok: false,
            error: Some(error.to_owned()),
            ..Self::default()
        }
    }
}

/// What a hub pushes: everything but the origin, the clock and the nonce.
/// Its `Debug` redacts the device token and the envelope.
#[derive(Clone, PartialEq, Eq)]
pub struct PushParams {
    /// APNs or FCM.
    pub provider: PushProvider,
    /// The token's environment.
    pub environment: PushEnvironment,
    /// How it is delivered.
    pub priority: PushPriority,
    /// How long the provider may hold it.
    pub ttl_secs: u32,
    /// The device's token.
    pub device_token: String,
    /// The sealed envelope (raw bytes; encoded on the wire).
    pub ciphertext: Vec<u8>,
    /// Optional collapse id.
    pub collapse_id: Option<String>,
    /// Optional APNs topic.
    pub topic: Option<String>,
}

const REDACTED: &str = "<redacted>";

impl std::fmt::Debug for PushSendRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushSendRequest")
            .field("v", &self.v)
            .field("origin", &self.origin)
            .field("hub_key", &self.hub_key)
            .field("ts", &self.ts)
            .field("provider", &self.provider)
            .field("environment", &self.environment)
            .field("device_token", &REDACTED)
            .field("ciphertext", &REDACTED)
            .field("collapse_id", &self.collapse_id)
            .field("priority", &self.priority)
            .field("ttl_secs", &self.ttl_secs)
            .field("topic", &self.topic)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for PushParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushParams")
            .field("provider", &self.provider)
            .field("environment", &self.environment)
            .field("priority", &self.priority)
            .field("ttl_secs", &self.ttl_secs)
            .field("device_token", &REDACTED)
            .field("ciphertext", &REDACTED)
            .field("collapse_id", &self.collapse_id)
            .field("topic", &self.topic)
            .finish()
    }
}

/// Everything the push signature covers.
#[derive(Debug, Clone, Copy)]
pub struct PushSignInput<'a> {
    /// The relay's canonical origin; only its first [`MAX_ORIGIN`] bytes count.
    pub origin: &'a str,
    /// The hub's clock.
    pub ts: u64,
    /// The hub's nonce.
    pub nonce: &'a [u8; PUSH_NONCE_LEN],
    /// The hub's key.
    pub hub_key: &'a HubKey,
    /// APNs or FCM.
    pub provider: PushProvider,
    /// The token's environment.
    pub environment: PushEnvironment,
    /// How it is delivered.
    pub priority: PushPriority,
    /// How long the provider may hold it.
    pub ttl_secs: u32,
    /// The device token, as sent.
    pub device_token: &'a str,
    /// The envelope's raw bytes.
    pub ciphertext: &'a [u8],
    /// The collapse id, if any.
    pub collapse_id: Option<&'a str>,
    /// The topic, if any.
    pub topic: Option<&'a str>,
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The bytes a hub signs for a push.
pub fn push_sign_message(input: &PushSignInput<'_>) -> Vec<u8> {
    let origin = &input.origin.as_bytes()[..input.origin.len().min(MAX_ORIGIN)];
    let mut message = Vec::with_capacity(PUSH_CONTEXT.len() + 2 + origin.len() + 8 + 16 + 32 + 7 + 4 * 32);
    message.extend_from_slice(PUSH_CONTEXT);
    // At most MAX_ORIGIN (255) bytes: fits a u16.
    message.extend_from_slice(&(origin.len() as u16).to_be_bytes());
    message.extend_from_slice(origin);
    message.extend_from_slice(&input.ts.to_be_bytes());
    message.extend_from_slice(input.nonce);
    message.extend_from_slice(input.hub_key.as_bytes());
    message.push(input.provider.tag());
    message.push(input.environment.tag());
    message.push(input.priority.tag());
    message.extend_from_slice(&input.ttl_secs.to_be_bytes());
    message.extend_from_slice(&digest(input.device_token.as_bytes()));
    message.extend_from_slice(&digest(input.ciphertext));
    message.extend_from_slice(&digest(input.collapse_id.unwrap_or("").as_bytes()));
    message.extend_from_slice(&digest(input.topic.unwrap_or("").as_bytes()));
    message
}

/// A push to the relay at `origin` (its canonical origin, from the address
/// the hub dials), signed by `signing`, with a fresh nonce.
pub fn sign_push(signing: &SigningKey, origin: &str, params: &PushParams, ts_ms: u64) -> PushSendRequest {
    let mut nonce = [0u8; PUSH_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    sign_push_with(signing, origin, params, &nonce, ts_ms)
}

/// A push with a given nonce (for tests and test vectors).
pub fn sign_push_with(
    signing: &SigningKey,
    origin: &str,
    params: &PushParams,
    nonce: &[u8; PUSH_NONCE_LEN],
    ts_ms: u64,
) -> PushSendRequest {
    let hub_key = HubKey::from(signing.verifying_key());
    let message = push_sign_message(&PushSignInput {
        origin,
        ts: ts_ms,
        nonce,
        hub_key: &hub_key,
        provider: params.provider,
        environment: params.environment,
        priority: params.priority,
        ttl_secs: params.ttl_secs,
        device_token: &params.device_token,
        ciphertext: &params.ciphertext,
        collapse_id: params.collapse_id.as_deref(),
        topic: params.topic.as_deref(),
    });
    PushSendRequest {
        v: PUSH_VERSION,
        origin: origin.to_owned(),
        hub_key: hub_key.to_string(),
        ts: ts_ms,
        nonce: URL_SAFE_NO_PAD.encode(nonce),
        provider: params.provider,
        environment: params.environment,
        device_token: params.device_token.clone(),
        ciphertext: URL_SAFE_NO_PAD.encode(&params.ciphertext),
        collapse_id: params.collapse_id.clone(),
        priority: params.priority,
        ttl_secs: params.ttl_secs,
        topic: params.topic.clone(),
        sig: URL_SAFE_NO_PAD.encode(signing.sign(&message).to_bytes()),
    }
}

/// Why the relay refused a push. Each has a wire code ([`PushError::code`])
/// and an HTTP status ([`PushError::status`]), the same on both relays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PushError {
    /// The body is not a push request.
    #[error("malformed")]
    Malformed,
    /// `v` is not [`PUSH_VERSION`].
    #[error("unsupported_version")]
    UnsupportedVersion,
    /// Signed for another relay.
    #[error("wrong_origin")]
    WrongOrigin,
    /// The hub's clock is more than [`PUSH_MAX_SKEW_MS`] from the relay's.
    #[error("stale_timestamp")]
    StaleTimestamp,
    /// The key could not be read or is not usable.
    #[error("bad_key")]
    BadKey,
    /// `ttl_secs` is over [`MAX_TTL_SECS`].
    #[error("bad_ttl")]
    BadTtl,
    /// The device token is the wrong length or has characters its provider never uses.
    #[error("bad_token")]
    BadToken,
    /// The envelope is not unpadded base64url of 45 to 3072 bytes.
    #[error("bad_ciphertext")]
    BadCiphertext,
    /// The collapse id is empty, too long or has other characters than `A-Za-z0-9_.:-`.
    #[error("bad_collapse_id")]
    BadCollapseId,
    /// The topic is empty, too long or not a bundle id.
    #[error("bad_topic")]
    BadTopic,
    /// The signature does not check out against the key.
    #[error("bad_signature")]
    BadSignature,
}

impl PushError {
    /// The `error` code on the wire.
    pub fn code(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::UnsupportedVersion => "unsupported_version",
            Self::WrongOrigin => "wrong_origin",
            Self::StaleTimestamp => "stale_timestamp",
            Self::BadKey => "bad_key",
            Self::BadTtl => "bad_ttl",
            Self::BadToken => "bad_token",
            Self::BadCiphertext => "bad_ciphertext",
            Self::BadCollapseId => "bad_collapse_id",
            Self::BadTopic => "bad_topic",
            Self::BadSignature => "bad_signature",
        }
    }

    /// The HTTP status: 401 for the hub's proof, 400 for the rest.
    pub fn status(self) -> u16 {
        match self {
            Self::WrongOrigin | Self::StaleTimestamp | Self::BadKey | Self::BadSignature => 401,
            _ => 400,
        }
    }
}

/// Whether `token` can be an APNs device token: 64 to 256 hex digits. It
/// goes into the provider's URL path, so nothing else gets through.
pub fn is_apns_token(token: &str) -> bool {
    (64..=256).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Whether `token` can be an FCM registration token: `A-Za-z0-9_:.-`.
pub fn is_fcm_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'.' | b'-'))
}

/// Whether `id` is a collapse id: 1 to 64 of `A-Za-z0-9_.:-`.
pub fn is_collapse_id(id: &str) -> bool {
    (1..=MAX_COLLAPSE_ID).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

/// Whether `topic` is a bundle id (perhaps with a suffix such as `.voip`):
/// 1 to 255 of `A-Za-z0-9.-`.
pub fn is_topic(topic: &str) -> bool {
    (1..=MAX_TOPIC).contains(&topic.len())
        && topic
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

fn decode_fixed<const N: usize>(text: &str) -> Result<[u8; N], PushError> {
    let bytes = URL_SAFE_NO_PAD.decode(text).map_err(|_| PushError::Malformed)?;
    bytes.try_into().map_err(|_| PushError::Malformed)
}

/// A push whose signature checked out. Its `Debug` redacts the envelope.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedPush {
    /// The hub's key.
    pub hub_key: HubKey,
    /// The hub's id, which the device knows its hub by.
    pub hub_id: HubId,
    /// The envelope's raw bytes.
    pub ciphertext: Vec<u8>,
}

impl std::fmt::Debug for VerifiedPush {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedPush")
            .field("hub_key", &self.hub_key)
            .field("hub_id", &self.hub_id)
            .field("ciphertext", &REDACTED)
            .finish()
    }
}

impl PushSendRequest {
    /// Checks the request for the relay at `origin` (its own canonical
    /// origin) at `now_ms`: the cheap checks first, the signature last, in
    /// the order and with the codes of `cf/src/push.ts` `checkPush`.
    pub fn verify(&self, origin: &str, now_ms: u64) -> Result<VerifiedPush, PushError> {
        if self.v != PUSH_VERSION {
            return Err(PushError::UnsupportedVersion);
        }
        if !bool::from(self.origin.as_bytes().ct_eq(origin.as_bytes())) {
            return Err(PushError::WrongOrigin);
        }
        if now_ms.abs_diff(self.ts) > PUSH_MAX_SKEW_MS {
            return Err(PushError::StaleTimestamp);
        }
        let hub_key = HubKey::parse(&self.hub_key).map_err(|_| PushError::BadKey)?;
        let nonce: [u8; PUSH_NONCE_LEN] = decode_fixed(&self.nonce)?;
        let sig: [u8; 64] = decode_fixed(&self.sig)?;
        if self.ttl_secs > MAX_TTL_SECS {
            return Err(PushError::BadTtl);
        }
        let token = self.device_token.as_str();
        let token_ok = match self.provider {
            PushProvider::Apns => is_apns_token(token),
            PushProvider::Fcm => is_fcm_token(token),
        };
        if !(MIN_DEVICE_TOKEN..=MAX_DEVICE_TOKEN).contains(&token.len()) || !token_ok {
            return Err(PushError::BadToken);
        }
        // 3072 bytes are 4096 characters: bounded before decoding.
        if self.ciphertext.len() > 4096 {
            return Err(PushError::BadCiphertext);
        }
        let ciphertext = URL_SAFE_NO_PAD
            .decode(&self.ciphertext)
            .map_err(|_| PushError::BadCiphertext)?;
        if !(MIN_CIPHERTEXT..=MAX_CIPHERTEXT).contains(&ciphertext.len()) {
            return Err(PushError::BadCiphertext);
        }
        if let Some(id) = &self.collapse_id
            && !is_collapse_id(id)
        {
            return Err(PushError::BadCollapseId);
        }
        if let Some(topic) = &self.topic
            && !is_topic(topic)
        {
            return Err(PushError::BadTopic);
        }
        let message = push_sign_message(&PushSignInput {
            origin,
            ts: self.ts,
            nonce: &nonce,
            hub_key: &hub_key,
            provider: self.provider,
            environment: self.environment,
            priority: self.priority,
            ttl_secs: self.ttl_secs,
            device_token: token,
            ciphertext: &ciphertext,
            collapse_id: self.collapse_id.as_deref(),
            topic: self.topic.as_deref(),
        });
        hub_key
            .verifying_key()
            .verify_strict(&message, &Signature::from_bytes(&sig))
            .map_err(|_| PushError::BadSignature)?;
        Ok(VerifiedPush {
            hub_id: hub_key.hub_id(),
            hub_key,
            ciphertext,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGIN: &str = "https://pill.link";
    const NOW: u64 = 1_797_282_000_000;
    const APNS_TOKEN: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
    const FCM_TOKEN: &str = "fMEP0vJqS0:APA91bH-token_value.with:colons";

    fn signing(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn params() -> PushParams {
        PushParams {
            provider: PushProvider::Apns,
            environment: PushEnvironment::Production,
            priority: PushPriority::High,
            ttl_secs: 3600,
            device_token: APNS_TOKEN.into(),
            ciphertext: (0..80).collect(),
            collapse_id: None,
            topic: None,
        }
    }

    type Change = Box<dyn Fn(&mut PushSendRequest)>;

    fn change(f: impl Fn(&mut PushSendRequest) + 'static) -> Change {
        Box::new(f)
    }

    fn good() -> PushSendRequest {
        sign_push_with(&signing(1), ORIGIN, &params(), &[3; 16], NOW)
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn shared_vectors_match_byte_for_byte() {
        let file: serde_json::Value = serde_json::from_str(include_str!("push_vectors.json")).unwrap();
        let vectors = file["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 3);
        for v in vectors {
            let name = v["name"].as_str().unwrap();
            let seed: [u8; 32] = hex(v["seed_hex"].as_str().unwrap()).try_into().unwrap();
            let request: PushSendRequest = serde_json::from_value(v["request"].clone()).unwrap();
            let signing = SigningKey::from_bytes(&seed);
            let nonce: [u8; 16] = URL_SAFE_NO_PAD.decode(&request.nonce).unwrap().try_into().unwrap();
            let params = PushParams {
                provider: request.provider,
                environment: request.environment,
                priority: request.priority,
                ttl_secs: request.ttl_secs,
                device_token: request.device_token.clone(),
                ciphertext: URL_SAFE_NO_PAD.decode(&request.ciphertext).unwrap(),
                collapse_id: request.collapse_id.clone(),
                topic: request.topic.clone(),
            };
            // Signing the same push gives the same request, field for field
            // (Ed25519 is deterministic), and the same JSON.
            let made = sign_push_with(&signing, &request.origin, &params, &nonce, request.ts);
            assert_eq!(made, request, "{name}");
            assert_eq!(serde_json::to_value(&made).unwrap(), v["request"], "{name}");
            let hub_key = HubKey::parse(&request.hub_key).unwrap();
            let message = push_sign_message(&PushSignInput {
                origin: &request.origin,
                ts: request.ts,
                nonce: &nonce,
                hub_key: &hub_key,
                provider: request.provider,
                environment: request.environment,
                priority: request.priority,
                ttl_secs: request.ttl_secs,
                device_token: &request.device_token,
                ciphertext: &params.ciphertext,
                collapse_id: request.collapse_id.as_deref(),
                topic: request.topic.as_deref(),
            });
            assert_eq!(message, hex(v["message_hex"].as_str().unwrap()), "{name}");
            let verified = request.verify(&request.origin, request.ts).unwrap();
            assert_eq!(verified.hub_id.as_str(), v["hub_id"].as_str().unwrap(), "{name}");
            assert_eq!(verified.ciphertext, params.ciphertext);
        }
    }

    #[test]
    fn message_layout() {
        let key = HubKey::from(signing(1).verifying_key());
        let message = push_sign_message(&PushSignInput {
            origin: "ab",
            ts: 0x01_0203_0405,
            nonce: &[9; 16],
            hub_key: &key,
            provider: PushProvider::Fcm,
            environment: PushEnvironment::Sandbox,
            priority: PushPriority::Silent,
            ttl_secs: 0x0102_0304,
            device_token: "t",
            ciphertext: &[1],
            collapse_id: None,
            topic: None,
        });
        let mut at = PUSH_CONTEXT.len();
        assert_eq!(&message[..at], b"pill.link push v1\0");
        assert_eq!(&message[at..at + 4], &[0, 2, b'a', b'b']);
        at += 4;
        assert_eq!(&message[at..at + 8], &[0, 0, 0, 1, 2, 3, 4, 5]);
        at += 8 + 16 + 32;
        assert_eq!(&message[at..at + 7], &[0x02, 0x02, 0x03, 1, 2, 3, 4]);
        at += 7;
        assert_eq!(message.len(), at + 4 * 32);
        let empty = digest(b"");
        assert_eq!(&message[at + 64..at + 96], &empty);
        assert_eq!(&message[at + 96..], &empty);
    }

    #[test]
    fn a_good_push_verifies() {
        let verified = good().verify(ORIGIN, NOW).unwrap();
        assert_eq!(verified.hub_key, HubKey::from(signing(1).verifying_key()));
        assert_eq!(verified.hub_id, verified.hub_key.hub_id());
        let mut fcm = params();
        fcm.provider = PushProvider::Fcm;
        fcm.device_token = FCM_TOKEN.into();
        assert!(sign_push(&signing(2), ORIGIN, &fcm, NOW).verify(ORIGIN, NOW).is_ok());
    }

    #[test]
    fn each_check_has_its_code() {
        let g = good();
        let cases: Vec<(&str, Change, PushError)> = vec![
            ("version", change(|r| r.v = 2), PushError::UnsupportedVersion),
            (
                "origin",
                change(|r| r.origin = "https://evil.example".into()),
                PushError::WrongOrigin,
            ),
            ("key", change(|r| r.hub_key = "A".repeat(43)), PushError::BadKey),
            ("key length", change(|r| r.hub_key = "abc".into()), PushError::BadKey),
            ("nonce", change(|r| r.nonce = "AAAA".into()), PushError::Malformed),
            ("sig", change(|r| r.sig = "AAAA".into()), PushError::Malformed),
            ("ttl", change(|r| r.ttl_secs = MAX_TTL_SECS + 1), PushError::BadTtl),
            (
                "short token",
                change(|r| r.device_token = "ab".repeat(15)),
                PushError::BadToken,
            ),
            (
                "long token",
                change(|r| r.device_token = "ab".repeat(257)),
                PushError::BadToken,
            ),
            (
                "path in apns token",
                change(|r| r.device_token = format!("{}/../x", "a".repeat(64))),
                PushError::BadToken,
            ),
            (
                "query in apns token",
                change(|r| r.device_token = format!("{}?x=1", "a".repeat(64))),
                PushError::BadToken,
            ),
            (
                "non-hex apns token",
                change(|r| r.device_token = "g".repeat(64)),
                PushError::BadToken,
            ),
            (
                "short ciphertext",
                change(|r| r.ciphertext = URL_SAFE_NO_PAD.encode([0u8; 44])),
                PushError::BadCiphertext,
            ),
            (
                "long ciphertext",
                change(|r| r.ciphertext = URL_SAFE_NO_PAD.encode([0u8; 3073])),
                PushError::BadCiphertext,
            ),
            (
                "padded ciphertext",
                change(|r| r.ciphertext = format!("{}==", URL_SAFE_NO_PAD.encode([0u8; 46]))),
                PushError::BadCiphertext,
            ),
            (
                "standard base64",
                change(|r| r.ciphertext = "+".repeat(64)),
                PushError::BadCiphertext,
            ),
            (
                "collapse id",
                change(|r| r.collapse_id = Some("has space".into())),
                PushError::BadCollapseId,
            ),
            (
                "empty collapse id",
                change(|r| r.collapse_id = Some(String::new())),
                PushError::BadCollapseId,
            ),
            (
                "long collapse id",
                change(|r| r.collapse_id = Some("c".repeat(65))),
                PushError::BadCollapseId,
            ),
            (
                "topic",
                change(|r| r.topic = Some("dev/pill".into())),
                PushError::BadTopic,
            ),
            (
                "empty topic",
                change(|r| r.topic = Some(String::new())),
                PushError::BadTopic,
            ),
        ];
        for (name, change, want) in cases {
            let mut r = g.clone();
            change(&mut r);
            assert_eq!(r.verify(ORIGIN, NOW), Err(want), "{name}");
        }
        let mut fcm = params();
        fcm.provider = PushProvider::Fcm;
        fcm.device_token = FCM_TOKEN.into();
        let fcm = sign_push(&signing(1), ORIGIN, &fcm, NOW);
        for token in [
            format!("{FCM_TOKEN}/x"),
            format!("{FCM_TOKEN} x"),
            format!("{FCM_TOKEN}\"x"),
        ] {
            let mut r = fcm.clone();
            r.device_token = token.clone();
            assert_eq!(r.verify(ORIGIN, NOW), Err(PushError::BadToken), "{token}");
        }
    }

    #[test]
    fn the_clock_allows_30_seconds_either_way() {
        let r = good();
        assert!(r.verify(ORIGIN, NOW + PUSH_MAX_SKEW_MS).is_ok());
        assert!(r.verify(ORIGIN, NOW - PUSH_MAX_SKEW_MS).is_ok());
        assert_eq!(
            r.verify(ORIGIN, NOW + PUSH_MAX_SKEW_MS + 1),
            Err(PushError::StaleTimestamp)
        );
        assert_eq!(
            r.verify(ORIGIN, NOW - PUSH_MAX_SKEW_MS - 1),
            Err(PushError::StaleTimestamp)
        );
    }

    #[test]
    fn every_signed_field_is_covered() {
        let mut p = params();
        p.collapse_id = Some("c1".into());
        p.topic = Some("dev.pill.app".into());
        let g = sign_push_with(&signing(1), ORIGIN, &p, &[3; 16], NOW);
        assert!(g.verify(ORIGIN, NOW).is_ok());
        let other_key = HubKey::from(signing(2).verifying_key()).to_string();
        let changes: Vec<Change> = vec![
            change(|r| r.ts += 1),
            change(|r| r.nonce = URL_SAFE_NO_PAD.encode([4u8; 16])),
            change(|r| r.provider = PushProvider::Fcm),
            change(|r| r.environment = PushEnvironment::Sandbox),
            change(|r| r.priority = PushPriority::Normal),
            change(|r| r.priority = PushPriority::Silent),
            change(|r| r.ttl_secs += 1),
            change(|r| r.device_token = "b1".repeat(32)),
            change(|r| r.ciphertext = URL_SAFE_NO_PAD.encode((1..81).collect::<Vec<u8>>())),
            change(|r| r.collapse_id = Some("c2".into())),
            change(|r| r.collapse_id = None),
            change(|r| r.topic = Some("dev.pill.app.voip".into())),
            change(|r| r.topic = None),
            change(move |r| r.hub_key = other_key.clone()),
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut r = g.clone();
            change(&mut r);
            assert_eq!(r.verify(ORIGIN, NOW), Err(PushError::BadSignature), "change {i}");
        }
    }

    #[test]
    fn json_shape() {
        let g = good();
        let value = serde_json::to_value(&g).unwrap();
        assert_eq!(value["provider"], "apns");
        assert_eq!(value["environment"], "production");
        assert_eq!(value["priority"], "high");
        assert!(value.get("collapse_id").is_none() && value.get("topic").is_none());
        // Absent and null optionals read the same.
        let mut with_nulls = value.clone();
        with_nulls["collapse_id"] = serde_json::Value::Null;
        with_nulls["topic"] = serde_json::Value::Null;
        assert_eq!(serde_json::from_value::<PushSendRequest>(with_nulls).unwrap(), g);
        let mut extra = value.clone();
        extra["extra"] = 1.into();
        assert!(serde_json::from_value::<PushSendRequest>(extra).is_err());
        for (field, bad) in [
            ("provider", serde_json::json!("webpush")),
            ("priority", serde_json::json!("urgent")),
            ("environment", serde_json::json!("development")),
            ("ts", serde_json::json!(-1)),
            ("ttl_secs", serde_json::json!(4_294_967_296u64)),
            ("v", serde_json::json!(256)),
        ] {
            let mut copy = value.clone();
            copy[field] = bad;
            assert!(serde_json::from_value::<PushSendRequest>(copy).is_err(), "{field}");
        }
        let mut missing = value;
        missing.as_object_mut().unwrap().remove("sig");
        assert!(serde_json::from_value::<PushSendRequest>(missing).is_err());
    }

    #[test]
    fn responses_serialize_compactly() {
        assert_eq!(
            serde_json::to_string(&PushSendResponse::delivered()).unwrap(),
            r#"{"ok":true}"#
        );
        let dead = PushSendResponse {
            drop_token: true,
            ..PushSendResponse::refused("invalid_token")
        };
        assert_eq!(
            serde_json::to_string(&dead).unwrap(),
            r#"{"ok":false,"error":"invalid_token","drop_token":true}"#
        );
        let read: PushSendResponse =
            serde_json::from_str(r#"{"ok":false,"error":"provider_throttled","reason":"TooManyRequests","new":1}"#)
                .unwrap();
        assert_eq!(read.reason.as_deref(), Some("TooManyRequests"));
        assert!(!read.drop_token);
    }

    #[test]
    fn errors_have_their_codes_and_statuses() {
        assert_eq!(PushError::BadSignature.code(), "bad_signature");
        assert_eq!(PushError::BadSignature.status(), 401);
        assert_eq!(PushError::WrongOrigin.status(), 401);
        assert_eq!(PushError::StaleTimestamp.status(), 401);
        assert_eq!(PushError::BadKey.status(), 401);
        assert_eq!(PushError::BadToken.status(), 400);
        assert_eq!(PushError::Malformed.to_string(), "malformed");
    }

    #[test]
    fn debug_never_shows_the_token_or_the_envelope() {
        let p = params();
        let r = good();
        let v = r.verify(ORIGIN, NOW).unwrap();
        for shown in [format!("{p:?}"), format!("{r:?}"), format!("{r:#?}"), format!("{v:?}")] {
            assert!(shown.contains("<redacted>"), "{shown}");
            assert!(!shown.contains(APNS_TOKEN), "{shown}");
            assert!(!shown.contains("a1a1a1a1"), "{shown}");
            assert!(!shown.contains(&r.ciphertext), "{shown}");
            assert!(!shown.contains(&r.sig), "{shown}");
            // Bytes of the envelope as a list would show "0, 1, 2".
            assert!(!shown.contains("0, 1, 2"), "{shown}");
        }
    }

    #[test]
    fn token_and_id_alphabets() {
        assert!(is_apns_token(&"0aF".repeat(22)[..64]));
        assert!(!is_apns_token(&"a".repeat(63)));
        assert!(!is_apns_token(&"a".repeat(257)));
        assert!(is_fcm_token(FCM_TOKEN));
        assert!(!is_fcm_token(""));
        assert!(is_collapse_id("a.b:c-d_e"));
        assert!(!is_collapse_id("a/b"));
        assert!(is_topic("dev.pill.app.voip"));
        assert!(!is_topic("dev pill"));
    }
}
