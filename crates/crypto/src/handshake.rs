//! The two-message handshake. See the crate docs for the wire format.

use ed25519_dalek::{Signature, Signer};
use hkdf::Hkdf;
use pill_link_protocol::HubKey;
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::channel::Session;
use crate::identity::HubIdentity;
use crate::{CryptoError, HELLO_LEN, MAGIC, REPLY_LEN};

const HELLO: u8 = 1;
const REPLY: u8 = 2;
const TRANSCRIPT_CONTEXT: &[u8] = b"pill-link/v1/e2e-transcript";
const SIGNATURE_CONTEXT: &[u8] = b"pill-link/v1/e2e-signature";

pub(crate) struct Keys {
    pub c2h: Zeroizing<[u8; 32]>,
    pub h2c: Zeroizing<[u8; 32]>,
    pub sid: [u8; 16],
}

pub(crate) fn transcript(hub_key: &HubKey, client: &[u8; 32], hub: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(TRANSCRIPT_CONTEXT)
        .chain_update(hub_key.as_bytes())
        .chain_update(client)
        .chain_update(hub)
        .finalize()
        .into()
}

pub(crate) fn signed_message(th: &[u8; 32]) -> Vec<u8> {
    [SIGNATURE_CONTEXT, th.as_slice()].concat()
}

pub(crate) fn derive(th: &[u8; 32], secret: &StaticSecret, peer: &[u8; 32]) -> Result<Keys, CryptoError> {
    let shared = secret.diffie_hellman(&PublicKey::from(*peer));
    if !shared.was_contributory() {
        return Err(CryptoError::WeakKey);
    }
    let hk = Hkdf::<Sha256>::new(Some(th), shared.as_bytes());
    let mut keys = Keys {
        c2h: Zeroizing::new([0; 32]),
        h2c: Zeroizing::new([0; 32]),
        sid: [0; 16],
    };
    // 32 and 16 bytes are always within HKDF-SHA256's output limit.
    hk.expand(b"pill-link/v1 c2h", keys.c2h.as_mut()).expect("hkdf length");
    hk.expand(b"pill-link/v1 h2c", keys.h2c.as_mut()).expect("hkdf length");
    hk.expand(b"pill-link/v1 sid", &mut keys.sid).expect("hkdf length");
    Ok(keys)
}

/// The device's side of a handshake.
pub struct Initiator {
    secret: StaticSecret,
    public: [u8; 32],
    expected: HubKey,
}

impl Initiator {
    /// Starts a handshake with the hub whose key the device was given.
    pub fn new(expected: HubKey) -> Self {
        // The secret goes straight into a StaticSecret, which wipes it when
        // dropped; no plain copy of it is made.
        Self::with_secret(expected, StaticSecret::random_from_rng(OsRng))
    }

    /// Starts a handshake with a given ephemeral secret. Only for test
    /// vectors: a reused ephemeral secret gives up forward secrecy.
    #[doc(hidden)]
    pub fn from_secret(expected: HubKey, secret: [u8; 32]) -> Self {
        let secret = Zeroizing::new(secret);
        Self::with_secret(expected, StaticSecret::from(*secret))
    }

    fn with_secret(expected: HubKey, secret: StaticSecret) -> Self {
        let public = PublicKey::from(&secret).to_bytes();
        Self {
            secret,
            public,
            expected,
        }
    }

    /// The hello to send.
    pub fn hello(&self) -> Vec<u8> {
        let mut hello = Vec::with_capacity(HELLO_LEN);
        hello.extend_from_slice(MAGIC);
        hello.push(HELLO);
        hello.extend_from_slice(&self.public);
        hello
    }

    /// Checks the hub's reply and makes the session.
    pub fn finish(self, reply: &[u8]) -> Result<Session, CryptoError> {
        if reply.len() != REPLY_LEN || &reply[..4] != MAGIC || reply[4] != REPLY {
            return Err(CryptoError::Malformed);
        }
        let hub_public: [u8; 32] = reply[5..37].try_into().expect("length checked");
        let sig: [u8; 64] = reply[37..].try_into().expect("length checked");
        let th = transcript(&self.expected, &self.public, &hub_public);
        self.expected
            .verifying_key()
            .verify_strict(&signed_message(&th), &Signature::from_bytes(&sig))
            .map_err(|_| CryptoError::BadSignature)?;
        let keys = derive(&th, &self.secret, &hub_public)?;
        Ok(Session::new(&keys.c2h, &keys.h2c, keys.sid))
    }
}

/// The hub's side: reads a device's hello, answers the reply to send and
/// the session.
pub fn respond(identity: &HubIdentity, hello: &[u8]) -> Result<(Session, Vec<u8>), CryptoError> {
    respond_inner(identity, hello, StaticSecret::random_from_rng(OsRng))
}

/// [`respond`] with a given ephemeral secret. Only for test vectors.
#[doc(hidden)]
pub fn respond_with_secret(
    identity: &HubIdentity,
    hello: &[u8],
    secret: [u8; 32],
) -> Result<(Session, Vec<u8>), CryptoError> {
    let secret = Zeroizing::new(secret);
    respond_inner(identity, hello, StaticSecret::from(*secret))
}

fn respond_inner(
    identity: &HubIdentity,
    hello: &[u8],
    secret: StaticSecret,
) -> Result<(Session, Vec<u8>), CryptoError> {
    if hello.len() != HELLO_LEN || &hello[..4] != MAGIC || hello[4] != HELLO {
        return Err(CryptoError::Malformed);
    }
    let client_public: [u8; 32] = hello[5..].try_into().expect("length checked");
    let public = PublicKey::from(&secret).to_bytes();
    let th = transcript(&identity.hub_key(), &client_public, &public);
    let keys = derive(&th, &secret, &client_public)?;
    let sig = identity.signing_key().sign(&signed_message(&th));
    let mut reply = Vec::with_capacity(REPLY_LEN);
    reply.extend_from_slice(MAGIC);
    reply.push(REPLY);
    reply.extend_from_slice(&public);
    reply.extend_from_slice(&sig.to_bytes());
    // The hub sends with h2c and receives with c2h. `secret` and `keys`
    // wipe themselves when dropped here.
    Ok((Session::new(&keys.h2c, &keys.c2h, keys.sid), reply))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Event, KIND_FINAL};

    fn pair() -> (Session, Session) {
        let hub = HubIdentity::generate();
        let init = Initiator::new(hub.hub_key());
        let (hub_session, reply) = respond(&hub, &init.hello()).unwrap();
        let device_session = init.finish(&reply).unwrap();
        (device_session, hub_session)
    }

    #[test]
    fn both_sides_agree() {
        let (mut device, mut hub) = pair();
        assert_eq!(device.session_id(), hub.session_id());
        let sealed = device.seal(KIND_FINAL, b"hello hub").unwrap();
        assert_eq!(hub.open(&sealed).unwrap(), (KIND_FINAL, b"hello hub".to_vec()));
        let sealed = hub.seal(KIND_FINAL, b"hello device").unwrap();
        assert_eq!(device.open(&sealed).unwrap(), (KIND_FINAL, b"hello device".to_vec()));
    }

    #[test]
    fn wrong_hub_key_is_refused() {
        // The device was paired with `expected`, but `other` answers (a
        // relay connecting it elsewhere, or posing as the hub).
        let expected = HubIdentity::generate();
        let other = HubIdentity::generate();
        let init = Initiator::new(expected.hub_key());
        let (_, reply) = respond(&other, &init.hello()).unwrap();
        assert_eq!(init.finish(&reply).err(), Some(CryptoError::BadSignature));
    }

    #[test]
    fn relay_cannot_swap_the_ephemeral_key() {
        // A man in the middle replaces the hub's ephemeral key with its own
        // and keeps the hub's signature: the signature no longer covers
        // the transcript.
        let hub = HubIdentity::generate();
        let init = Initiator::new(hub.hub_key());
        let (_, mut reply) = respond(&hub, &init.hello()).unwrap();
        let mitm = StaticSecret::from([0x55; 32]);
        reply[5..37].copy_from_slice(PublicKey::from(&mitm).as_bytes());
        assert_eq!(init.finish(&reply).err(), Some(CryptoError::BadSignature));
    }

    #[test]
    fn relay_cannot_swap_the_devices_key() {
        // The relay forwards a hello carrying its own key instead of the
        // device's: the hub signs a transcript the device never saw.
        let hub = HubIdentity::generate();
        let init = Initiator::new(hub.hub_key());
        let mut hello = init.hello();
        let mitm = StaticSecret::from([0x66; 32]);
        hello[5..].copy_from_slice(PublicKey::from(&mitm).as_bytes());
        let (_, reply) = respond(&hub, &hello).unwrap();
        assert_eq!(init.finish(&reply).err(), Some(CryptoError::BadSignature));
    }

    #[test]
    fn tampered_reply_is_refused() {
        let hub = HubIdentity::generate();
        for i in 0..REPLY_LEN {
            let init = Initiator::new(hub.hub_key());
            let (_, mut reply) = respond(&hub, &init.hello()).unwrap();
            reply[i] ^= 0x01;
            assert!(init.finish(&reply).is_err(), "byte {i}");
        }
    }

    #[test]
    fn malformed_handshake_messages_are_refused() {
        let hub = HubIdentity::generate();
        assert_eq!(respond(&hub, b"").err(), Some(CryptoError::Malformed));
        let mut hello = Initiator::new(hub.hub_key()).hello();
        hello[4] = 9;
        assert_eq!(respond(&hub, &hello).err(), Some(CryptoError::Malformed));
        hello[4] = 1;
        hello[0] = b'X';
        assert_eq!(respond(&hub, &hello).err(), Some(CryptoError::Malformed));
        let init = Initiator::new(hub.hub_key());
        assert_eq!(init.finish(&[0; 10]).err(), Some(CryptoError::Malformed));
    }

    #[test]
    fn low_order_ephemeral_key_is_refused() {
        // The all-zero point gives an all-zero shared secret.
        let hub = HubIdentity::generate();
        let mut hello = Vec::from(&MAGIC[..]);
        hello.push(HELLO);
        hello.extend_from_slice(&[0; 32]);
        assert_eq!(respond(&hub, &hello).err(), Some(CryptoError::WeakKey));
    }

    #[test]
    fn every_stream_gets_fresh_keys() {
        let hub = HubIdentity::generate();
        let mut ids = std::collections::HashSet::new();
        let mut first_frames = std::collections::HashSet::new();
        for _ in 0..32 {
            let init = Initiator::new(hub.hub_key());
            let (_, reply) = respond(&hub, &init.hello()).unwrap();
            let mut session = init.finish(&reply).unwrap();
            assert!(ids.insert(session.session_id()));
            assert!(first_frames.insert(session.seal(KIND_FINAL, b"same").unwrap()));
        }
    }

    #[test]
    fn message_layer_round_trips_over_a_real_handshake() {
        let (device, hub) = pair();
        let (sealer, _) = device.split();
        let (_, opener) = hub.split();
        let mut sealer = crate::MessageSealer::new(sealer);
        let mut opener = crate::MessageOpener::new(opener, 1 << 20);
        let big = vec![7u8; 100_000];
        let mut got = None;
        for frame in sealer.seal_message(&big).unwrap() {
            if let Some(event) = opener.push(&frame).unwrap() {
                got = Some(event);
            }
        }
        assert_eq!(got, Some(Event::Message(big)));
    }
}
