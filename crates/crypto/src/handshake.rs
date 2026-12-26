//! The two-message handshake. See the crate docs for the wire format.

use ed25519_dalek::{Signature, Signer};
use hkdf::Hkdf;
use pill_link_protocol::HubKey;
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::channel::{Session, Suite, with_stack_wiped};
use crate::identity::HubIdentity;
use crate::{
    CryptoError, HELLO_LEN, HELLO_V2_LEN, MAGIC, MAGIC_V2, MAX_FRAGMENT_V2, MIN_FRAGMENT, REPLY_LEN, REPLY_V2_LEN,
};

const HELLO: u8 = 1;
const REPLY: u8 = 2;
const TRANSCRIPT_CONTEXT: &[u8] = b"pill-link/v1/e2e-transcript";
const SIGNATURE_CONTEXT: &[u8] = b"pill-link/v1/e2e-signature";
const TRANSCRIPT_CONTEXT_V2: &[u8] = b"pill-link/v2/e2e-transcript";
const SIGNATURE_CONTEXT_V2: &[u8] = b"pill-link/v2/e2e-signature";
const LABELS_V1: [&[u8]; 3] = [b"pill-link/v1 c2h", b"pill-link/v1 h2c", b"pill-link/v1 sid"];
pub(crate) const LABELS_V2: [&[u8]; 3] = [b"pill-link/v2 c2h", b"pill-link/v2 h2c", b"pill-link/v2 sid"];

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

/// Version 2's transcript: the whole hello (the device's offer with it) and
/// the hub's choice of fragment, under the hub's signature.
pub(crate) fn transcript_v2(hub_key: &HubKey, hello: &[u8], hub: &[u8; 32], fragment: u32) -> [u8; 32] {
    Sha256::new()
        .chain_update(TRANSCRIPT_CONTEXT_V2)
        .chain_update(hub_key.as_bytes())
        .chain_update(hello)
        .chain_update(hub)
        .chain_update(fragment.to_be_bytes())
        .finalize()
        .into()
}

pub(crate) fn signed_message(th: &[u8; 32]) -> Vec<u8> {
    [SIGNATURE_CONTEXT, th.as_slice()].concat()
}

fn signed_message_v2(th: &[u8; 32]) -> Vec<u8> {
    [SIGNATURE_CONTEXT_V2, th.as_slice()].concat()
}

pub(crate) fn derive(th: &[u8; 32], secret: &StaticSecret, peer: &[u8; 32]) -> Result<Keys, CryptoError> {
    derive_with(th, secret, peer, LABELS_V1)
}

pub(crate) fn derive_with(
    th: &[u8; 32],
    secret: &StaticSecret,
    peer: &[u8; 32],
    labels: [&[u8]; 3],
) -> Result<Keys, CryptoError> {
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
    hk.expand(labels[0], keys.c2h.as_mut()).expect("hkdf length");
    hk.expand(labels[1], keys.h2c.as_mut()).expect("hkdf length");
    hk.expand(labels[2], &mut keys.sid).expect("hkdf length");
    Ok(keys)
}

/// The device's side of a handshake.
pub struct Initiator {
    /// Boxed, so moving this does not leave copies of it on the stack.
    secret: Box<StaticSecret>,
    public: [u8; 32],
    expected: HubKey,
    /// Version 2's offer: the most plaintext per frame this side takes.
    /// None: version 1.
    offer: Option<u32>,
}

impl Initiator {
    /// Starts a handshake with the hub whose key the device was given.
    pub fn new(expected: HubKey) -> Self {
        // The secret goes straight into a StaticSecret, which wipes it when
        // dropped; the copies that making and using it leave on the stack are
        // wiped here.
        with_stack_wiped(|| Self::with_secret(expected, StaticSecret::random_from_rng(OsRng)))
    }

    /// Starts a version 2 handshake, offering fragments of up to
    /// `max_fragment` bytes (clamped to [`MIN_FRAGMENT`]..=
    /// [`MAX_FRAGMENT_V2`]). A hub that knows only version 1 refuses it:
    /// try again with [`Initiator::new`].
    pub fn new_v2(expected: HubKey, max_fragment: usize) -> Self {
        let mut init = Self::new(expected);
        init.offer = Some(max_fragment.clamp(MIN_FRAGMENT, MAX_FRAGMENT_V2) as u32);
        init
    }

    /// [`Initiator::new_v2`] with a given ephemeral secret. Only for tests.
    #[doc(hidden)]
    pub fn from_secret_v2(expected: HubKey, secret: [u8; 32], max_fragment: usize) -> Self {
        let mut init = Self::from_secret(expected, secret);
        init.offer = Some(max_fragment.clamp(MIN_FRAGMENT, MAX_FRAGMENT_V2) as u32);
        init
    }

    /// Starts a handshake with a given ephemeral secret. Only for test
    /// vectors: a reused ephemeral secret gives up forward secrecy.
    #[doc(hidden)]
    pub fn from_secret(expected: HubKey, secret: [u8; 32]) -> Self {
        let secret = Zeroizing::new(secret);
        with_stack_wiped(|| Self::with_secret(expected, StaticSecret::from(*secret)))
    }

    fn with_secret(expected: HubKey, secret: StaticSecret) -> Self {
        let public = PublicKey::from(&secret).to_bytes();
        Self {
            secret: Box::new(secret),
            public,
            expected,
            offer: None,
        }
    }

    /// The hello to send.
    pub fn hello(&self) -> Vec<u8> {
        let Some(offer) = self.offer else {
            let mut hello = Vec::with_capacity(HELLO_LEN);
            hello.extend_from_slice(MAGIC);
            hello.push(HELLO);
            hello.extend_from_slice(&self.public);
            return hello;
        };
        let mut hello = Vec::with_capacity(HELLO_V2_LEN);
        hello.extend_from_slice(MAGIC_V2);
        hello.push(HELLO);
        hello.extend_from_slice(&self.public);
        hello.extend_from_slice(&offer.to_be_bytes());
        hello
    }

    /// Checks the hub's reply and makes the session. To a version 2 hello a
    /// hub answers version 2, or version 1 (signed as version 1: the same
    /// as a version 1 handshake).
    pub fn finish(self, reply: &[u8]) -> Result<Session, CryptoError> {
        with_stack_wiped(|| self.finish_any(reply))
    }

    fn finish_any(self, reply: &[u8]) -> Result<Session, CryptoError> {
        let v1_reply = reply.len() == REPLY_LEN && &reply[..4] == MAGIC;
        if let Some(offer) = self.offer
            && !v1_reply
        {
            return self.finish_v2(reply, offer);
        }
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

    fn finish_v2(self, reply: &[u8], offer: u32) -> Result<Session, CryptoError> {
        if reply.len() != REPLY_V2_LEN || &reply[..4] != MAGIC_V2 || reply[4] != REPLY {
            return Err(CryptoError::Malformed);
        }
        let hub_public: [u8; 32] = reply[5..37].try_into().expect("length checked");
        let fragment = u32::from_be_bytes(reply[37..41].try_into().expect("length checked"));
        let sig: [u8; 64] = reply[41..].try_into().expect("length checked");
        let th = transcript_v2(&self.expected, &self.hello(), &hub_public, fragment);
        self.expected
            .verifying_key()
            .verify_strict(&signed_message_v2(&th), &Signature::from_bytes(&sig))
            .map_err(|_| CryptoError::BadSignature)?;
        // Signed, so the hub's own: one past what was offered is a hub bug,
        // refused all the same.
        if (fragment as usize) < MIN_FRAGMENT || fragment > offer {
            return Err(CryptoError::Malformed);
        }
        let keys = derive_with(&th, &self.secret, &hub_public, LABELS_V2)?;
        let suite = Suite::V2 {
            fragment: fragment as usize,
        };
        Ok(Session::with_suite(suite, &keys.c2h, &keys.h2c, keys.sid))
    }
}

/// The hub's side: reads a device's hello, answers the reply to send and
/// the session. A version 2 hello gets [`MIN_FRAGMENT`] fragments: what
/// any way to a device carries (see [`respond_limited`]).
pub fn respond(identity: &HubIdentity, hello: &[u8]) -> Result<(Session, Vec<u8>), CryptoError> {
    respond_limited(identity, hello, MIN_FRAGMENT)
}

/// [`respond`], answering a version 2 hello with fragments of at most
/// `max_fragment` bytes: what the way to the device carries (a relay's
/// `max_frame` less a frame's kind and tag), never below [`MIN_FRAGMENT`].
pub fn respond_limited(
    identity: &HubIdentity,
    hello: &[u8],
    max_fragment: usize,
) -> Result<(Session, Vec<u8>), CryptoError> {
    with_stack_wiped(|| respond_any(identity, hello, StaticSecret::random_from_rng(OsRng), max_fragment))
}

/// [`respond_limited`] with a given ephemeral secret. Only for tests.
#[doc(hidden)]
pub fn respond_limited_with_secret(
    identity: &HubIdentity,
    hello: &[u8],
    secret: [u8; 32],
    max_fragment: usize,
) -> Result<(Session, Vec<u8>), CryptoError> {
    let secret = Zeroizing::new(secret);
    with_stack_wiped(|| respond_any(identity, hello, StaticSecret::from(*secret), max_fragment))
}

fn respond_any(
    identity: &HubIdentity,
    hello: &[u8],
    secret: StaticSecret,
    max_fragment: usize,
) -> Result<(Session, Vec<u8>), CryptoError> {
    if hello.len() == HELLO_V2_LEN && &hello[..4] == MAGIC_V2 {
        respond_v2(identity, hello, secret, max_fragment)
    } else {
        respond_inner(identity, hello, secret)
    }
}

fn respond_v2(
    identity: &HubIdentity,
    hello: &[u8],
    secret: StaticSecret,
    max_fragment: usize,
) -> Result<(Session, Vec<u8>), CryptoError> {
    if hello[4] != HELLO {
        return Err(CryptoError::Malformed);
    }
    let client_public: [u8; 32] = hello[5..37].try_into().expect("length checked");
    let offer = u32::from_be_bytes(hello[37..41].try_into().expect("length checked")) as usize;
    if offer < MIN_FRAGMENT {
        return Err(CryptoError::Malformed);
    }
    let fragment = offer.min(max_fragment.max(MIN_FRAGMENT)).min(MAX_FRAGMENT_V2) as u32;
    let public = PublicKey::from(&secret).to_bytes();
    let th = transcript_v2(&identity.hub_key(), hello, &public, fragment);
    let keys = derive_with(&th, &secret, &client_public, LABELS_V2)?;
    let sig = identity.signing_key().sign(&signed_message_v2(&th));
    let mut reply = Vec::with_capacity(REPLY_V2_LEN);
    reply.extend_from_slice(MAGIC_V2);
    reply.push(REPLY);
    reply.extend_from_slice(&public);
    reply.extend_from_slice(&fragment.to_be_bytes());
    reply.extend_from_slice(&sig.to_bytes());
    let suite = Suite::V2 {
        fragment: fragment as usize,
    };
    Ok((Session::with_suite(suite, &keys.h2c, &keys.c2h, keys.sid), reply))
}

/// [`respond`] with a given ephemeral secret. Only for test vectors.
#[doc(hidden)]
pub fn respond_with_secret(
    identity: &HubIdentity,
    hello: &[u8],
    secret: [u8; 32],
) -> Result<(Session, Vec<u8>), CryptoError> {
    let secret = Zeroizing::new(secret);
    with_stack_wiped(|| respond_inner(identity, hello, StaticSecret::from(*secret)))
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
    use crate::{Event, KIND_FINAL, KIND_MORE};

    fn pair() -> (Session, Session) {
        let hub = HubIdentity::generate();
        let init = Initiator::new(hub.hub_key());
        let (hub_session, reply) = respond(&hub, &init.hello()).unwrap();
        let device_session = init.finish(&reply).unwrap();
        (device_session, hub_session)
    }

    /// A device's secret is held behind a pointer: held inline, every move of
    /// an [`Initiator`] would leave a copy on the stack.
    #[test]
    fn an_initiator_moves_without_its_secret() {
        let public_parts = size_of::<[u8; 32]>() + size_of::<HubKey>() + size_of::<Option<u32>>();
        assert!(size_of::<Initiator>() <= size_of::<usize>() + public_parts);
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

    fn pair_v2(offer: usize, hub_limit: usize) -> (Session, Session) {
        let hub = HubIdentity::generate();
        let init = Initiator::new_v2(hub.hub_key(), offer);
        let (hub_session, reply) = respond_limited(&hub, &init.hello(), hub_limit).unwrap();
        let device_session = init.finish(&reply).unwrap();
        (device_session, hub_session)
    }

    #[test]
    fn v2_agrees_aes_and_the_smaller_fragment() {
        for (offer, limit, agreed) in [
            (crate::MAX_FRAGMENT_V2, crate::MAX_FRAGMENT_V2, crate::MAX_FRAGMENT_V2),
            (crate::MAX_FRAGMENT_V2, 64 * 1024, 64 * 1024),
            (64 * 1024, crate::MAX_FRAGMENT_V2, 64 * 1024),
            (crate::MAX_FRAGMENT_V2, 1000, MIN_FRAGMENT),
            (1 << 30, 1 << 30, crate::MAX_FRAGMENT_V2),
        ] {
            let (mut device, mut hub) = pair_v2(offer, limit);
            assert_eq!(device.suite(), Suite::V2 { fragment: agreed });
            assert_eq!(hub.suite(), Suite::V2 { fragment: agreed });
            assert_eq!(device.session_id(), hub.session_id());
            let big = vec![9u8; agreed];
            let sealed = device.seal(KIND_FINAL, &big).unwrap();
            assert_eq!(sealed.len(), crate::sealed_len(agreed));
            assert_eq!(hub.open(&sealed).unwrap(), (KIND_FINAL, big.clone()));
            assert_eq!(
                device.seal(KIND_FINAL, &vec![0; agreed + 1]),
                Err(CryptoError::TooLarge)
            );
            let sealed = hub.seal(KIND_MORE, b"back").unwrap();
            assert_eq!(device.open(&sealed).unwrap(), (KIND_MORE, b"back".to_vec()));
        }
    }

    #[test]
    fn v2_frames_are_aes_256_gcm() {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        let hub = HubIdentity::generate();
        let init = Initiator::from_secret_v2(hub.hub_key(), [7; 32], crate::MAX_FRAGMENT_V2);
        let hello = init.hello();
        let (mut hub_session, reply) =
            respond_limited_with_secret(&hub, &hello, [8; 32], crate::MAX_FRAGMENT_V2).unwrap();
        let mut device = init.finish(&reply).unwrap();
        // The device's key, derived here as the spec says.
        let e_h: [u8; 32] = reply[5..37].try_into().unwrap();
        let th = transcript_v2(&hub.hub_key(), &hello, &e_h, crate::MAX_FRAGMENT_V2 as u32);
        let keys = derive_with(&th, &StaticSecret::from([7; 32]), &e_h, LABELS_V2).unwrap();
        let sealed = device.seal(KIND_FINAL, b"hello hub").unwrap();
        let cipher = aes_gcm::Aes256Gcm::new((&*keys.c2h).into());
        let nonce = [0u8; 12];
        let plain = cipher
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: &sealed,
                    aad: MAGIC_V2,
                },
            )
            .unwrap();
        assert_eq!(plain, [&[KIND_FINAL][..], b"hello hub"].concat());
        assert_eq!(hub_session.open(&sealed).unwrap(), (KIND_FINAL, b"hello hub".to_vec()));
    }

    #[test]
    fn v2_and_v1_sessions_never_open_each_other() {
        let hub = HubIdentity::generate();
        let init = Initiator::from_secret_v2(hub.hub_key(), [3; 32], MIN_FRAGMENT);
        let (mut v2_hub, reply) = respond_limited_with_secret(&hub, &init.hello(), [4; 32], MIN_FRAGMENT).unwrap();
        let mut v2_device = init.finish(&reply).unwrap();
        let v1 = Initiator::from_secret(hub.hub_key(), [3; 32]);
        let (mut v1_hub, reply) = respond_with_secret(&hub, &v1.hello(), [4; 32]).unwrap();
        let mut v1_device = v1.finish(&reply).unwrap();
        assert_ne!(v1_device.session_id(), v2_device.session_id());
        let sealed = v2_device.seal(KIND_FINAL, b"x").unwrap();
        assert!(v1_hub.open(&sealed).is_err());
        let sealed = v1_device.seal(KIND_FINAL, b"x").unwrap();
        assert!(v2_hub.open(&sealed).is_err());
    }

    #[test]
    fn a_v1_hub_refuses_a_v2_hello() {
        // A hub built before version 2 checks the hello as version 1 only.
        let hub = HubIdentity::generate();
        let hello = Initiator::new_v2(hub.hub_key(), crate::MAX_FRAGMENT_V2).hello();
        assert_eq!(hello.len(), HELLO_V2_LEN);
        assert_eq!(
            respond_inner(&hub, &hello, StaticSecret::random_from_rng(OsRng)).err(),
            Some(CryptoError::Malformed)
        );
        // And a v2 hub still answers v1 as before.
        let v1 = Initiator::new(hub.hub_key());
        let (_, reply) = respond_limited(&hub, &v1.hello(), crate::MAX_FRAGMENT_V2).unwrap();
        assert_eq!(reply.len(), REPLY_LEN);
        assert_eq!(v1.finish(&reply).unwrap().suite(), Suite::V1);
    }

    #[test]
    fn a_relay_cannot_change_the_offer_or_the_choice() {
        let hub = HubIdentity::generate();
        // The relay lowers (or raises) what the device offered: the hub signs a hello the device never sent.
        let init = Initiator::new_v2(hub.hub_key(), crate::MAX_FRAGMENT_V2);
        let mut hello = init.hello();
        hello[40] ^= 0x01;
        let (_, reply) = respond_limited(&hub, &hello, crate::MAX_FRAGMENT_V2).unwrap();
        assert_eq!(init.finish(&reply).err(), Some(CryptoError::BadSignature));
        // Or the hub's choice on the way back; or any other byte.
        for i in 0..REPLY_V2_LEN {
            let init = Initiator::new_v2(hub.hub_key(), crate::MAX_FRAGMENT_V2);
            let (_, mut reply) = respond_limited(&hub, &init.hello(), crate::MAX_FRAGMENT_V2).unwrap();
            reply[i] ^= 0x01;
            assert!(init.finish(&reply).is_err(), "byte {i}");
        }
        // A v2 reply to a v1 hello is malformed.
        let v1 = Initiator::new(hub.hub_key());
        let (_, v2_reply) = respond_limited(
            &hub,
            &Initiator::new_v2(hub.hub_key(), MIN_FRAGMENT).hello(),
            MIN_FRAGMENT,
        )
        .unwrap();
        assert_eq!(v1.finish(&v2_reply).err(), Some(CryptoError::Malformed));
    }

    #[test]
    fn a_hub_may_answer_a_v2_hello_with_v1() {
        // Signed for version 1 over the same ephemeral key: a version 1 handshake.
        let hub = HubIdentity::generate();
        let init = Initiator::new_v2(hub.hub_key(), crate::MAX_FRAGMENT_V2);
        // The hub reads the hello's key as version 1 does (the first 37 bytes, as PLK1).
        let mut as_v1 = init.hello()[..HELLO_LEN].to_vec();
        as_v1[..4].copy_from_slice(MAGIC);
        let (mut hub_session, reply) = respond_inner(&hub, &as_v1, StaticSecret::random_from_rng(OsRng)).unwrap();
        let mut device = init.finish(&reply).unwrap();
        assert_eq!(device.suite(), Suite::V1);
        let sealed = device.seal(KIND_FINAL, b"v1").unwrap();
        assert_eq!(hub_session.open(&sealed).unwrap(), (KIND_FINAL, b"v1".to_vec()));
        // A relay cannot make one up: a v1 reply signed by another key is still refused.
        let other = HubIdentity::generate();
        let init = Initiator::new_v2(hub.hub_key(), crate::MAX_FRAGMENT_V2);
        let (_, reply) = respond(&other, &Initiator::new(hub.hub_key()).hello()).unwrap();
        assert_eq!(init.finish(&reply).err(), Some(CryptoError::BadSignature));
    }

    #[test]
    fn v2_hellos_offering_too_little_are_malformed() {
        let hub = HubIdentity::generate();
        let mut hello = Initiator::new_v2(hub.hub_key(), MIN_FRAGMENT).hello();
        hello[37..41].copy_from_slice(&((MIN_FRAGMENT - 1) as u32).to_be_bytes());
        assert_eq!(
            respond_limited(&hub, &hello, crate::MAX_FRAGMENT_V2).err(),
            Some(CryptoError::Malformed)
        );
    }

    #[test]
    fn v2_messages_split_at_the_agreed_fragment() {
        let (device, hub) = pair_v2(crate::MAX_FRAGMENT_V2, crate::MAX_FRAGMENT_V2);
        let (sealer, _) = device.split();
        let (_, opener) = hub.split();
        let mut sealer = crate::MessageSealer::new(sealer);
        let mut opener = crate::MessageOpener::new(opener, 4 << 20);
        let big: Vec<u8> = (0..(3 * crate::MAX_FRAGMENT_V2 + 5)).map(|i| i as u8).collect();
        let frames = sealer.seal_message(&big).unwrap();
        assert_eq!(frames.len(), 4);
        let mut got = None;
        for frame in frames {
            if let Some(event) = opener.push(&frame).unwrap() {
                got = Some(event);
            }
        }
        assert_eq!(got, Some(Event::Message(big)));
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
