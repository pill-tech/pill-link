//! The two-message handshake. See the crate docs for the wire format.

use ed25519_dalek::{Signature, Signer};
use hkdf::Hkdf;
use pill_link_protocol::HubKey;
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::channel::{Session, Suite, open_early, seal_early, with_stack_wiped};
use crate::early::{self, EARLY_KEY_ID_LEN, EarlyKey, EarlyKeys, MAX_EARLY, Moment};
use crate::identity::HubIdentity;
use crate::{
    CryptoError, HELLO_LEN, HELLO_V2_LEN, HELLO_V3_LEN, MAGIC, MAGIC_V2, MAGIC_V3, MAX_FRAGMENT_V2, MIN_FRAGMENT,
    REPLY_LEN, REPLY_V2_LEN, REPLY_V3_LEN, TAG_LEN,
};

const HELLO: u8 = 1;
const REPLY: u8 = 2;
const TRANSCRIPT_CONTEXT: &[u8] = b"pill-link/v1/e2e-transcript";
const SIGNATURE_CONTEXT: &[u8] = b"pill-link/v1/e2e-signature";
const TRANSCRIPT_CONTEXT_V2: &[u8] = b"pill-link/v2/e2e-transcript";
const SIGNATURE_CONTEXT_V2: &[u8] = b"pill-link/v2/e2e-signature";
const LABELS_V1: [&[u8]; 3] = [b"pill-link/v1 c2h", b"pill-link/v1 h2c", b"pill-link/v1 sid"];
pub(crate) const LABELS_V2: [&[u8]; 3] = [b"pill-link/v2 c2h", b"pill-link/v2 h2c", b"pill-link/v2 sid"];
const TRANSCRIPT_CONTEXT_V3: &[u8] = b"pill-link/v3/e2e-transcript";
const SIGNATURE_CONTEXT_V3: &[u8] = b"pill-link/v3/e2e-signature";
const EARLY_CONTEXT_V3: &[u8] = b"pill-link/v3/e2e-early";
const LABELS_V3: [&[u8]; 3] = [b"pill-link/v3 c2h", b"pill-link/v3 h2c", b"pill-link/v3 sid"];
const LABEL_EARLY_V3: &[u8] = b"pill-link/v3 early";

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

fn signed_message_v3(th: &[u8; 32]) -> Vec<u8> {
    [SIGNATURE_CONTEXT_V3, th.as_slice()].concat()
}

/// Version 3's transcript: the whole hello, its early data with it, and all
/// the hub chose, under the hub's signature.
pub(crate) fn transcript_v3(hub_key: &HubKey, hello: &[u8], hub: &[u8; 32], fragment: u32, taken: bool) -> [u8; 32] {
    Sha256::new()
        .chain_update(TRANSCRIPT_CONTEXT_V3)
        .chain_update(hub_key.as_bytes())
        // Hashed first: it is the one part whose length varies.
        .chain_update(Sha256::digest(hello))
        .chain_update(hub)
        .chain_update(fragment.to_be_bytes())
        .chain_update([u8::from(taken)])
        .finalize()
        .into()
}

pub(crate) fn agree(secret: &StaticSecret, peer: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let shared = secret.diffie_hellman(&PublicKey::from(*peer));
    if !shared.was_contributory() {
        return Err(CryptoError::WeakKey);
    }
    Ok(Zeroizing::new(shared.to_bytes()))
}

/// The key early data is sealed with: from the device's ephemeral key and
/// the hub's short-lived one, `to` (`es`), bound to the hub and to the hello
/// ahead of it (`head`). Used for one frame only, as `head` holds a fresh
/// ephemeral key.
pub(crate) fn early_key(hub_key: &HubKey, to: &[u8; 32], head: &[u8], es: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let salt: [u8; 32] = Sha256::new()
        .chain_update(EARLY_CONTEXT_V3)
        .chain_update(hub_key.as_bytes())
        .chain_update(to)
        .chain_update(head)
        .finalize()
        .into();
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(&salt), es)
        .expand(LABEL_EARLY_V3, key.as_mut())
        .expect("hkdf length");
    key
}

/// Version 3's session keys: from the ephemeral exchange (`ee`), and the early
/// one (`es`) too when the hub read what it sealed. They are as secret as `ee`
/// alone makes them, either way.
pub(crate) fn derive_v3(th: &[u8; 32], ee: &[u8; 32], es: Option<&[u8; 32]>) -> Keys {
    let mut ikm = Zeroizing::new([0; 64]);
    ikm[..32].copy_from_slice(ee);
    let len = match es {
        Some(es) => {
            ikm[32..].copy_from_slice(es);
            64
        }
        None => 32,
    };
    expand(&Hkdf::<Sha256>::new(Some(th), &ikm[..len]), LABELS_V3)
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
    let shared = agree(secret, peer)?;
    Ok(expand(&Hkdf::<Sha256>::new(Some(th), shared.as_ref()), labels))
}

fn expand(hk: &Hkdf<Sha256>, labels: [&[u8]; 3]) -> Keys {
    let mut keys = Keys {
        c2h: Zeroizing::new([0; 32]),
        h2c: Zeroizing::new([0; 32]),
        sid: [0; 16],
    };
    // 32 and 16 bytes are always within HKDF-SHA256's output limit.
    hk.expand(labels[0], keys.c2h.as_mut()).expect("hkdf length");
    hk.expand(labels[1], keys.h2c.as_mut()).expect("hkdf length");
    hk.expand(labels[2], &mut keys.sid).expect("hkdf length");
    keys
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
    /// Version 3's early data. None: an earlier version.
    early: Option<Box<Early>>,
}

struct Early {
    /// The whole hello, as sent.
    hello: Vec<u8>,
    /// The secret shared with the hub's short-lived key.
    es: Zeroizing<[u8; 32]>,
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

    /// Starts a version 3 handshake: version 2's, with `messages` said in the
    /// hello itself, sealed to `to`, a key this hub handed out on an earlier
    /// stream ([`EarlyKeys::current`]). `now_ms` is this device's clock (Unix
    /// time, in milliseconds).
    ///
    /// The hub reads them before it has answered, so they are weaker than
    /// what follows: whoever carries them can send them again (the hub reads
    /// them once), and until the hub wipes `to`, a day after it made it, they
    /// are only as secret as that key. Say nothing in them that must not happen
    /// twice. A hub may decline to read them ([`Session::early_taken`]), as
    /// when it no longer has the key: they are then to be sent again. One that
    /// knows no version 3 refuses the hello, as in [`Initiator::new_v2`].
    pub fn new_v3(
        expected: HubKey,
        max_fragment: usize,
        now_ms: u64,
        to: &EarlyKey,
        messages: &[&[u8]],
    ) -> Result<Self, CryptoError> {
        let init = Self::new_v2(expected, max_fragment);
        with_stack_wiped(|| init.with_early(now_ms, to, messages))
    }

    /// [`Initiator::new_v3`] with a given ephemeral secret. Only for tests.
    #[doc(hidden)]
    pub fn from_secret_v3(
        expected: HubKey,
        secret: [u8; 32],
        max_fragment: usize,
        now_ms: u64,
        to: &EarlyKey,
        messages: &[&[u8]],
    ) -> Result<Self, CryptoError> {
        let init = Self::from_secret_v2(expected, secret, max_fragment);
        with_stack_wiped(|| init.with_early(now_ms, to, messages))
    }

    fn with_early(mut self, now_ms: u64, to: &EarlyKey, messages: &[&[u8]]) -> Result<Self, CryptoError> {
        let packed = early::pack(messages)?;
        let offer = self.offer.unwrap_or(MIN_FRAGMENT as u32);
        let mut hello = Vec::with_capacity(HELLO_V3_LEN + packed.len() + TAG_LEN);
        hello.extend_from_slice(MAGIC_V3);
        hello.push(HELLO);
        hello.extend_from_slice(&self.public);
        hello.extend_from_slice(&offer.to_be_bytes());
        hello.extend_from_slice(&now_ms.to_be_bytes());
        hello.extend_from_slice(&to.id);
        let es = agree(&self.secret, &to.key)?;
        let key = early_key(&self.expected, &to.key, &hello, &es);
        let sealed = seal_early(&key, &hello, &packed)?;
        hello.extend_from_slice(&sealed);
        self.early = Some(Box::new(Early { hello, es }));
        Ok(self)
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
            early: None,
        }
    }

    /// The hello to send.
    pub fn hello(&self) -> Vec<u8> {
        if let Some(early) = &self.early {
            return early.hello.clone();
        }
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

    fn finish_any(mut self, reply: &[u8]) -> Result<Session, CryptoError> {
        // To a version 3 hello, version 3 alone is an answer.
        if let Some(early) = self.early.take() {
            return self.finish_v3(reply, &early);
        }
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

impl Initiator {
    fn finish_v3(self, reply: &[u8], early: &Early) -> Result<Session, CryptoError> {
        if reply.len() != REPLY_V3_LEN || &reply[..4] != MAGIC_V3 || reply[4] != REPLY {
            return Err(CryptoError::Malformed);
        }
        let hub_public: [u8; 32] = reply[5..37].try_into().expect("length checked");
        let fragment = u32::from_be_bytes(reply[37..41].try_into().expect("length checked"));
        let taken = match reply[41] {
            0 => false,
            1 => true,
            _ => return Err(CryptoError::Malformed),
        };
        let sig: [u8; 64] = reply[42..].try_into().expect("length checked");
        let th = transcript_v3(&self.expected, &early.hello, &hub_public, fragment, taken);
        self.expected
            .verifying_key()
            .verify_strict(&signed_message_v3(&th), &Signature::from_bytes(&sig))
            .map_err(|_| CryptoError::BadSignature)?;
        if (fragment as usize) < MIN_FRAGMENT || self.offer.is_none_or(|offer| fragment > offer) {
            return Err(CryptoError::Malformed);
        }
        let ee = agree(&self.secret, &hub_public)?;
        let keys = derive_v3(&th, &ee, taken.then_some(&*early.es));
        let suite = Suite::V2 {
            fragment: fragment as usize,
        };
        Ok(Session::with_suite(suite, &keys.c2h, &keys.h2c, keys.sid).with_early_taken(taken))
    }
}

/// What a hub makes of a hello.
pub struct Responded {
    /// The session.
    pub session: Session,
    /// The reply to send.
    pub reply: Vec<u8>,
    /// What the device said in its hello, in order; empty when it said
    /// nothing there, or was not heard. Weaker than what the session carries:
    /// see [`Initiator::new_v3`].
    pub early: Vec<Vec<u8>>,
}

/// [`respond_limited`], also reading what a version 3 hello says early, when
/// it was sealed to one of `keys` and they let it be read: once, and near the
/// time it was made. What is not read costs nothing else: the handshake is
/// done all the same, and the device is told to say it again.
pub fn respond_early(
    identity: &HubIdentity,
    hello: &[u8],
    max_fragment: usize,
    keys: &EarlyKeys,
) -> Result<Responded, CryptoError> {
    with_stack_wiped(|| {
        let secret = StaticSecret::random_from_rng(OsRng);
        respond_any(identity, hello, secret, max_fragment, Some((keys, Moment::now())))
    })
}

/// [`respond_early`] with a given ephemeral secret, at `now_ms`. Only for
/// tests.
#[doc(hidden)]
pub fn respond_early_with_secret(
    identity: &HubIdentity,
    hello: &[u8],
    secret: [u8; 32],
    max_fragment: usize,
    keys: &EarlyKeys,
    now_ms: u64,
) -> Result<Responded, CryptoError> {
    let secret = Zeroizing::new(secret);
    with_stack_wiped(|| {
        let secret = StaticSecret::from(*secret);
        respond_any(identity, hello, secret, max_fragment, Some((keys, Moment::at(now_ms))))
    })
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
/// What a version 3 hello says early is not read ([`respond_early`]), and the
/// device is told so.
pub fn respond_limited(
    identity: &HubIdentity,
    hello: &[u8],
    max_fragment: usize,
) -> Result<(Session, Vec<u8>), CryptoError> {
    with_stack_wiped(|| {
        respond_any(
            identity,
            hello,
            StaticSecret::random_from_rng(OsRng),
            max_fragment,
            None,
        )
    })
    .map(|done| (done.session, done.reply))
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
    with_stack_wiped(|| respond_any(identity, hello, StaticSecret::from(*secret), max_fragment, None))
        .map(|done| (done.session, done.reply))
}

fn respond_any(
    identity: &HubIdentity,
    hello: &[u8],
    secret: StaticSecret,
    max_fragment: usize,
    keys: Option<(&EarlyKeys, Moment)>,
) -> Result<Responded, CryptoError> {
    if hello.starts_with(MAGIC_V3) {
        return respond_v3(identity, hello, secret, max_fragment, keys);
    }
    let (session, reply) = if hello.len() == HELLO_V2_LEN && &hello[..4] == MAGIC_V2 {
        respond_v2(identity, hello, secret, max_fragment)?
    } else {
        respond_inner(identity, hello, secret)?
    };
    Ok(Responded {
        session,
        reply,
        early: Vec::new(),
    })
}

/// The fragment agreed with a device that offers `offer`.
fn agreed_fragment(offer: u32, max_fragment: usize) -> Result<u32, CryptoError> {
    let offer = offer as usize;
    if offer < MIN_FRAGMENT {
        return Err(CryptoError::Malformed);
    }
    Ok(offer.min(max_fragment.max(MIN_FRAGMENT)).min(MAX_FRAGMENT_V2) as u32)
}

fn respond_v3(
    identity: &HubIdentity,
    hello: &[u8],
    secret: StaticSecret,
    max_fragment: usize,
    keys: Option<(&EarlyKeys, Moment)>,
) -> Result<Responded, CryptoError> {
    let Some((head, sealed)) = hello.split_at_checked(HELLO_V3_LEN) else {
        return Err(CryptoError::Malformed);
    };
    if head[4] != HELLO || sealed.len() <= TAG_LEN || sealed.len() > MAX_EARLY {
        return Err(CryptoError::Malformed);
    }
    let client_public: [u8; 32] = head[5..37].try_into().expect("length checked");
    let offer = u32::from_be_bytes(head[37..41].try_into().expect("length checked"));
    let ts = u64::from_be_bytes(head[41..49].try_into().expect("length checked"));
    let (_, id) = head.split_at(HELLO_V3_LEN - EARLY_KEY_ID_LEN);
    let fragment = agreed_fragment(offer, max_fragment)?;
    let hub_key = identity.hub_key();
    let mut said = Vec::new();
    // Kept only when what it sealed was read: the device mixes it in then, and
    // only then. A key that is gone is no reason to refuse the device.
    let mut es = None;
    if let Some((keys, now)) = keys
        && let Some(agreed) = keys.agree(id, &client_public, now)
    {
        let (agreed, to) = agreed?;
        // Opened before it is remembered: only someone the hub gave its key to
        // can have it remember anything.
        let packed = open_early(&early_key(&hub_key, &to, head, &agreed), head, sealed)?;
        let mut messages = early::unpack(&packed)?;
        if keys.admit(&client_public, ts, now) {
            said = messages;
            es = Some(agreed);
        } else {
            messages.iter_mut().for_each(Zeroize::zeroize);
        }
    }
    let taken = es.is_some();
    let public = PublicKey::from(&secret).to_bytes();
    let ee = agree(&secret, &client_public)?;
    let th = transcript_v3(&hub_key, hello, &public, fragment, taken);
    let keys = derive_v3(&th, &ee, es.as_deref());
    let sig = identity.signing_key().sign(&signed_message_v3(&th));
    let mut reply = Vec::with_capacity(REPLY_V3_LEN);
    reply.extend_from_slice(MAGIC_V3);
    reply.push(REPLY);
    reply.extend_from_slice(&public);
    reply.extend_from_slice(&fragment.to_be_bytes());
    reply.push(u8::from(taken));
    reply.extend_from_slice(&sig.to_bytes());
    let suite = Suite::V2 {
        fragment: fragment as usize,
    };
    Ok(Responded {
        session: Session::with_suite(suite, &keys.h2c, &keys.c2h, keys.sid).with_early_taken(taken),
        reply,
        early: said,
    })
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
    let offer = u32::from_be_bytes(hello[37..41].try_into().expect("length checked"));
    let fragment = agreed_fragment(offer, max_fragment)?;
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
        // The other pointer is version 3's, whose shared secret is behind it too.
        assert!(size_of::<Initiator>() <= 2 * size_of::<usize>() + public_parts);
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

    const NOW: u64 = 1_800_000_000_000;
    const HOUR: u64 = 60 * 60 * 1000;

    /// Keys made at [`NOW`].
    fn keys() -> EarlyKeys {
        EarlyKeys::from_secret([1; 8], [0x44; 32], NOW)
    }

    fn early_init(hub: &HubIdentity, keys: &EarlyKeys) -> Initiator {
        let to = keys.current();
        Initiator::new_v3(hub.hub_key(), crate::MAX_FRAGMENT_V2, NOW, &to, &[b"hello", b"open"]).unwrap()
    }

    /// The hub's answer at `now`.
    fn answer(hub: &HubIdentity, hello: &[u8], keys: &EarlyKeys, now: u64) -> Result<Responded, CryptoError> {
        let mut secret = [0; 32];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut secret);
        respond_early_with_secret(hub, hello, secret, crate::MAX_FRAGMENT_V2, keys, now)
    }

    fn talks(device: &mut Session, hub: &mut Session) {
        assert_eq!(device.session_id(), hub.session_id());
        assert_eq!(device.suite(), hub.suite());
        let sealed = device.seal(KIND_FINAL, b"up").unwrap();
        assert_eq!(hub.open(&sealed).unwrap(), (KIND_FINAL, b"up".to_vec()));
        let sealed = hub.seal(KIND_FINAL, b"down").unwrap();
        assert_eq!(device.open(&sealed).unwrap(), (KIND_FINAL, b"down".to_vec()));
    }

    #[test]
    fn v3_says_its_messages_in_the_hello() {
        // By the real clock, as a hub and a device do.
        let hub = HubIdentity::generate();
        let keys = EarlyKeys::new();
        let now = pill_link_protocol::unix_ms();
        let init = Initiator::new_v3(hub.hub_key(), 1 << 20, now, &keys.current(), &[b"hello", b"open"]).unwrap();
        let hello = init.hello();
        assert!(!hello.windows(5).any(|w| w == b"hello"));
        let mut done = respond_early(&hub, &hello, 64 * 1024, &keys).unwrap();
        assert_eq!(done.early, [b"hello".to_vec(), b"open".to_vec()]);
        let mut device = init.finish(&done.reply).unwrap();
        assert!(device.early_taken() && done.session.early_taken());
        assert_eq!(device.suite(), Suite::V2 { fragment: 64 * 1024 });
        talks(&mut device, &mut done.session);
    }

    #[test]
    fn a_key_the_hub_does_not_have_costs_the_early_data_alone() {
        let hub = HubIdentity::generate();
        // Another process of the same hub (one before it, or beside it); a key
        // past its time; a hub that reads nothing early, as on `/e2e`.
        let elsewhere = keys();
        let stale = keys();
        let other = EarlyKeys::from_secret([2; 8], [0x55; 32], NOW);
        for (keys, now) in [(Some(&other), NOW), (Some(&stale), NOW + 24 * HOUR), (None, NOW)] {
            let init = early_init(&hub, &elsewhere);
            let mut done = match keys {
                Some(keys) => answer(&hub, &init.hello(), keys, now).unwrap(),
                None => {
                    let (session, reply) = respond_limited(&hub, &init.hello(), 1 << 20).unwrap();
                    Responded {
                        session,
                        reply,
                        early: Vec::new(),
                    }
                }
            };
            assert!(done.early.is_empty());
            let mut device = init.finish(&done.reply).unwrap();
            assert!(!device.early_taken() && !done.session.early_taken());
            talks(&mut device, &mut done.session);
        }
    }

    #[test]
    fn a_hello_sealed_before_a_turn_is_read_after_it_and_not_after_two() {
        let hub = HubIdentity::generate();
        let keys = keys();
        let (one, two) = (early_init(&hub, &keys), early_init(&hub, &keys));
        keys.turn_early();
        assert_eq!(answer(&hub, &one.hello(), &keys, NOW).unwrap().early.len(), 2);
        keys.turn_early();
        let mut done = answer(&hub, &two.hello(), &keys, NOW).unwrap();
        assert!(done.early.is_empty());
        talks(&mut two.finish(&done.reply).unwrap(), &mut done.session);
    }

    #[test]
    fn a_session_outlives_the_key_its_early_data_was_sealed_to() {
        let hub = HubIdentity::generate();
        let keys = keys();
        let init = early_init(&hub, &keys);
        let mut done = answer(&hub, &init.hello(), &keys, NOW).unwrap();
        let mut device = init.finish(&done.reply).unwrap();
        assert!(device.early_taken());
        for _ in 0..3 {
            keys.turn_early();
            talks(&mut device, &mut done.session);
        }
        drop(keys);
        talks(&mut device, &mut done.session);
    }

    #[test]
    fn a_device_whose_clock_is_off_is_answered_and_not_read() {
        let hub = HubIdentity::generate();
        let keys = keys();
        for now in [NOW + crate::EARLY_WINDOW_MS + 1, NOW + HOUR] {
            let init = early_init(&hub, &keys);
            let mut done = answer(&hub, &init.hello(), &keys, now).unwrap();
            assert!(done.early.is_empty());
            let mut device = init.finish(&done.reply).unwrap();
            assert!(!device.early_taken());
            talks(&mut device, &mut done.session);
        }
    }

    #[test]
    fn a_replayed_v3_hello_is_read_once() {
        let hub = HubIdentity::generate();
        let keys = keys();
        let hello = early_init(&hub, &keys).hello();
        assert_eq!(answer(&hub, &hello, &keys, NOW).unwrap().early.len(), 2);
        for _ in 0..3 {
            let again = answer(&hub, &hello, &keys, NOW + 1).unwrap();
            assert!(again.early.is_empty());
            assert!(!again.session.early_taken());
            // The key it was sealed to having become the one before changes nothing.
            keys.turn_early();
        }
    }

    #[test]
    fn a_v3_hello_changed_anywhere_is_never_read_nor_taken_for_the_devices() {
        let hub = HubIdentity::generate();
        let keys = keys();
        let init = early_init(&hub, &keys);
        let hello = init.hello();
        let id = HELLO_V3_LEN - EARLY_KEY_ID_LEN..HELLO_V3_LEN;
        for i in 0..hello.len() {
            let mut changed = hello.clone();
            changed[i] ^= 0x01;
            let init = Initiator {
                secret: init.secret.clone(),
                public: init.public,
                expected: init.expected,
                offer: init.offer,
                early: Some(Box::new(Early {
                    hello: hello.clone(),
                    es: init.early.as_ref().unwrap().es.clone(),
                })),
            };
            match answer(&hub, &changed, &keys, NOW) {
                // It names a key the hub does not have, so nobody can tell but the device.
                Ok(done) => {
                    assert!(id.contains(&i), "byte {i}");
                    assert!(done.early.is_empty());
                    assert_eq!(init.finish(&done.reply).err(), Some(CryptoError::BadSignature));
                }
                Err(_) => assert!(!id.contains(&i), "byte {i}"),
            }
        }
        for len in 0..hello.len() {
            assert!(answer(&hub, &hello[..len], &keys, NOW).is_err(), "{len}");
        }
        // And the hub remembers none of them.
        assert_eq!(answer(&hub, &hello, &keys, NOW).unwrap().early.len(), 2);
    }

    #[test]
    fn a_v3_reply_changed_anywhere_is_refused() {
        // Byte 41 says whether the early data was read: a relay that could
        // change it could have it lost, or said twice.
        let hub = HubIdentity::generate();
        let keys = keys();
        for i in 0..REPLY_V3_LEN {
            let init = early_init(&hub, &keys);
            let mut reply = answer(&hub, &init.hello(), &keys, NOW).unwrap().reply;
            reply[i] ^= 0x01;
            assert!(init.finish(&reply).is_err(), "byte {i}");
        }
    }

    #[test]
    fn only_the_hub_reads_a_v3_hello_or_answers_it() {
        let hub = HubIdentity::generate();
        let other = HubIdentity::generate();
        // Another key under the same id opens nothing.
        let init = early_init(&hub, &keys());
        let wrong = EarlyKeys::from_secret([1; 8], [0x55; 32], NOW);
        assert_eq!(
            answer(&hub, &init.hello(), &wrong, NOW).err(),
            Some(CryptoError::Decrypt)
        );
        // Nor another hub, had it the very same key.
        assert_eq!(
            answer(&other, &init.hello(), &keys(), NOW).err(),
            Some(CryptoError::Decrypt)
        );
        // Nor does its answer pass for the hub's.
        let keys = keys();
        let reply = answer(&other, &early_init(&other, &keys).hello(), &keys, NOW)
            .unwrap()
            .reply;
        assert_eq!(init.finish(&reply).err(), Some(CryptoError::BadSignature));
    }

    #[test]
    fn v3_takes_no_earlier_version_for_an_answer() {
        // A relay that turns the hello into an earlier one gets an answer the
        // device does not take: it would not know its early data was lost.
        let hub = HubIdentity::generate();
        let keys = keys();
        let init = early_init(&hub, &keys);
        let mut as_v2 = init.hello()[..HELLO_V2_LEN].to_vec();
        as_v2[..4].copy_from_slice(MAGIC_V2);
        let (_, reply) = respond_limited(&hub, &as_v2, MIN_FRAGMENT).unwrap();
        assert_eq!(init.finish(&reply).err(), Some(CryptoError::Malformed));
        let init = early_init(&hub, &keys);
        let mut as_v1 = init.hello()[..HELLO_LEN].to_vec();
        as_v1[..4].copy_from_slice(MAGIC);
        let (_, reply) = respond(&hub, &as_v1).unwrap();
        assert_eq!(init.finish(&reply).err(), Some(CryptoError::Malformed));
    }

    #[test]
    fn earlier_versions_are_answered_as_ever_by_a_hub_that_reads_early_data() {
        let hub = HubIdentity::generate();
        let keys = keys();
        for init in [
            Initiator::new(hub.hub_key()),
            Initiator::new_v2(hub.hub_key(), crate::MAX_FRAGMENT_V2),
        ] {
            let mut done = answer(&hub, &init.hello(), &keys, NOW).unwrap();
            assert!(done.early.is_empty() && !done.session.early_taken());
            talks(&mut init.finish(&done.reply).unwrap(), &mut done.session);
        }
    }

    #[test]
    fn a_hub_without_v3_refuses_its_hello() {
        let hub = HubIdentity::generate();
        let hello = early_init(&hub, &keys()).hello();
        assert_eq!(
            respond_inner(&hub, &hello, StaticSecret::random_from_rng(OsRng)).err(),
            Some(CryptoError::Malformed)
        );
        assert_ne!(hello.len(), HELLO_V2_LEN);
    }

    #[test]
    fn low_order_keys_are_refused_on_both_sides() {
        let hub = HubIdentity::generate();
        let keys = keys();
        let mut hello = early_init(&hub, &keys).hello();
        hello[5..37].fill(0);
        for keys in [&keys, &EarlyKeys::new()] {
            assert_eq!(answer(&hub, &hello, keys, NOW).err(), Some(CryptoError::WeakKey));
        }
        let to = EarlyKey {
            key: [0; 32],
            ..keys.current()
        };
        assert_eq!(
            Initiator::new_v3(hub.hub_key(), MIN_FRAGMENT, NOW, &to, &[b"x"]).err(),
            Some(CryptoError::WeakKey)
        );
    }

    #[test]
    fn a_thief_of_the_hubs_long_term_key_reads_none_of_a_recording() {
        // Not what was said early, nor what followed, whether it was read or
        // not: each takes a secret that was only ever in memory.
        let hub = HubIdentity::from_secret_bytes(&[9; 32]);
        for taken in [true, false] {
            let keys = keys();
            let to = keys.current();
            let init = Initiator::from_secret_v3(hub.hub_key(), [7; 32], MIN_FRAGMENT, NOW, &to, &[b"x"]).unwrap();
            let hello = init.hello();
            let now = if taken { NOW } else { NOW + HOUR };
            let done = respond_early_with_secret(&hub, &hello, [8; 32], MIN_FRAGMENT, &keys, now).unwrap();
            let mut device = init.finish(&done.reply).unwrap();
            assert_eq!(device.early_taken(), taken);
            let client: [u8; 32] = hello[5..37].try_into().unwrap();
            let e_h: [u8; 32] = done.reply[5..37].try_into().unwrap();
            let stolen = StaticSecret::from(hub.signing_key().to_scalar_bytes());
            let guesses = [client, e_h, to.key].map(|public| agree(&stolen, &public).unwrap());
            let (head, early) = hello.split_at(HELLO_V3_LEN);
            let th = transcript_v3(&hub.hub_key(), &hello, &e_h, MIN_FRAGMENT as u32, taken);
            let sealed = device.seal(KIND_FINAL, b"later").unwrap();
            for ee in &guesses {
                assert!(open_early(&early_key(&hub.hub_key(), &to.key, head, ee), head, early).is_err());
                for es in guesses.iter().map(|es| Some(&**es)).chain([None]) {
                    let keys = derive_v3(&th, ee, es);
                    let suite = Suite::V2 { fragment: MIN_FRAGMENT };
                    assert!(
                        Session::with_suite(suite, &keys.h2c, &keys.c2h, keys.sid)
                            .open(&sealed)
                            .is_err()
                    );
                }
            }
        }
    }

    #[test]
    fn a_thief_of_an_early_key_reads_early_data_and_nothing_after() {
        let hub = HubIdentity::generate();
        let keys = keys();
        let to = keys.current();
        let init = Initiator::from_secret_v3(hub.hub_key(), [7; 32], MIN_FRAGMENT, NOW, &to, &[b"x"]).unwrap();
        let hello = init.hello();
        let done = respond_early_with_secret(&hub, &hello, [8; 32], MIN_FRAGMENT, &keys, NOW).unwrap();
        let mut device = init.finish(&done.reply).unwrap();
        let stolen = StaticSecret::from([0x44; 32]);
        let (head, early) = hello.split_at(HELLO_V3_LEN);
        let es = agree(&stolen, head[5..37].try_into().unwrap()).unwrap();
        assert!(open_early(&early_key(&hub.hub_key(), &to.key, head, &es), head, early).is_ok());
        let e_h: [u8; 32] = done.reply[5..37].try_into().unwrap();
        let th = transcript_v3(&hub.hub_key(), &hello, &e_h, MIN_FRAGMENT as u32, true);
        let sealed = device.seal(KIND_FINAL, b"later").unwrap();
        for ee in [&es, &agree(&stolen, &e_h).unwrap()] {
            let keys = derive_v3(&th, ee, Some(&es));
            let suite = Suite::V2 { fragment: MIN_FRAGMENT };
            assert!(
                Session::with_suite(suite, &keys.h2c, &keys.c2h, keys.sid)
                    .open(&sealed)
                    .is_err()
            );
        }
    }

    #[test]
    fn too_much_early_data_is_not_sent() {
        let hub = HubIdentity::generate();
        let to = keys().current();
        let make = |len: usize| Initiator::new_v3(hub.hub_key(), MIN_FRAGMENT, NOW, &to, &[&vec![1; len]]);
        let most = MAX_EARLY - TAG_LEN - 4;
        assert_eq!(make(most).unwrap().hello().len(), HELLO_V3_LEN + MAX_EARLY);
        assert_eq!(make(most + 1).err(), Some(CryptoError::TooLarge));
        assert!(Initiator::new_v3(hub.hub_key(), MIN_FRAGMENT, NOW, &to, &[]).is_err());
    }
}
