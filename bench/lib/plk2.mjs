// The device's end of a pill.link end-to-end stream, version 2 (`PLK2`, docs/protocol.md), on node:crypto.
//
// web/src/tunnel.ts speaks version 1 only, and Pill's own client is another repository's. Synchronous on purpose: the
// device costs the measurement as little as it can. test/plk2.test.mjs holds it to web/test/vectors-v2.json.

import { createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync, verify } from "node:crypto";

const MAGIC = Buffer.from("PLK2");
const TAG = 16;
const REPLY_LEN = 105;
export const KIND_FINAL = 0;
export const KIND_MORE = 1;
export const KIND_CLOSE = 2;
/** The most a device offers per frame. */
export const MAX_FRAGMENT = 512 * 1024;

const X25519_PRIVATE = Buffer.from("302e020100300506032b656e04220420", "hex");
const X25519_PUBLIC = Buffer.from("302a300506032b656e032100", "hex");
const ED25519_PUBLIC = Buffer.from("302a300506032b6570032100", "hex");

const publicKey = (prefix, raw) => createPublicKey({ key: Buffer.concat([prefix, raw]), format: "der", type: "spki" });

function u32(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
}

/** One direction's nonce: a counter from 0, never sent. */
class Counter {
  iv = Buffer.alloc(12);
  n = 0n;
  next() {
    this.iv.writeBigUInt64BE(this.n++, 4);
    return this.iv;
  }
}

export class Sealer {
  counter = new Counter();
  constructor(key) {
    this.key = key;
  }
  seal(kind, data) {
    const c = createCipheriv("aes-256-gcm", this.key, this.counter.next());
    c.setAAD(MAGIC);
    return Buffer.concat([c.update(Uint8Array.of(kind)), c.update(data), c.final(), c.getAuthTag()]);
  }
}

export class Opener {
  counter = new Counter();
  constructor(key) {
    this.key = key;
  }
  /** `{ kind, data }`; throws on a frame that was changed, dropped, repeated or reordered. */
  open(sealed) {
    const d = createDecipheriv("aes-256-gcm", this.key, this.counter.next(), { authTagLength: TAG });
    d.setAAD(MAGIC);
    d.setAuthTag(sealed.subarray(sealed.length - TAG));
    const plain = d.update(sealed.subarray(0, sealed.length - TAG));
    d.final();
    return { kind: plain[0], data: plain.subarray(1) };
  }
}

export class Initiator {
  /** `secret`: a given X25519 secret, for the test vectors alone. */
  constructor(hubKey, { maxFragment = MAX_FRAGMENT, secret = null } = {}) {
    this.hubKey = Buffer.from(hubKey, "base64url");
    if (this.hubKey.length !== 32) throw new Error("a hub key is 32 bytes of base64url");
    this.offer = maxFragment;
    this.secret = secret
      ? createPrivateKey({ key: Buffer.concat([X25519_PRIVATE, secret]), format: "der", type: "pkcs8" })
      : generateKeyPairSync("x25519").privateKey;
    const pub = createPublicKey(this.secret).export({ format: "der", type: "spki" }).subarray(-32);
    this.hello = Buffer.concat([MAGIC, Uint8Array.of(1), pub, u32(maxFragment)]);
  }

  /** The session, once the hub's signature over the whole handshake holds. */
  finish(reply) {
    if (reply.length !== REPLY_LEN || !reply.subarray(0, 4).equals(MAGIC) || reply[4] !== 2) throw new Error("not a PLK2 reply");
    const ephemeral = reply.subarray(5, 37);
    const fragment = reply.readUInt32BE(37);
    const th = createHash("sha256").update("pill-link/v2/e2e-transcript").update(this.hubKey).update(this.hello).update(ephemeral).update(u32(fragment)).digest();
    const signed = Buffer.concat([Buffer.from("pill-link/v2/e2e-signature"), th]);
    if (!verify(null, signed, publicKey(ED25519_PUBLIC, this.hubKey), reply.subarray(41))) throw new Error("the hub did not prove its key");
    if (fragment > this.offer) throw new Error("the hub agreed more than was offered");
    const dh = diffieHellman({ privateKey: this.secret, publicKey: publicKey(X25519_PUBLIC, ephemeral) });
    const key = (label, length) => Buffer.from(hkdfSync("sha256", dh, th, `pill-link/v2 ${label}`, length));
    return { fragment, sealer: new Sealer(key("c2h", 32)), opener: new Opener(key("h2c", 32)), sessionId: key("sid", 16) };
  }
}
