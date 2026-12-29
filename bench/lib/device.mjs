// A benchmark device: one end-to-end stream to the bench hub (../hub/src/main.rs, which says the messages), over the
// WebSocket every browser has, through a relay or straight.

import { Initiator, KIND_CLOSE, KIND_FINAL, KIND_MORE } from "./plk2.mjs";

const PING = 1;
const DOWNLOAD = 2;
const UPLOAD = 3;
const UPLOAD_DATA = 4;
const DOWNLOAD_DATA = 0x12;
const UPLOAD_ACK = 0x14;
const DATA_HEAD = 5;
/** The header both relays read a caller's address from here, so each device counts as a device (../README.md). */
export const IP_HEADER = "x-bench-ip";
const DIAL_MOST = 30_000;

/** The `n`th address of the benchmarking range (RFC 2544), one per device. */
export function benchIp(n) {
  return `198.${18 + ((n >> 16) & 1)}.${(n >> 8) & 255}.${n & 255}`;
}
let addresses = 0;
export const nextIp = () => benchIp(++addresses);

/** What the pill client keeps on its way up unanswered (pill/client/sync/src/pace.ts), by the fragment agreed. */
export function uploadWindow(fragment) {
  if (fragment >= 512 * 1024) return 6 * 1024 * 1024;
  return fragment > 16 * 1024 ? 3 * 1024 * 1024 : 768 * 1024;
}

export class Device {
  /**
   * Dials `url` and proves the hub: `timing.wsOpenMs` (dial to the 101) and `timing.handshakeMs` (hello to reply,
   * verified). `ip` stands for the caller's address.
   */
  static open({ url, hubKey, ip = nextIp() }) {
    return new Promise((resolve, reject) => {
      const init = new Initiator(hubKey);
      const t0 = performance.now();
      const ws = new WebSocket(url, { headers: { [IP_HEADER]: ip } });
      ws.binaryType = "arraybuffer";
      let opened = 0;
      const fail = (why) => {
        clearTimeout(timer);
        ws.close();
        reject(new Error(`${why} (${url})`));
      };
      const timer = setTimeout(() => fail("the dial was not answered in time"), DIAL_MOST);
      ws.onopen = () => {
        opened = performance.now();
        ws.send(init.hello);
      };
      ws.onclose = (e) => fail(`closed before the handshake was done: ${e.code} ${e.reason}`);
      ws.onmessage = (e) => {
        try {
          const session = init.finish(Buffer.from(e.data));
          clearTimeout(timer);
          resolve(new Device(ws, session, t0, { wsOpenMs: opened - t0, handshakeMs: performance.now() - opened }));
        } catch (err) {
          fail(err.message);
        }
      };
    });
  }

  constructor(ws, session, dialledAt, timing) {
    this.ws = ws;
    this.fragment = session.fragment;
    this.sealer = session.sealer;
    this.opener = session.opener;
    this.dialledAt = dialledAt;
    this.timing = timing;
    this.parts = [];
    this.nextId = 0;
    /** What waits for the hub, by id: pings `(at)`, downloads and uploads `(message, at)`. */
    this.pings = new Map();
    this.transfers = new Map();
    this.failed = null;
    this.closing = false;
    ws.onmessage = (e) => this.heard(Buffer.from(e.data));
    ws.onclose = (e) => {
      if (!this.closing) this.fail(new Error(`the relay closed a device: ${e.code} ${e.reason}`));
    };
  }

  fail(error) {
    this.failed ??= error;
    for (const w of [...this.pings.values(), ...this.transfers.values()]) w.reject(this.failed);
    this.pings.clear();
    this.transfers.clear();
  }

  heard(sealed) {
    let frame;
    try {
      frame = this.opener.open(sealed);
    } catch (e) {
      this.fail(e);
      this.close();
      return;
    }
    const at = performance.now();
    if (frame.kind === KIND_MORE) {
      // A download's bytes count as they come; only its first fragment has the head.
      this.parts.push(frame.data);
      return;
    }
    if (frame.kind === KIND_CLOSE) {
      this.fail(new Error("the hub closed the stream"));
      return;
    }
    const message = this.parts.length ? Buffer.concat([...this.parts, frame.data]) : frame.data;
    this.parts = [];
    const id = message.readUInt32BE(1);
    if (message[0] === PING) {
      const w = this.pings.get(id);
      this.pings.delete(id);
      w?.resolve(at);
    } else if (message[0] === DOWNLOAD_DATA || message[0] === UPLOAD_ACK) this.transfers.get(id)?.heard(message, at);
    else this.fail(new Error(`the hub sent a message of kind ${message[0]}`));
  }

  send(message) {
    if (this.failed) throw this.failed;
    for (let at = 0; ; at += this.fragment) {
      const last = at + this.fragment >= message.length;
      this.ws.send(this.sealer.seal(last ? KIND_FINAL : KIND_MORE, message.subarray(at, at + this.fragment)));
      if (last) return;
    }
  }

  /** One ping of `size` bytes: its round trip in ms. */
  async ping(size = 256) {
    const message = Buffer.alloc(size);
    const id = ++this.nextId >>> 0;
    message[0] = PING;
    message.writeUInt32BE(id, 1);
    const back = new Promise((resolve, reject) => this.pings.set(id, { resolve, reject }));
    const t0 = performance.now();
    this.send(message);
    return (await back) - t0;
  }

  /**
   * `total` bytes from the hub in messages of `size`: ms from asking to the first and to the last byte. `onFirst` is
   * told when the first comes.
   */
  download(total, size, onFirst) {
    const id = ++this.nextId >>> 0;
    const ask = Buffer.alloc(17);
    ask[0] = DOWNLOAD;
    ask.writeUInt32BE(id, 1);
    ask.writeBigUInt64BE(BigInt(total), 5);
    ask.writeUInt32BE(size, 13);
    return new Promise((resolve, reject) => {
      const t0 = performance.now();
      let got = 0;
      let first = 0;
      let firstBytes = 0;
      const heard = (message, at) => {
        got += message.length - DATA_HEAD;
        if (!first) {
          first = at;
          firstBytes = got;
          onFirst?.();
        }
        if (got < total) return;
        this.transfers.delete(id);
        resolve({ bytes: got, ms: at - t0, firstMs: first - t0, sustainedBytes: got - firstBytes, sustainedMs: at - first });
      };
      this.transfers.set(id, { heard, reject });
      this.send(ask);
    });
  }

  /**
   * `total` bytes to the hub in messages of `size`, at most `window` unanswered: ms from the first message to the
   * hub's word that it has them all, and, by the hub's own clock, from its first message to its last.
   */
  upload(total, size, window = uploadWindow(this.fragment), onFirst) {
    const id = ++this.nextId >>> 0;
    const begin = Buffer.alloc(13);
    begin[0] = UPLOAD;
    begin.writeUInt32BE(id, 1);
    begin.writeBigUInt64BE(BigInt(total), 5);
    const data = Buffer.alloc(size, 0xa5);
    data[0] = UPLOAD_DATA;
    data.writeUInt32BE(id, 1);
    return new Promise((resolve, reject) => {
      const t0 = performance.now();
      let sent = 0;
      let acked = 0;
      let first = 0;
      let firstBytes = 0;
      const more = () => {
        while (sent < total && (sent === acked || sent + size - acked <= window)) {
          const n = Math.min(size - DATA_HEAD, total - sent);
          this.send(data.subarray(0, DATA_HEAD + n));
          sent += n;
        }
      };
      const heard = (message, at) => {
        acked = Number(message.readBigUInt64BE(5));
        if (!first) {
          first = at;
          firstBytes = acked;
          onFirst?.();
        }
        if (acked >= total) {
          this.transfers.delete(id);
          resolve({ bytes: acked, ms: at - t0, firstMs: first - t0, sustainedBytes: acked - firstBytes, sustainedMs: Number(message.readBigUInt64BE(13)) / 1000 });
        } else more();
      };
      this.transfers.set(id, { heard, reject });
      this.send(begin);
      more();
    });
  }

  close() {
    if (this.closing) return;
    this.closing = true;
    try {
      this.ws.send(this.sealer.seal(KIND_CLOSE, Buffer.alloc(0)));
    } catch {
      // gone already
    }
    this.ws.close(1000);
  }
}
