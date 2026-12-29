// Binary frames on a hub's connection, byte for byte as crates/protocol/src/frame.rs:
//
//   kind (u8) || stream (u32, big-endian) || body
//
// | kind | name   | stream | body                                        |
// | 1    | Open   | != 0   | window (u32)                                |
// | 2    | Data   | != 0   | opaque payload (end-to-end ciphertext)      |
// | 3    | Close  | != 0   | code (u16) || UTF-8 reason (<= 123 bytes)   |
// | 4    | Window | != 0   | credit (u32, > 0)                           |
// | 5    | Ping   | 0      | nonce (u64)                                 |
// | 6    | Pong   | 0      | nonce (u64), echoed                         |
// | 7    | CardOpen | != 0 | window (u32) || head_len (u32) || head || body (relay -> hub) |
// | 8    | CardHead | != 0 | status (u16) || head (hub -> relay)          |
//
// CardOpen and CardHead carry a card's plain HTTP request and answer head
// (docs/protocol.md, "Cards"): JSON, read by the relay, never end to end.

export const OPEN = 1;
export const DATA = 2;
export const CLOSE = 3;
export const WINDOW = 4;
export const PING = 5;
export const PONG = 6;
export const CARD_OPEN = 7;
export const CARD_HEAD = 8;

/** The largest card request or response head (JSON), in bytes. */
export const MAX_CARD_HEAD = 16_384;
/** The largest card request body a CardOpen carries, in bytes. */
export const MAX_CARD_BODY = 65_536;

/** Bytes before a frame's body. */
export const HEADER_LEN = 5;
/** What a Data frame costs on top of its payload, in credit and buffer alike. */
export const FRAME_OVERHEAD = 128;
/** The longest close reason, in UTF-8 bytes (what fits a WebSocket close frame). */
export const MAX_REASON = 123;

/** The flow-control credit a Data frame with `payloadLen` bytes of payload costs. */
export function dataCost(payloadLen: number): number {
  return payloadLen + FRAME_OVERHEAD;
}

export type Frame =
  | { kind: "open"; stream: number; window: number }
  | { kind: "data"; stream: number; payload: Uint8Array }
  | { kind: "close"; stream: number; code: number; reason: string }
  | { kind: "window"; stream: number; credit: number }
  | { kind: "ping"; nonce: Uint8Array }
  | { kind: "pong"; nonce: Uint8Array }
  | { kind: "card-open"; stream: number; window: number; head: Uint8Array; body: Uint8Array }
  | { kind: "card-head"; stream: number; status: number; head: Uint8Array };

/** A frame that could not be read; `message` matches the Rust FrameError text. */
export class FrameError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "FrameError";
  }
}

const encoder = new TextEncoder();
const strict = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

// Unicode general category Cc, as Rust's char::is_control.
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/u;

/** `reason` cut to MAX_REASON UTF-8 bytes on a character boundary, control characters dropped. */
export function sanitizeReason(reason: string): string {
  let out = "";
  let bytes = 0;
  for (const c of reason) {
    if (CONTROL.test(c)) continue;
    const n = encoder.encode(c).length;
    if (bytes + n > MAX_REASON) break;
    out += c;
    bytes += n;
  }
  return out;
}

/** Whether `code` may be sent in a WebSocket close frame. */
export function isSendable(code: number): boolean {
  return (
    (code >= 1000 && code <= 1003) || (code >= 1007 && code <= 1014) || (code >= 3000 && code <= 4999)
  );
}

/** `code` when it may be sent in a WebSocket close frame, else 4000. */
export function sendable(code: number): number {
  return isSendable(code) ? code : 4000;
}

function header(kind: number, stream: number, body: number): { out: Uint8Array; view: DataView } {
  const out = new Uint8Array(HEADER_LEN + body);
  const view = new DataView(out.buffer);
  view.setUint8(0, kind);
  view.setUint32(1, stream >>> 0);
  return { out, view };
}

export function encode(frame: Frame): Uint8Array {
  switch (frame.kind) {
    case "open": {
      const { out, view } = header(OPEN, frame.stream, 4);
      view.setUint32(HEADER_LEN, frame.window >>> 0);
      return out;
    }
    case "data": {
      // Every relayed frame passes here: one buffer and one copy, no view built for its five header bytes.
      const { stream, payload } = frame;
      const out = new Uint8Array(HEADER_LEN + payload.length);
      out[0] = DATA;
      out[1] = stream >>> 24;
      out[2] = stream >>> 16;
      out[3] = stream >>> 8;
      out[4] = stream;
      out.set(payload, HEADER_LEN);
      return out;
    }
    case "close": {
      const reason = encoder.encode(sanitizeReason(frame.reason));
      const { out, view } = header(CLOSE, frame.stream, 2 + reason.length);
      view.setUint16(HEADER_LEN, frame.code);
      out.set(reason, HEADER_LEN + 2);
      return out;
    }
    case "window": {
      const { out, view } = header(WINDOW, frame.stream, 4);
      view.setUint32(HEADER_LEN, frame.credit >>> 0);
      return out;
    }
    case "ping":
    case "pong": {
      if (frame.nonce.length !== 8) throw new FrameError("frame has the wrong length");
      const { out } = header(frame.kind === "ping" ? PING : PONG, 0, 8);
      out.set(frame.nonce, HEADER_LEN);
      return out;
    }
    case "card-open": {
      if (frame.head.length > MAX_CARD_HEAD || frame.body.length > MAX_CARD_BODY) {
        throw new FrameError("frame has the wrong length");
      }
      const { out, view } = header(CARD_OPEN, frame.stream, 8 + frame.head.length + frame.body.length);
      view.setUint32(HEADER_LEN, frame.window >>> 0);
      view.setUint32(HEADER_LEN + 4, frame.head.length);
      out.set(frame.head, HEADER_LEN + 8);
      out.set(frame.body, HEADER_LEN + 8 + frame.head.length);
      return out;
    }
    case "card-head": {
      if (frame.head.length > MAX_CARD_HEAD) throw new FrameError("frame has the wrong length");
      const { out, view } = header(CARD_HEAD, frame.stream, 2 + frame.head.length);
      view.setUint16(HEADER_LEN, frame.status);
      out.set(frame.head, HEADER_LEN + 2);
      return out;
    }
  }
}

/** Reads a frame. A Data frame's payload is a view of `bytes`, uncopied. */
export function decode(bytes: Uint8Array): Frame {
  if (bytes.length < HEADER_LEN) throw new FrameError("frame has the wrong length");
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const kind = view.getUint8(0);
  const stream = view.getUint32(1);
  const body = bytes.subarray(HEADER_LEN);
  const onStream = <F extends Frame>(frame: F): F => {
    if (stream === 0) throw new FrameError("frame names the wrong stream");
    return frame;
  };
  const onZero = <F extends Frame>(frame: F): F => {
    if (stream !== 0) throw new FrameError("frame names the wrong stream");
    return frame;
  };
  const u32 = (): number => {
    if (body.length !== 4) throw new FrameError("frame has the wrong length");
    return view.getUint32(HEADER_LEN);
  };
  const u64 = (): Uint8Array => {
    if (body.length !== 8) throw new FrameError("frame has the wrong length");
    return body.slice();
  };
  switch (kind) {
    case OPEN:
      return onStream({ kind: "open", stream, window: u32() });
    case DATA:
      if (body.length === 0) throw new FrameError("data frame carries nothing");
      return onStream({ kind: "data", stream, payload: body });
    case CLOSE: {
      if (body.length < 2 || body.length - 2 > MAX_REASON) throw new FrameError("frame has the wrong length");
      const code = view.getUint16(HEADER_LEN);
      let reason: string;
      try {
        reason = strict.decode(body.subarray(2));
      } catch {
        throw new FrameError("bad close reason");
      }
      return onStream({ kind: "close", stream, code, reason });
    }
    case WINDOW: {
      const credit = u32();
      if (credit === 0) throw new FrameError("window frame grants no credit");
      return onStream({ kind: "window", stream, credit });
    }
    case PING:
      return onZero({ kind: "ping", nonce: u64() });
    case PONG:
      return onZero({ kind: "pong", nonce: u64() });
    case CARD_OPEN: {
      if (body.length < 8) throw new FrameError("frame has the wrong length");
      const window = view.getUint32(HEADER_LEN);
      const headLen = view.getUint32(HEADER_LEN + 4);
      const rest = body.length - 8;
      if (headLen > MAX_CARD_HEAD || headLen > rest || rest - headLen > MAX_CARD_BODY) {
        throw new FrameError("frame has the wrong length");
      }
      return onStream({
        kind: "card-open",
        stream,
        window,
        head: body.subarray(8, 8 + headLen),
        body: body.subarray(8 + headLen),
      });
    }
    case CARD_HEAD: {
      if (body.length < 2 || body.length - 2 > MAX_CARD_HEAD) throw new FrameError("frame has the wrong length");
      return onStream({ kind: "card-head", stream, status: view.getUint16(HEADER_LEN), head: body.subarray(2) });
    }
    default:
      throw new FrameError(`unknown frame kind ${kind}`);
  }
}
