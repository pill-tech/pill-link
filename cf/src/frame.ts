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

export const OPEN = 1;
export const DATA = 2;
export const CLOSE = 3;
export const WINDOW = 4;
export const PING = 5;
export const PONG = 6;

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
  | { kind: "pong"; nonce: Uint8Array };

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
      const { out } = header(DATA, frame.stream, frame.payload.length);
      out.set(frame.payload, HEADER_LEN);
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
    default:
      throw new FrameError(`unknown frame kind ${kind}`);
  }
}
