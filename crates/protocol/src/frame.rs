//! Binary frames on a hub's rendezvous connection.
//!
//! Each WebSocket binary message is one frame:
//!
//! ```text
//! kind (u8) || stream (u32, big-endian) || body
//! ```
//!
//! | kind | name   | stream | body | sent by |
//! | ---- | ------ | ------ | ---- | ------- |
//! | 1    | Open   | ≠ 0    | window (u32): credit the hub starts with toward the device | relay |
//! | 2    | Data   | ≠ 0    | opaque payload (end-to-end ciphertext) | both |
//! | 3    | Close  | ≠ 0    | code (u16) and a UTF-8 reason of at most 123 bytes | both |
//! | 4    | Window | ≠ 0    | credit (u32, > 0): more bytes the sender may send | both |
//! | 5    | Ping   | 0      | nonce (u64) | both |
//! | 6    | Pong   | 0      | nonce (u64), echoed | both |
//! | 7    | CardOpen | ≠ 0  | window (u32), head_len (u32), head, request body | relay |
//! | 8    | CardHead | ≠ 0  | status (u16), head | hub |
//!
//! `CardOpen` and `CardHead` carry a card's plain HTTP request and response
//! head ([`crate::card`]): a hub only gets them when it dialed with
//! `?cards=1`. A card stream's response body travels as `Data` frames.
//!
//! A stream's ids are picked by the relay. A `Data` frame costs its payload
//! plus a flat [`FRAME_OVERHEAD`] ([`data_cost`]) in credit: a side may have
//! at most the credit it was granted in flight, and grants more (`Window`)
//! as it consumes what it received. The flat overhead covers what holding a
//! frame really costs the relay (its header, its allocation and its queue
//! entry), so credit and the relay's buffer budget count the same bytes and
//! a stream of one-byte frames holds no more memory than its window. A
//! `Data` frame with no payload is a protocol error: it would carry nothing.

use bytes::{BufMut, Bytes, BytesMut};

use crate::card::{MAX_CARD_BODY, MAX_CARD_HEAD};
use crate::close::MAX_REASON;

/// Bytes before a frame's body.
pub const HEADER_LEN: usize = 5;

/// What a `Data` frame costs on top of its payload, in credit and in the
/// relay's buffer budget alike: the 5-byte header, the frame's own
/// allocation and its queue entry, rounded up generously so the budget
/// never undercounts the memory a queued frame really holds.
pub const FRAME_OVERHEAD: usize = 128;

/// The flow-control credit a `Data` frame with `payload_len` bytes of
/// payload costs: the payload and [`FRAME_OVERHEAD`]. The relay charges its
/// buffer budget exactly this much for the frame too.
pub const fn data_cost(payload_len: usize) -> u64 {
    payload_len as u64 + FRAME_OVERHEAD as u64
}

// At least the header, so credit never undercounts the wire.
const _: () = assert!(FRAME_OVERHEAD >= HEADER_LEN);

const OPEN: u8 = 1;
const DATA: u8 = 2;
const CLOSE: u8 = 3;
const WINDOW: u8 = 4;
const PING: u8 = 5;
const PONG: u8 = 6;
const CARD_OPEN: u8 = 7;
const CARD_HEAD: u8 = 8;

/// A frame on a hub's connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// A device opened a stream to the hub.
    Open {
        /// The stream's id.
        stream: u32,
        /// Bytes the hub may send on it before the relay grants more.
        window: u32,
    },
    /// Opaque bytes on a stream.
    Data {
        /// The stream's id.
        stream: u32,
        /// The bytes, never read by the relay.
        payload: Bytes,
    },
    /// A stream ended.
    Close {
        /// The stream's id.
        stream: u32,
        /// A code from [`crate::close`].
        code: u16,
        /// A short reason, for people.
        reason: String,
    },
    /// More credit on a stream.
    Window {
        /// The stream's id.
        stream: u32,
        /// Bytes added to the receiver's credit.
        credit: u32,
    },
    /// Are you there?
    Ping {
        /// Echoed in the answer.
        nonce: u64,
    },
    /// Yes.
    Pong {
        /// The ping's nonce.
        nonce: u64,
    },
    /// Someone asked the relay for a card: a plain HTTP request for the
    /// hub to answer on a new stream.
    CardOpen {
        /// The stream's id.
        stream: u32,
        /// Bytes the hub may send on it before the relay grants more.
        window: u32,
        /// The request head, JSON ([`crate::card::CardRequestHead`]), at
        /// most [`MAX_CARD_HEAD`] bytes.
        head: Bytes,
        /// The request body, at most [`MAX_CARD_BODY`] bytes (empty but
        /// for a `POST`).
        body: Bytes,
    },
    /// The hub's answer to a card request: its status and head, before the
    /// body's `Data` frames.
    CardHead {
        /// The stream's id.
        stream: u32,
        /// The HTTP status.
        status: u16,
        /// The response head, JSON ([`crate::card::CardResponseHead`]), at
        /// most [`MAX_CARD_HEAD`] bytes.
        head: Bytes,
    },
}

/// A frame that could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// Shorter than its header, or its body has the wrong length.
    #[error("frame has the wrong length")]
    Length,
    /// An unknown kind.
    #[error("unknown frame kind {0}")]
    Kind(u8),
    /// Stream 0 on a stream frame, or another stream on a ping.
    #[error("frame names the wrong stream")]
    Stream,
    /// A close reason that is not UTF-8 or too long.
    #[error("bad close reason")]
    Reason,
    /// A window frame granting nothing.
    #[error("window frame grants no credit")]
    ZeroCredit,
    /// A data frame with no payload.
    #[error("data frame carries nothing")]
    EmptyData,
}

impl Frame {
    /// The stream a frame is on (0 for ping and pong).
    pub fn stream(&self) -> u32 {
        match self {
            Frame::Open { stream, .. }
            | Frame::Data { stream, .. }
            | Frame::Close { stream, .. }
            | Frame::Window { stream, .. }
            | Frame::CardOpen { stream, .. }
            | Frame::CardHead { stream, .. } => *stream,
            Frame::Ping { .. } | Frame::Pong { .. } => 0,
        }
    }

    /// The frame's bytes.
    pub fn encode(&self) -> Bytes {
        let mut out;
        match self {
            Frame::Open { stream, window } => {
                out = header(OPEN, *stream, 4);
                out.put_u32(*window);
            }
            Frame::Data { stream, payload } => {
                out = header(DATA, *stream, payload.len());
                out.put_slice(payload);
            }
            Frame::Close { stream, code, reason } => {
                let reason = crate::close::sanitize_reason(reason);
                out = header(CLOSE, *stream, 2 + reason.len());
                out.put_u16(*code);
                out.put_slice(reason.as_bytes());
            }
            Frame::Window { stream, credit } => {
                out = header(WINDOW, *stream, 4);
                out.put_u32(*credit);
            }
            Frame::Ping { nonce } => {
                out = header(PING, 0, 8);
                out.put_u64(*nonce);
            }
            Frame::Pong { nonce } => {
                out = header(PONG, 0, 8);
                out.put_u64(*nonce);
            }
            Frame::CardOpen {
                stream,
                window,
                head,
                body,
            } => {
                out = header(CARD_OPEN, *stream, 8 + head.len() + body.len());
                out.put_u32(*window);
                out.put_u32(u32::try_from(head.len()).unwrap_or(u32::MAX));
                out.put_slice(head);
                out.put_slice(body);
            }
            Frame::CardHead { stream, status, head } => {
                out = header(CARD_HEAD, *stream, 2 + head.len());
                out.put_u16(*status);
                out.put_slice(head);
            }
        }
        out.freeze()
    }

    /// Reads a frame. A data frame's payload shares `bytes`, uncopied.
    pub fn decode(bytes: &Bytes) -> Result<Frame, FrameError> {
        if bytes.len() < HEADER_LEN {
            return Err(FrameError::Length);
        }
        let kind = bytes[0];
        let stream = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        let body = &bytes[HEADER_LEN..];
        let on_stream = |frame: Frame| {
            if stream == 0 {
                Err(FrameError::Stream)
            } else {
                Ok(frame)
            }
        };
        let on_zero = |frame: Frame| {
            if stream != 0 {
                Err(FrameError::Stream)
            } else {
                Ok(frame)
            }
        };
        match kind {
            OPEN => on_stream(Frame::Open {
                stream,
                window: u32_body(body)?,
            }),
            DATA => {
                if body.is_empty() {
                    return Err(FrameError::EmptyData);
                }
                on_stream(Frame::Data {
                    stream,
                    payload: bytes.slice(HEADER_LEN..),
                })
            }
            CLOSE => {
                if body.len() < 2 || body.len() - 2 > MAX_REASON {
                    return Err(FrameError::Length);
                }
                let code = u16::from_be_bytes([body[0], body[1]]);
                let reason = std::str::from_utf8(&body[2..])
                    .map_err(|_| FrameError::Reason)?
                    .to_owned();
                on_stream(Frame::Close { stream, code, reason })
            }
            WINDOW => {
                let credit = u32_body(body)?;
                if credit == 0 {
                    return Err(FrameError::ZeroCredit);
                }
                on_stream(Frame::Window { stream, credit })
            }
            PING => on_zero(Frame::Ping { nonce: u64_body(body)? }),
            PONG => on_zero(Frame::Pong { nonce: u64_body(body)? }),
            CARD_OPEN => {
                if body.len() < 8 {
                    return Err(FrameError::Length);
                }
                let window = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                let head_len = u32::from_be_bytes([body[4], body[5], body[6], body[7]]) as usize;
                let rest = body.len() - 8;
                if head_len > MAX_CARD_HEAD || head_len > rest || rest - head_len > MAX_CARD_BODY {
                    return Err(FrameError::Length);
                }
                let at = HEADER_LEN + 8;
                on_stream(Frame::CardOpen {
                    stream,
                    window,
                    head: bytes.slice(at..at + head_len),
                    body: bytes.slice(at + head_len..),
                })
            }
            CARD_HEAD => {
                if body.len() < 2 || body.len() - 2 > MAX_CARD_HEAD {
                    return Err(FrameError::Length);
                }
                on_stream(Frame::CardHead {
                    stream,
                    status: u16::from_be_bytes([body[0], body[1]]),
                    head: bytes.slice(HEADER_LEN + 2..),
                })
            }
            other => Err(FrameError::Kind(other)),
        }
    }
}

fn header(kind: u8, stream: u32, body: usize) -> BytesMut {
    let mut out = BytesMut::with_capacity(HEADER_LEN + body);
    out.put_u8(kind);
    out.put_u32(stream);
    out
}

fn u32_body(body: &[u8]) -> Result<u32, FrameError> {
    let body: [u8; 4] = body.try_into().map_err(|_| FrameError::Length)?;
    Ok(u32::from_be_bytes(body))
}

fn u64_body(body: &[u8]) -> Result<u64, FrameError> {
    let body: [u8; 8] = body.try_into().map_err(|_| FrameError::Length)?;
    Ok(u64::from_be_bytes(body))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(frame: Frame) {
        let bytes = frame.encode();
        assert_eq!(Frame::decode(&bytes).unwrap(), frame);
    }

    #[test]
    fn every_kind_round_trips() {
        round_trip(Frame::Open {
            stream: 1,
            window: 262_144,
        });
        round_trip(Frame::Data {
            stream: u32::MAX,
            payload: Bytes::from_static(b"\x00\x01ciphertext"),
        });
        round_trip(Frame::Close {
            stream: 3,
            code: 4004,
            reason: "hub offline".into(),
        });
        round_trip(Frame::Close {
            stream: 3,
            code: 1000,
            reason: String::new(),
        });
        round_trip(Frame::Window { stream: 9, credit: 1 });
        round_trip(Frame::Ping { nonce: 42 });
        round_trip(Frame::Pong { nonce: u64::MAX });
        round_trip(Frame::CardOpen {
            stream: 2,
            window: 1 << 20,
            head: Bytes::from_static(br#"{"method":"POST"}"#),
            body: Bytes::from_static(b"password=x"),
        });
        round_trip(Frame::CardOpen {
            stream: 2,
            window: 0,
            head: Bytes::new(),
            body: Bytes::new(),
        });
        round_trip(Frame::CardHead {
            stream: 5,
            status: 206,
            head: Bytes::from_static(br#"{"headers":[]}"#),
        });
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn card_frames_match_the_cloudflare_relays_bytes() {
        // The same vectors are pinned in cf/test (frame.ts).
        let head = br#"{"headers":[]}"#;
        let bytes = Frame::CardHead {
            stream: 7,
            status: 200,
            head: Bytes::from_static(head),
        }
        .encode();
        assert_eq!(hex(&bytes), format!("080000000700c8{}", hex(head)));

        let head = br#"{"method":"GET","token":"Q2FyZHNBcmVQdWJsaWNMaW5r","path":"/","query":"","origin":"https://pill.link","headers":[]}"#;
        let bytes = Frame::CardOpen {
            stream: 1,
            window: 65_536,
            head: Bytes::from_static(head),
            body: Bytes::new(),
        }
        .encode();
        assert_eq!(
            hex(&bytes),
            format!("070000000100010000{:08x}{}", head.len(), hex(head))
        );
    }

    #[test]
    fn card_frames_are_bounded() {
        let decode = |b: Vec<u8>| Frame::decode(&Bytes::from(b));
        let open = |head_len: u32, head: usize, body: usize| {
            let mut b = vec![7, 0, 0, 0, 1, 0, 0, 0, 1];
            b.extend(head_len.to_be_bytes());
            b.extend(std::iter::repeat_n(b'h', head));
            b.extend(std::iter::repeat_n(b'b', body));
            b
        };
        assert!(decode(open(MAX_CARD_HEAD as u32, MAX_CARD_HEAD, MAX_CARD_BODY)).is_ok());
        assert_eq!(
            decode(open(MAX_CARD_HEAD as u32 + 1, MAX_CARD_HEAD + 1, 0)),
            Err(FrameError::Length)
        );
        assert_eq!(decode(open(4, 4, MAX_CARD_BODY + 1)), Err(FrameError::Length));
        // A head longer than what follows.
        assert_eq!(decode(open(10, 4, 0)), Err(FrameError::Length));
        // Too short for its window and head length.
        assert_eq!(decode(vec![7, 0, 0, 0, 1, 0, 0, 0]), Err(FrameError::Length));
        assert_eq!(
            decode(vec![7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            Err(FrameError::Stream)
        );
        // CardHead: a status, and a head of at most MAX_CARD_HEAD.
        assert_eq!(decode(vec![8, 0, 0, 0, 1, 0]), Err(FrameError::Length));
        let mut long = vec![8, 0, 0, 0, 1, 0, 200];
        long.extend(std::iter::repeat_n(b'x', MAX_CARD_HEAD + 1));
        assert_eq!(decode(long), Err(FrameError::Length));
        assert!(decode(vec![8, 0, 0, 0, 1, 0, 200]).is_ok());
    }

    #[test]
    fn data_layout_is_kind_stream_payload() {
        let bytes = Frame::Data {
            stream: 0x0102_0304,
            payload: Bytes::from_static(b"xy"),
        }
        .encode();
        assert_eq!(&bytes[..], &[2, 1, 2, 3, 4, b'x', b'y']);
    }

    #[test]
    fn bad_frames_are_refused() {
        let decode = |b: &[u8]| Frame::decode(&Bytes::copy_from_slice(b));
        assert_eq!(decode(&[]), Err(FrameError::Length));
        assert_eq!(decode(&[2, 0, 0, 0]), Err(FrameError::Length));
        assert_eq!(decode(&[9, 0, 0, 0, 1]), Err(FrameError::Kind(9)));
        assert_eq!(decode(&[2, 0, 0, 0, 0, 1]), Err(FrameError::Stream));
        // Data with no payload.
        assert_eq!(decode(&[2, 0, 0, 0, 7]), Err(FrameError::EmptyData));
        assert_eq!(
            decode(&[5, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1]),
            Err(FrameError::Stream)
        );
        assert_eq!(decode(&[1, 0, 0, 0, 1, 0, 0]), Err(FrameError::Length));
        assert_eq!(decode(&[4, 0, 0, 0, 1, 0, 0, 0, 0]), Err(FrameError::ZeroCredit));
        assert_eq!(decode(&[3, 0, 0, 0, 1, 3]), Err(FrameError::Length));
        assert_eq!(decode(&[3, 0, 0, 0, 1, 3, 232, 0xff]), Err(FrameError::Reason));
        let mut long = vec![3, 0, 0, 0, 1, 3, 232];
        long.extend(std::iter::repeat_n(b'a', MAX_REASON + 1));
        assert_eq!(decode(&long), Err(FrameError::Length));
    }

    #[test]
    fn data_costs_a_flat_overhead_too() {
        assert_eq!(data_cost(1), 129);
        assert_eq!(data_cost(16_401), 16_529);
    }

    #[test]
    fn long_reasons_are_cut_when_sent() {
        let frame = Frame::Close {
            stream: 1,
            code: 1000,
            reason: "x".repeat(500),
        };
        let Frame::Close { reason, .. } = Frame::decode(&frame.encode()).unwrap() else {
            panic!()
        };
        assert_eq!(reason.len(), MAX_REASON);
    }
}
