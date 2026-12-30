//! A device's end-to-end hello carried in its WebSocket upgrade, so that the
//! hub has it a round trip sooner (`docs/protocol.md`, "The hello in the
//! upgrade"):
//!
//! ```text
//! Sec-WebSocket-Protocol: pill-link, plk2.<base64url of the hello>
//! ```
//!
//! The relay passes the hello on as the stream's first `Data` frame, unread
//! as ever, and answers `Sec-WebSocket-Protocol: pill-link` to say it did.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// The subprotocol a relay answers when it passed the carried hello on.
pub const CARRIED_PROTOCOL: &str = "pill-link";

/// The header by which a relay says it takes carried hellos, on a hub's
/// status and on a tunnel's upgrade. A browser refuses a WebSocket whose
/// offered subprotocols go unanswered, so a device offers them only to a relay
/// that said so.
pub const CARRIES_HEADER: &str = "x-pill-relay-hello";

/// The largest hello carried: a version 3 one with all its early data
/// (`pill-link-crypto`).
pub const MAX_CARRIED_HELLO: usize = 57 + 4096;

/// What an upgrade's `Sec-WebSocket-Protocol` carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Carried {
    /// No hello: it comes as the first message, as always.
    Nothing,
    /// The device's hello.
    Hello(Vec<u8>),
    /// Something meant as one that is not. The upgrade is refused: the device
    /// would wait for an answer to a hello nobody got.
    Malformed,
}

/// Reads the values of an upgrade's `Sec-WebSocket-Protocol` headers. Only
/// an offer that names [`CARRIED_PROTOCOL`] is looked at.
pub fn read_carried<'a>(values: impl IntoIterator<Item = &'a str>) -> Carried {
    let offered: Vec<&str> = values.into_iter().flat_map(|v| v.split(',')).map(str::trim).collect();
    if !offered.contains(&CARRIED_PROTOCOL) {
        return Carried::Nothing;
    }
    let mut others = offered.iter().filter(|p| **p != CARRIED_PROTOCOL);
    let (Some(hello), None) = (others.next(), others.next()) else {
        return Carried::Malformed;
    };
    match decode_hello(hello) {
        Some(hello) => Carried::Hello(hello),
        None => Carried::Malformed,
    }
}

fn decode_hello(offer: &str) -> Option<Vec<u8>> {
    let (name, text) = offer.split_once('.')?;
    let magic: &[u8] = match name {
        "plk2" => b"PLK2",
        "plk3" => b"PLK3",
        _ => return None,
    };
    if text.len() > (MAX_CARRIED_HELLO * 4).div_ceil(3) {
        return None;
    }
    let hello = URL_SAFE_NO_PAD.decode(text).ok()?;
    hello.starts_with(magic).then_some(hello)
}

/// The `Sec-WebSocket-Protocol` that carries `hello`; `None` for one no relay
/// takes there.
pub fn carry(hello: &[u8]) -> Option<String> {
    let name = match hello.get(..4)? {
        b"PLK2" => "plk2",
        b"PLK3" => "plk3",
        _ => return None,
    };
    (hello.len() <= MAX_CARRIED_HELLO).then(|| format!("{CARRIED_PROTOCOL}, {name}.{}", URL_SAFE_NO_PAD.encode(hello)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(magic: &[u8], len: usize) -> Vec<u8> {
        let mut hello = magic.to_vec();
        hello.resize(len, 0xfb);
        hello
    }

    #[test]
    fn a_hello_is_read_back() {
        for hello in [
            hello(b"PLK2", 41),
            hello(b"PLK3", 57 + 17),
            hello(b"PLK3", MAX_CARRIED_HELLO),
        ] {
            let value = carry(&hello).unwrap();
            assert!(
                value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_., ".contains(&b))
            );
            assert_eq!(read_carried([value.as_str()]), Carried::Hello(hello.clone()));
            // In any order, and over several headers.
            let (ours, plk) = value.split_once(", ").unwrap();
            assert_eq!(read_carried([plk, ours]), Carried::Hello(hello));
        }
        assert_eq!(carry(&hello(b"PLK1", 37)), None);
        assert_eq!(carry(&hello(b"PLK3", MAX_CARRIED_HELLO + 1)), None);
        assert_eq!(carry(b"PL"), None);
    }

    #[test]
    fn others_subprotocols_are_left_alone() {
        for values in [
            vec![],
            vec![""],
            vec!["chat"],
            vec!["plk2.UExLMg"],
            vec!["graphql-ws, x"],
        ] {
            assert_eq!(read_carried(values), Carried::Nothing);
        }
    }

    #[test]
    fn what_is_no_hello_is_refused() {
        let good = carry(&hello(b"PLK2", 41)).unwrap();
        let long = format!(
            "pill-link, plk3.{}",
            URL_SAFE_NO_PAD.encode(hello(b"PLK3", MAX_CARRIED_HELLO + 1))
        );
        for value in [
            "pill-link",
            "pill-link, ",
            "pill-link, chat",
            "pill-link, plk2.",
            "pill-link, plk2",
            "pill-link, plk1.UExLMQ",
            "pill-link, plk2.UExLMw",
            "pill-link, plk3.UExLMg",
            "pill-link, plk2.UExLMg==",
            "pill-link, plk2.UExL+/",
            &format!("{good}, chat"),
            &long,
        ] {
            assert_eq!(read_carried([value]), Carried::Malformed, "{value:.60}");
        }
    }
}
