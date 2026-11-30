//! Close codes.
//!
//! The same numbers are used in `bye` messages and stream `Close` frames on
//! a hub's connection, and as WebSocket close codes on a device's tunnel.

/// Closed on purpose, nothing wrong.
pub const NORMAL: u16 = 1000;
/// The relay is shutting down.
pub const GOING_AWAY: u16 = 1001;
/// A text frame where only binary frames are taken.
pub const UNSUPPORTED_DATA: u16 = 1003;
/// A frame larger than the relay's `max_frame`.
pub const TOO_BIG: u16 = 1009;
/// Something went wrong inside the relay.
pub const INTERNAL: u16 = 1011;
/// A frame or message that breaks the protocol.
pub const PROTOCOL: u16 = 4000;
/// The hub could not prove it holds its key.
pub const AUTH_FAILED: u16 = 4001;
/// No hub with that id is connected.
pub const HUB_OFFLINE: u16 = 4004;
/// The stream carried nothing for too long.
pub const IDLE_TIMEOUT: u16 = 4008;
/// The hub's connection ended, taking its streams with it.
pub const HUB_GONE: u16 = 4012;
/// A newer connection for the same hub took over.
pub const REPLACED: u16 = 4013;
/// The hub missed its heartbeats.
pub const HEARTBEAT_TIMEOUT: u16 = 4014;
/// A limit was reached: too many streams, connections or attempts.
pub const LIMIT: u16 = 4029;

/// The longest close reason, in bytes (what fits a WebSocket close frame).
pub const MAX_REASON: usize = 123;

/// Whether `code` may be sent in a WebSocket close frame.
pub fn is_sendable(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

/// `code` when it may be sent in a WebSocket close frame, else [`PROTOCOL`].
pub fn sendable(code: u16) -> u16 {
    if is_sendable(code) { code } else { PROTOCOL }
}

/// `reason` cut to [`MAX_REASON`] bytes, on a character boundary, with
/// control characters dropped.
pub fn sanitize_reason(reason: &str) -> String {
    let mut out = String::with_capacity(reason.len().min(MAX_REASON));
    for c in reason.chars().filter(|c| !c.is_control()) {
        if out.len() + c.len_utf8() > MAX_REASON {
            break;
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_codes_are_not_sendable() {
        for code in [0, 999, 1004, 1005, 1006, 1015, 2000, 2999, 5000] {
            assert!(!is_sendable(code), "{code}");
            assert_eq!(sendable(code), PROTOCOL);
        }
        for code in [NORMAL, GOING_AWAY, TOO_BIG, PROTOCOL, HUB_OFFLINE, LIMIT] {
            assert!(is_sendable(code), "{code}");
        }
    }

    #[test]
    fn reasons_are_cut_on_a_char_boundary() {
        let long = "é".repeat(100);
        let cut = sanitize_reason(&long);
        assert!(cut.len() <= MAX_REASON);
        assert!(cut.chars().all(|c| c == 'é'));
        assert_eq!(sanitize_reason("a\nb\u{0}c"), "abc");
    }
}
