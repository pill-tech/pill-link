//! A relay's canonical origin.
//!
//! A hub signs the origin of the relay it dialed into its answer to the
//! challenge (see [`crate::auth`]), so an answer one relay collects is
//! useless at any other. Both sides must agree on the exact text, so it is
//! canonical: `scheme://host[:port]` with
//!
//! - the scheme `https` (for `https` and `wss`) or `http` (for `http` and
//!   `ws`),
//! - the host lower-cased (an IPv6 address stays in brackets),
//! - the port left out when it is the scheme's default (443 or 80),
//! - no user info, path, query or fragment.

/// The longest canonical origin, in bytes.
pub const MAX_ORIGIN: usize = 255;

/// An address that has no canonical origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OriginError {
    /// Not an `http`, `https`, `ws` or `wss` URL.
    #[error("not an http(s) or ws(s) URL")]
    Scheme,
    /// No host, or one with characters a host cannot have.
    #[error("bad host")]
    Host,
    /// A port that is not a number from 1 to 65535.
    #[error("bad port")]
    Port,
    /// `user@host` is not allowed.
    #[error("user info is not allowed")]
    UserInfo,
    /// A path, query or fragment where only an origin is allowed.
    #[error("an origin has no path, query or fragment")]
    Path,
    /// Longer than [`MAX_ORIGIN`].
    #[error("origin too long")]
    TooLong,
}

/// The canonical origin of `url`. Any path, query or fragment is dropped,
/// so `wss://Relay.Example.com:443/base/` gives `https://relay.example.com`.
pub fn canonical_origin(url: &str) -> Result<String, OriginError> {
    origin(url, true)
}

/// The canonical origin of `url`, refusing a path (other than a lone `/`),
/// a query or a fragment. For settings that must name an origin only.
pub fn parse_origin(url: &str) -> Result<String, OriginError> {
    origin(url, false)
}

fn origin(url: &str, allow_path: bool) -> Result<String, OriginError> {
    let url = url.trim();
    let (scheme, rest) = url.split_once("://").ok_or(OriginError::Scheme)?;
    let (scheme, default_port) = match scheme.to_ascii_lowercase().as_str() {
        "https" | "wss" => ("https", 443u16),
        "http" | "ws" => ("http", 80u16),
        _ => return Err(OriginError::Scheme),
    };
    let end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if !allow_path && !(tail.is_empty() || tail == "/") {
        return Err(OriginError::Path);
    }
    if authority.contains('@') {
        return Err(OriginError::UserInfo);
    }
    let authority = authority.to_ascii_lowercase();
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let (inside, after) = after.split_once(']').ok_or(OriginError::Host)?;
        if inside.is_empty() || !inside.bytes().all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.') {
            return Err(OriginError::Host);
        }
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':').ok_or(OriginError::Port)?),
        };
        (format!("[{inside}]"), port)
    } else {
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority.as_str(), None),
        };
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(OriginError::Host);
        }
        (host.to_owned(), port)
    };
    let port = match port {
        None => None,
        Some(p) => {
            if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(OriginError::Port);
            }
            let n: u16 = p.parse().map_err(|_| OriginError::Port)?;
            if n == 0 {
                return Err(OriginError::Port);
            }
            (n != default_port).then_some(n)
        }
    };
    let origin = match port {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    };
    if origin.len() > MAX_ORIGIN {
        return Err(OriginError::TooLong);
    }
    Ok(origin)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_are_canonical() {
        for (url, want) in [
            ("https://pill.link", "https://pill.link"),
            ("https://pill.link/", "https://pill.link"),
            ("HTTPS://Pill.LINK:443", "https://pill.link"),
            ("wss://pill.link:443/v1/hub/connect", "https://pill.link"),
            ("ws://127.0.0.1:8080", "http://127.0.0.1:8080"),
            ("http://127.0.0.1:80", "http://127.0.0.1"),
            ("http://localhost:08080", "http://localhost:8080"),
            ("https://[::1]:8443/x?y#z", "https://[::1]:8443"),
            ("https://[2001:DB8::1]", "https://[2001:db8::1]"),
            ("https://relay.example.com:8443/base", "https://relay.example.com:8443"),
        ] {
            assert_eq!(canonical_origin(url).as_deref(), Ok(want), "{url}");
        }
    }

    #[test]
    fn bad_origins_are_refused() {
        for (url, err) in [
            ("pill.link", OriginError::Scheme),
            ("ftp://pill.link", OriginError::Scheme),
            ("https://", OriginError::Host),
            ("https:///x", OriginError::Host),
            ("https://user@pill.link", OriginError::UserInfo),
            ("https://pill.link:0", OriginError::Port),
            ("https://pill.link:65536", OriginError::Port),
            ("https://pill.link:x", OriginError::Port),
            ("https://pill.link:", OriginError::Port),
            ("https://pi ll.link", OriginError::Host),
            ("https://[::1", OriginError::Host),
            ("https://[::1]x", OriginError::Port),
        ] {
            assert_eq!(canonical_origin(url), Err(err), "{url}");
        }
        let long = format!("https://{}.com", "a".repeat(300));
        assert_eq!(canonical_origin(&long), Err(OriginError::TooLong));
    }

    #[test]
    fn origin_only_settings_refuse_paths() {
        assert_eq!(parse_origin("https://pill.link/").as_deref(), Ok("https://pill.link"));
        for url in ["https://pill.link/base", "https://pill.link?x", "https://pill.link#x"] {
            assert_eq!(parse_origin(url), Err(OriginError::Path), "{url}");
        }
    }
}
