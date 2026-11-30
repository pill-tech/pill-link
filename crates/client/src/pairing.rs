use pill_link_protocol::{HubId, HubKey, canonical_origin};

use crate::ClientError;

/// A pairing link through a relay:
///
/// ```text
/// https://pill.link/pair/<hub_id>#k=<hub_key>&t=<token>
/// ```
///
/// The fragment (`k` and `t`) never leaves the screen that opens the link:
/// browsers do not send it, and a redirect keeps it. `k` is the hub's
/// Ed25519 key, which the device checks end to end; `t` is Pill's one-time
/// pairing token, which only the hub reads, inside the encrypted tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingLink {
    /// The relay's origin, such as `https://pill.link`.
    pub relay: String,
    /// The hub's id (the link's path).
    pub hub_id: HubId,
    /// The hub's key (the link's `k`).
    pub hub_key: HubKey,
    /// The pairing token (the link's `t`), if any.
    pub token: Option<String>,
}

impl PairingLink {
    /// A link for `hub_key` through `relay`.
    pub fn new(relay: &str, hub_key: HubKey, token: Option<String>) -> Self {
        Self {
            relay: relay.trim_end_matches('/').to_owned(),
            hub_id: hub_key.hub_id(),
            hub_key,
            token,
        }
    }

    /// Reads a link. Refused when `k` is missing, is not a key, or is the
    /// key of another hub than the path names (before any token is spent).
    ///
    /// The rules match the TypeScript client's `parsePairingLink` exactly:
    /// a plain ASCII `http(s)` link with no user info, whose path ends in
    /// the segments `pair` and the hub id (one trailing `/` allowed); the
    /// segments before it (letters, digits, `-._~`) are kept as the relay's
    /// base path. The query is ignored. In the fragment, `k` and `t` may each
    /// appear once; their values are percent-decoded (`+` stays `+`).
    pub fn parse(link: &str) -> Result<Self, ClientError> {
        let link = link.trim();
        if !link.bytes().all(|b| b.is_ascii_graphic()) || link.contains('\\') {
            return Err(ClientError::BadLink("not a plain ASCII link"));
        }
        let (address, fragment) = link.split_once('#').ok_or(ClientError::BadLink("no #k= fragment"))?;
        let (scheme, rest) = address.split_once("://").ok_or(ClientError::BadLink("no scheme"))?;
        if !matches!(scheme.to_ascii_lowercase().as_str(), "https" | "http") {
            return Err(ClientError::BadLink("not an http(s) link"));
        }
        let path_at = rest.find(['/', '?']).unwrap_or(rest.len());
        let (host, path) = rest.split_at(path_at);
        let origin = canonical_origin(&format!("{scheme}://{host}")).map_err(|_| ClientError::BadLink("bad host"))?;
        let path = path.split_once('?').map_or(path, |(p, _)| p);
        let path = path.strip_prefix('/').ok_or(ClientError::BadLink("no /pair/ path"))?;
        let path = path.strip_suffix('/').unwrap_or(path);
        let segments: Vec<&str> = path.split('/').collect();
        let [prefix @ .., "pair", hub_id] = segments.as_slice() else {
            return Err(ClientError::BadLink("no /pair/ path"));
        };
        let hub_id = HubId::parse(hub_id).map_err(|_| ClientError::BadLink("bad hub id"))?;
        if prefix.iter().any(|s| !base_segment(s)) {
            return Err(ClientError::BadLink("bad path"));
        }
        let relay = if prefix.is_empty() {
            origin
        } else {
            format!("{origin}/{}", prefix.join("/"))
        };

        let mut key = None;
        let mut token = None;
        for pair in fragment.split('&') {
            let Some((name, value)) = pair.split_once('=') else {
                continue;
            };
            let slot = match name {
                "k" => &mut key,
                "t" => &mut token,
                _ => continue,
            };
            if slot.is_some() {
                return Err(ClientError::BadLink("k= or t= appears twice"));
            }
            *slot = Some(percent_decode(value).ok_or(ClientError::BadLink("bad percent-encoding"))?);
        }
        let hub_key = HubKey::parse(&key.ok_or(ClientError::BadLink("no k="))?)
            .map_err(|_| ClientError::BadLink("bad hub key"))?;
        if hub_key.hub_id() != hub_id {
            return Err(ClientError::BadLink("the key is for another hub"));
        }
        Ok(Self {
            relay,
            hub_id,
            hub_key,
            token: token.filter(|t| !t.is_empty()),
        })
    }

    /// The link's text.
    pub fn to_url(&self) -> String {
        let mut url = format!("{}/pair/{}#k={}", self.relay, self.hub_id, self.hub_key);
        if let Some(token) = &self.token {
            url.push_str("&t=");
            url.push_str(&percent_encode(token));
        }
        url
    }
}

/// A segment of a relay's base path: letters, digits and `-._~`, and not
/// `.` or `..`.
fn base_segment(segment: &str) -> bool {
    !matches!(segment, "" | "." | "..")
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Strict percent-decoding: `%` must start two hex digits, `+` is a plus,
/// and the result must be UTF-8.
fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = text.get(i + 1..i + 3)?;
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Percent-encodes everything but letters, digits and `-._~`.
fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pill_link_crypto::HubIdentity;

    #[test]
    fn link_round_trips() {
        let id = HubIdentity::generate();
        let link = PairingLink::new("https://pill.link/", id.hub_key(), Some("tok_123".into()));
        let text = link.to_url();
        assert!(text.starts_with("https://pill.link/pair/"));
        assert_eq!(PairingLink::parse(&text).unwrap(), link);

        let bare = PairingLink::new("http://127.0.0.1:8080", id.hub_key(), None);
        assert_eq!(PairingLink::parse(&bare.to_url()).unwrap(), bare);
    }

    #[test]
    fn links_are_read_like_the_typescript_client() {
        let id = HubIdentity::generate();
        let text = format!(
            "HTTPS://Pill.Link:443/base/pair/{}/?x=1#k={}&t=a+b%20c%2Bd&z=9",
            id.hub_id(),
            id.hub_key()
        );
        let link = PairingLink::parse(&text).unwrap();
        assert_eq!(link.relay, "https://pill.link/base");
        // "+" stays a plus; %20 is a space.
        assert_eq!(link.token.as_deref(), Some("a+b c+d"));
        let again = PairingLink::parse(&link.to_url()).unwrap();
        assert_eq!(again, link);
        assert!(link.to_url().ends_with("&t=a%2Bb%20c%2Bd"));
    }

    #[test]
    fn a_key_for_another_hub_is_refused() {
        let a = HubIdentity::generate();
        let b = HubIdentity::generate();
        let text = format!("https://pill.link/pair/{}#k={}&t=x", a.hub_id(), b.hub_key());
        assert!(matches!(
            PairingLink::parse(&text),
            Err(ClientError::BadLink("the key is for another hub"))
        ));
    }

    #[test]
    fn broken_links_are_refused() {
        let id = HubIdentity::generate();
        for bad in [
            format!("https://pill.link/pair/{}", id.hub_id()),
            format!("https://pill.link/pair/{}#t=x", id.hub_id()),
            format!("https://pill.link/pair/nope#k={}", id.hub_key()),
            format!("ftp://pill.link/pair/{}#k={}", id.hub_id(), id.hub_key()),
            format!("https://pill.link/{}#k={}", id.hub_id(), id.hub_key()),
            // "pair" must be a whole segment.
            format!("https://pill.link/repair/{}#k={}", id.hub_id(), id.hub_key()),
            format!("https://pill.link/pair/{}/x#k={}", id.hub_id(), id.hub_key()),
            format!("https://pill.link//pair/{}#k={}", id.hub_id(), id.hub_key()),
            format!("https://pill.link/../pair/{}#k={}", id.hub_id(), id.hub_key()),
            format!("https://user@pill.link/pair/{}#k={}", id.hub_id(), id.hub_key()),
            format!(
                "https://pill.link/pair/{}#k={}&k={}",
                id.hub_id(),
                id.hub_key(),
                id.hub_key()
            ),
            format!("https://pill.link/pair/{}#k={}&t=%zz", id.hub_id(), id.hub_key()),
            format!("https://pill.link/pair/{}#k={}&t=%ff", id.hub_id(), id.hub_key()),
            format!("https://pill.link/pa ir/{}#k={}", id.hub_id(), id.hub_key()),
        ] {
            assert!(PairingLink::parse(&bad).is_err(), "{bad}");
        }
    }
}
