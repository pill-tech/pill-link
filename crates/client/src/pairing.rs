use pill_link_protocol::{HubId, HubKey};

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
    pub fn parse(link: &str) -> Result<Self, ClientError> {
        let (address, fragment) = link
            .trim()
            .split_once('#')
            .ok_or(ClientError::BadLink("no #k= fragment"))?;
        let (scheme, rest) = address.split_once("://").ok_or(ClientError::BadLink("no scheme"))?;
        if !matches!(scheme, "https" | "http") {
            return Err(ClientError::BadLink("not an http(s) link"));
        }
        let (host, path) = rest.split_once('/').ok_or(ClientError::BadLink("no /pair/ path"))?;
        if host.is_empty() {
            return Err(ClientError::BadLink("no host"));
        }
        let path = path.split_once('?').map_or(path, |(p, _)| p);
        let hub_id = path
            .trim_end_matches('/')
            .rsplit_once("pair/")
            .map(|(_, id)| id)
            .ok_or(ClientError::BadLink("no /pair/ path"))?;
        let hub_id = HubId::parse(hub_id).map_err(|_| ClientError::BadLink("bad hub id"))?;
        let prefix = &path[..path.rfind("pair/").expect("found above")];
        let relay = format!("{scheme}://{host}/{prefix}").trim_end_matches('/').to_owned();

        let mut key = None;
        let mut token = None;
        for pair in fragment.split('&') {
            match pair.split_once('=') {
                Some(("k", value)) => key = Some(value),
                Some(("t", value)) if !value.is_empty() => token = Some(value.to_owned()),
                _ => {}
            }
        }
        let hub_key = HubKey::parse(key.ok_or(ClientError::BadLink("no k="))?)
            .map_err(|_| ClientError::BadLink("bad hub key"))?;
        if hub_key.hub_id() != hub_id {
            return Err(ClientError::BadLink("the key is for another hub"));
        }
        Ok(Self {
            relay,
            hub_id,
            hub_key,
            token,
        })
    }

    /// The link's text.
    pub fn to_url(&self) -> String {
        let mut url = format!("{}/pair/{}#k={}", self.relay, self.hub_id, self.hub_key);
        if let Some(token) = &self.token {
            url.push_str("&t=");
            url.push_str(token);
        }
        url
    }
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
        ] {
            assert!(PairingLink::parse(&bad).is_err(), "{bad}");
        }
    }
}
