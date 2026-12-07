use pill_link_protocol::{HubId, canonical_origin, hub_connect_path, tunnel_path};

use crate::ClientError;

/// The WebSocket base of a relay address: `https://x` → `wss://x`,
/// `http://x` → `ws://x`, with no trailing slash.
pub(crate) fn ws_base(relay: &str) -> Result<String, ClientError> {
    let relay = relay.trim().trim_end_matches('/');
    if relay.contains(['?', '#', ' ']) {
        return Err(ClientError::BadUrl(
            "an address has no query, fragment or spaces".into(),
        ));
    }
    let (scheme, rest) = relay
        .split_once("://")
        .ok_or_else(|| ClientError::BadUrl("no scheme".into()))?;
    let scheme = match scheme.to_ascii_lowercase().as_str() {
        "https" | "wss" => "wss",
        "http" | "ws" => "ws",
        _ => return Err(ClientError::BadUrl(format!("unsupported scheme {scheme:?}"))),
    };
    if rest.is_empty() || rest.starts_with('/') {
        return Err(ClientError::BadUrl("no host".into()));
    }
    Ok(format!("{scheme}://{rest}"))
}

/// The canonical origin of the relay at `relay`, which a hub signs into
/// its proof so the proof is good at that relay only.
pub(crate) fn relay_origin(relay: &str) -> Result<String, ClientError> {
    canonical_origin(&ws_base(relay)?).map_err(|e| ClientError::BadUrl(e.to_string()))
}

/// Where the hub `hub_id` connects: `wss://<relay>/v1/hub/connect/<hub_id>`.
/// The id routes the connection (a relay may hand it to the one place that
/// holds that hub's state before reading a byte); the hub still proves its
/// key, bound to the relay's origin, never to this path.
pub fn hub_connect_url(relay: &str, hub_id: &HubId) -> Result<String, ClientError> {
    Ok(format!("{}{}", ws_base(relay)?, hub_connect_path(hub_id)))
}

/// Where a device opens a tunnel to `hub_id`: `wss://<relay>/v1/tunnel/<hub_id>`.
pub fn tunnel_url(relay: &str, hub_id: &HubId) -> Result<String, ClientError> {
    Ok(format!("{}{}", ws_base(relay)?, tunnel_path(hub_id)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schemes_map_to_websocket() {
        assert_eq!(ws_base("https://pill.link").unwrap(), "wss://pill.link");
        assert_eq!(ws_base("https://pill.link/").unwrap(), "wss://pill.link");
        assert_eq!(ws_base("HTTP://127.0.0.1:8080").unwrap(), "ws://127.0.0.1:8080");
        assert_eq!(
            ws_base("wss://relay.example.com/base").unwrap(),
            "wss://relay.example.com/base"
        );
        let id = HubId::parse(&"b".repeat(32)).unwrap();
        assert_eq!(
            hub_connect_url("https://pill.link", &id).unwrap(),
            format!("wss://pill.link/v1/hub/connect/{id}")
        );
        assert_eq!(
            hub_connect_url("http://127.0.0.1:8787/", &id).unwrap(),
            format!("ws://127.0.0.1:8787/v1/hub/connect/{id}")
        );
        assert_eq!(
            tunnel_url("https://pill.link", &id).unwrap(),
            format!("wss://pill.link/v1/tunnel/{id}")
        );
    }

    #[test]
    fn relay_origins_are_canonical() {
        assert_eq!(relay_origin("https://Pill.Link/").unwrap(), "https://pill.link");
        assert_eq!(
            relay_origin("wss://relay.example.com:443/base").unwrap(),
            "https://relay.example.com"
        );
        assert_eq!(relay_origin("http://127.0.0.1:8080").unwrap(), "http://127.0.0.1:8080");
        assert!(relay_origin("https://user@pill.link").is_err());
    }

    #[test]
    fn bad_addresses_are_refused() {
        for bad in [
            "pill.link",
            "ftp://pill.link",
            "https://",
            "https:///x",
            "https://a?b",
            "https://a#b",
        ] {
            assert!(ws_base(bad).is_err(), "{bad}");
        }
    }
}
