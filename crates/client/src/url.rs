use pill_link_protocol::{HUB_CONNECT_PATH, HubId, tunnel_path};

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

/// Where a hub connects: `wss://<relay>/v1/hub/connect`.
pub fn hub_connect_url(relay: &str) -> Result<String, ClientError> {
    Ok(format!("{}{HUB_CONNECT_PATH}", ws_base(relay)?))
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
        assert_eq!(
            hub_connect_url("https://pill.link").unwrap(),
            "wss://pill.link/v1/hub/connect"
        );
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
