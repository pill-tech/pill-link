//! Plain HTTP: health, hub status, pairing and secret-intake links, metrics.
//! Cards are in `card.rs`.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Redirect, Response};
use pill_link_protocol::HubId;
use pill_link_protocol::upgrade::CARRIES_HEADER;
use serde_json::json;
use subtle::ConstantTimeEq;

use crate::config::Config;
use crate::limit::ip_key;
use crate::metrics::Metrics;
use crate::relay::Relay;

/// The key the caller is limited by: its address (the proxy's header when
/// one is configured and holds an address, else the peer), with IPv6 cut
/// to its /64 ([`ip_key`]).
pub(crate) fn client_ip(config: &Config, headers: &HeaderMap, peer: SocketAddr) -> IpAddr {
    ip_key(raw_client_ip(config, headers, peer))
}

fn raw_client_ip(config: &Config, headers: &HeaderMap, peer: SocketAddr) -> IpAddr {
    config
        .client_ip_header
        .as_ref()
        // The last line of the header, never an earlier one: a proxy that
        // adds its own line (HAProxy's `option forwardfor`) puts it after
        // any line the client sent. An unreadable last line means the peer,
        // not a fallback to a line the client may have written.
        .and_then(|name| headers.get_all(name).iter().next_back())
        .and_then(|value| value.to_str().ok())
        // X-Forwarded-For style lists: the last hop is the one the trusted
        // proxy added.
        .and_then(|value| value.rsplit(',').next())
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or_else(|| peer.ip())
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

pub(crate) async fn root() -> impl IntoResponse {
    "pill-link relay: end-to-end encrypted tunnels for self-hosted Pill hubs. https://github.com/pill-tech/pill-link\n"
}

pub(crate) async fn healthz(State(relay): State<Arc<Relay>>) -> Response {
    no_store(
        Json(json!({
            "ok": !relay.shutting_down(),
            "version": env!("CARGO_PKG_VERSION"),
            "protocol": pill_link_protocol::PROTOCOL_VERSION,
            "hubs": relay.hubs_online(),
            "tunnels": relay.tunnels_open(),
        }))
        .into_response(),
    )
}

pub(crate) async fn status(
    State(relay): State<Arc<Relay>>,
    Path(raw): Path<String>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let mut response = status_inner(&relay, &raw, client_ip(&relay.config, &headers, peer));
    // Readable from the Pill web app on any origin; carries no credentials.
    response
        .headers_mut()
        .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    // A browser reads no header of a WebSocket upgrade: here is where a web
    // client learns that this relay takes a hello in one.
    response
        .headers_mut()
        .insert(CARRIES_HEADER, HeaderValue::from_static("1"));
    response.headers_mut().insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static(CARRIES_HEADER),
    );
    no_store(response)
}

fn status_inner(relay: &Relay, raw: &str, ip: IpAddr) -> Response {
    if !relay.rate_status.check(&ip) {
        Metrics::inc(&relay.metrics.rate_limited_total);
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({ "error": "rate limited" }))).into_response();
    }
    let Ok(hub_id) = HubId::parse(raw) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "bad hub id" }))).into_response();
    };
    Json(json!({ "online": relay.hub(&hub_id).is_some() })).into_response()
}

/// The relay's own origin, for links it hands out.
fn origin(config: &Config, headers: &HeaderMap) -> String {
    if let Some(url) = &config.public_url {
        return pill_link_protocol::parse_origin(url).unwrap_or_else(|_| url.clone());
    }
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("localhost");
    let host: String = host
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
        .collect();
    let local = host.starts_with("localhost") || host.starts_with("127.") || host.starts_with("[::1]");
    format!("{}://{host}", if local { "http" } else { "https" })
}

fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `/pair/{hub_id}`: where a pairing link through the relay lands. The
/// fragment (`#k=<hub_key>&t=<token>`) never reaches the relay. A browser
/// keeps it across the redirect to the Pill app, which reads it there.
/// Limited per address before the id is read, one that is not UTF-8 included
/// (as [`secret`]).
pub(crate) async fn pair(
    State(relay): State<Arc<Relay>>,
    raw: Result<Path<String>, PathRejection>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !relay.rate_pair.check(&client_ip(&relay.config, &headers, peer)) {
        Metrics::inc(&relay.metrics.rate_limited_total);
        return no_store((StatusCode::TOO_MANY_REQUESTS, "too many pairing requests").into_response());
    }
    let Some(Ok(hub_id)) = raw.ok().map(|Path(raw)| HubId::parse(&raw)) else {
        return (StatusCode::BAD_REQUEST, "bad hub id").into_response();
    };
    let relay_origin = origin(&relay.config, &headers);
    let mut response = match &relay.config.app_url {
        Some(app) => {
            let separator = if app.contains('?') { '&' } else { '?' };
            let to = format!("{app}{separator}relay={}&hub={hub_id}", percent_encode(&relay_origin));
            Redirect::to(&to).into_response()
        }
        None => Html(format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>Pair with Pill</title><style>body{{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1.5rem;color:#1a1a1a}}\
@media(prefers-color-scheme:dark){{body{{background:#111;color:#eee}}}}code{{word-break:break-all}}</style></head>\
<body><h1>Open this link in Pill</h1><p>This is a pairing link for a Pill hub reached through <code>{origin}</code>. \
Open it in the Pill app on the screen you want to pair.</p><p><small>Hub <code>{hub_id}</code></small></p></body></html>",
            origin = relay_origin,
        ))
        .into_response(),
    };
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
    );
    no_store(response)
}

/// The secret-intake link's pages: nothing may load, run, submit, frame or
/// leak a referrer. The fallback page has no style, script or form at all.
const SECRET_CSP: &str = "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// `base` with `segment` appended to its path and `query` to its query
/// (which it may already have).
fn join_redirect(base: &str, segment: &str, query: &str) -> String {
    let (path, own) = base.split_once('?').unwrap_or((base, ""));
    let path = path.trim_end_matches('/');
    if own.is_empty() {
        format!("{path}/{segment}?{query}")
    } else {
        format!("{path}/{segment}?{own}&{query}")
    }
}

/// Where `/secret/{hub_id}` sends a browser: the secrets origin as
/// `<secrets_url>/{hub_id}?relay=…`, else the Pill web app's
/// `<app_url>/secret?relay=…&hub=…`, else nowhere (the fallback page).
/// Both URLs are checked plain at start ([`Config::validate`]): no
/// fragment, which would replace the link's own `#k=…&t=…`.
fn secret_redirect(config: &Config, relay_origin: &str, hub_id: &HubId) -> Option<String> {
    let relay = percent_encode(relay_origin);
    if let Some(secrets) = &config.secrets_url {
        return Some(join_redirect(secrets, hub_id.as_str(), &format!("relay={relay}")));
    }
    config
        .app_url
        .as_deref()
        .map(|app| join_redirect(app, "secret", &format!("relay={relay}&hub={hub_id}")))
}

fn secret_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(SECRET_CSP));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert("x-robots-tag", HeaderValue::from_static("noindex, nofollow"));
    no_store(response)
}

/// `/secret/{hub_id}`: where a zero-knowledge secret-intake link through the
/// relay lands (`<relay>/secret/<hub_id>#k=<hub_key>&t=<token>`). The
/// fragment never reaches the relay; a browser keeps it across the 303 to
/// the form. Limited per address before the id is read. Never claimed by
/// the mobile apps, so an unpaired phone opens the web form in its browser.
///
/// The path is taken as a `Result`: a segment that is not UTF-8 once
/// decoded (`/secret/%FF`) still spends the caller's allowance and gets
/// this route's 400 and headers, not axum's bare rejection.
pub(crate) async fn secret(
    State(relay): State<Arc<Relay>>,
    raw: Result<Path<String>, PathRejection>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let raw = raw.ok().map(|Path(raw)| raw);
    secret_headers(secret_inner(&relay, raw.as_deref(), &headers, peer))
}

fn secret_inner(relay: &Relay, raw: Option<&str>, headers: &HeaderMap, peer: SocketAddr) -> Response {
    if !relay.rate_secret.check(&client_ip(&relay.config, headers, peer)) {
        Metrics::inc(&relay.metrics.rate_limited_total);
        return (StatusCode::TOO_MANY_REQUESTS, "too many requests").into_response();
    }
    let Some(Ok(hub_id)) = raw.map(HubId::parse) else {
        return (StatusCode::BAD_REQUEST, "bad hub id").into_response();
    };
    let relay_origin = origin(&relay.config, headers);
    if let Some(to) = secret_redirect(&relay.config, &relay_origin, &hub_id) {
        return Redirect::to(&to).into_response();
    }
    Html(format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<meta name=\"color-scheme\" content=\"light dark\"><meta name=\"robots\" content=\"noindex,nofollow\"><title>Pill secret link</title></head>\
<body><h1>This relay has no secret form</h1><p>This link asks for a secret for a Pill hub reached through <code>{relay_origin}</code>, \
but this relay is not set up to open the form. Nothing was sent. Ask for a new link.</p><p><small>Hub <code>{hub_id}</code></small></p></body></html>"
    ))
    .into_response()
}

pub(crate) async fn metrics(State(relay): State<Arc<Relay>>, headers: HeaderMap) -> Response {
    let Some(token) = &relay.config.metrics_token else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let presented = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if !bool::from(presented.as_bytes().ct_eq(token.as_bytes())) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let body = relay
        .metrics
        .render(relay.hubs_online(), relay.tunnels_open(), relay.buffered_bytes());
    no_store(([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], body).into_response())
}

/// Whether a request reached the relay over HTTPS: the relay's public URL
/// is `https://`, or the proxy in front says so.
fn over_https(config: &Config, headers: &HeaderMap) -> bool {
    config.public_url.as_deref().is_some_and(|u| u.starts_with("https://"))
        || headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("https"))
}

/// The `Strict-Transport-Security` value: a year, and subdomains only when
/// asked for (it would bind every subdomain of the relay's host to HTTPS).
fn hsts(config: &Config) -> HeaderValue {
    if config.hsts_include_subdomains {
        HeaderValue::from_static("max-age=31536000; includeSubDomains")
    } else {
        HeaderValue::from_static("max-age=31536000")
    }
}

/// Headers on every answer.
pub(crate) async fn security_headers(State(relay): State<Arc<Relay>>, request: Request, next: Next) -> Response {
    let https = over_https(&relay.config, request.headers());
    // A card's own `frame-ancestors` lets the Pill app frame it: no
    // `X-Frame-Options`, which would forbid that in older browsers.
    let card = request.uri().path().starts_with("/c/");
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    if !card {
        headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    }
    if https {
        headers.insert(header::STRICT_TRANSPORT_SECURITY, hsts(&relay.config));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_ip_uses_the_configured_header_only() {
        let peer: SocketAddr = "10.1.1.1:5000".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("fly-client-ip", HeaderValue::from_static("203.0.113.9"));
        headers.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.1, 203.0.113.7"));

        let mut config = Config::default();
        assert_eq!(client_ip(&config, &headers, peer), peer.ip());

        config.client_ip_header = Some("fly-client-ip".parse().unwrap());
        assert_eq!(
            client_ip(&config, &headers, peer),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );

        config.client_ip_header = Some("x-forwarded-for".parse().unwrap());
        assert_eq!(
            client_ip(&config, &headers, peer),
            "203.0.113.7".parse::<IpAddr>().unwrap()
        );

        headers.insert("x-forwarded-for", HeaderValue::from_static("garbage"));
        assert_eq!(client_ip(&config, &headers, peer), peer.ip());
    }

    #[test]
    fn client_ip_reads_the_last_header_line_never_an_earlier_one() {
        let peer: SocketAddr = "10.1.1.1:5000".parse().unwrap();
        let config = Config {
            client_ip_header: Some("x-forwarded-for".parse().unwrap()),
            ..Config::default()
        };
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();

        // The client's own line first, the proxy's line after it.
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", HeaderValue::from_static("198.51.100.66"));
        headers.append("x-forwarded-for", HeaderValue::from_static("203.0.113.7"));
        assert_eq!(client_ip(&config, &headers, peer), ip("203.0.113.7"));

        // A multi-hop last line: its last entry.
        let mut headers = HeaderMap::new();
        headers.append(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.66, 198.51.100.67"),
        );
        headers.append("x-forwarded-for", HeaderValue::from_static("192.0.2.1, 203.0.113.8"));
        assert_eq!(client_ip(&config, &headers, peer), ip("203.0.113.8"));

        // An unreadable last line means the peer, not the earlier line.
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", HeaderValue::from_static("198.51.100.66"));
        headers.append("x-forwarded-for", HeaderValue::from_static("not-an-address"));
        assert_eq!(client_ip(&config, &headers, peer), peer.ip());
    }

    #[test]
    fn client_ip_is_cut_to_its_64() {
        let peer: SocketAddr = "[2001:db8:1:2:3:4:5:6]:5000".parse().unwrap();
        assert_eq!(
            client_ip(&Config::default(), &HeaderMap::new(), peer),
            "2001:db8:1:2::".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn hsts_only_over_https() {
        let mut config = Config::default();
        let mut headers = HeaderMap::new();
        assert!(!over_https(&config, &headers));
        headers.insert("x-forwarded-proto", HeaderValue::from_static("HTTPS"));
        assert!(over_https(&config, &headers));
        headers.insert("x-forwarded-proto", HeaderValue::from_static("http"));
        assert!(!over_https(&config, &headers));
        config.public_url = Some("https://pill.link".into());
        assert!(over_https(&config, &headers));
    }

    #[test]
    fn hsts_leaves_subdomains_alone_unless_asked() {
        let mut config = Config::default();
        assert_eq!(hsts(&config), "max-age=31536000");
        config.hsts_include_subdomains = true;
        assert_eq!(hsts(&config), "max-age=31536000; includeSubDomains");
    }

    #[test]
    fn origin_prefers_the_configured_url() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("relay.example.com"));
        let mut config = Config::default();
        assert_eq!(origin(&config, &headers), "https://relay.example.com");
        headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:8080"));
        assert_eq!(origin(&config, &headers), "http://127.0.0.1:8080");
        headers.insert(header::HOST, HeaderValue::from_static("evil.com\"><script>"));
        assert_eq!(origin(&config, &headers), "https://evil.comscript");
        config.public_url = Some("https://pill.link".into());
        assert_eq!(origin(&config, &headers), "https://pill.link");
    }

    #[test]
    fn join_redirect_keeps_the_base_path_and_query() {
        assert_eq!(
            join_redirect("https://a.example", "secret", "x=1"),
            "https://a.example/secret?x=1"
        );
        assert_eq!(
            join_redirect("https://a.example/p/", "secret", "x=1"),
            "https://a.example/p/secret?x=1"
        );
        assert_eq!(
            join_redirect("https://a.example/p?y=2", "h", "x=1"),
            "https://a.example/p/h?y=2&x=1"
        );
    }

    #[test]
    fn secret_redirect_prefers_the_secrets_url_then_the_app() {
        let hub = HubId::parse(&"a".repeat(32)).unwrap();
        let mut config = Config::default();
        assert_eq!(secret_redirect(&config, "https://pill.link", &hub), None);
        config.app_url = Some("https://app.pill.link".into());
        assert_eq!(
            secret_redirect(&config, "https://pill.link", &hub).unwrap(),
            format!("https://app.pill.link/secret?relay=https%3A%2F%2Fpill.link&hub={hub}")
        );
        config.secrets_url = Some("https://secrets.pill.link".into());
        assert_eq!(
            secret_redirect(&config, "https://pill.link", &hub).unwrap(),
            format!("https://secrets.pill.link/{hub}?relay=https%3A%2F%2Fpill.link")
        );
    }

    #[test]
    fn percent_encoding() {
        assert_eq!(percent_encode("https://pill.link:443"), "https%3A%2F%2Fpill.link%3A443");
    }
}
