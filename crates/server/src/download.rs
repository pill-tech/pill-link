//! `/d/{hub_id}/{token}[/{filename}]`: a one-shot file download, answered
//! by the hub through its relay connection (`docs/protocol.md`,
//! "Downloads"). Plain HTTP, not end-to-end encrypted, for whoever holds
//! the link: served on the downloads origin when one is set, else on the
//! relay's own, always as an attachment nothing can run. With one set, any
//! other host serves no byte of a download: it answers 307 to the downloads
//! origin ([`Config::downloads_redirect_relay_origin`]) or 404.
//!
//! On the wire it is a card stream (`CardOpen` with a `/d` path), streamed
//! through the same window, budget and per-hub cap as cards
//! ([`CardState`]): a file of gigabytes holds no more than a window at the
//! relay. Only its limits differ: [`Config::max_download_bytes`] and
//! [`Config::download_lifetime`].
//!
//! The order: the per-address card rate first (before the hub id is read),
//! the method, the request's shape, where it was asked, the hub, then a
//! stream to the hub. A redirect never reaches the hub, so a one-shot link is
//! not spent on it.
//!
//! [`Config::downloads_redirect_relay_origin`]: crate::Config::downloads_redirect_relay_origin
//! [`Config::max_download_bytes`]: crate::Config::max_download_bytes
//! [`Config::download_lifetime`]: crate::Config::download_lifetime

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use pill_link_protocol::card::{CardRequestHead, MAX_CARD_HEAD, MAX_CARD_HEADER_VALUE, MAX_CARD_QUERY};
use pill_link_protocol::download::{
    DOWNLOAD_ALLOW, DOWNLOAD_REQUEST_HEADERS, DOWNLOAD_RETRY_AFTER_S, DOWNLOAD_SECURITY_HEADERS, DOWNLOAD_WINDOW,
    DownloadRefusal, download_answer_headers, download_method_allowed, parse_download_path,
};
use pill_link_protocol::{HubId, close};

use crate::card::{CardBody, CardSlot, CardState, HeadFailure, Stream, host_is, with_retry_after};
use crate::http::client_ip;
use crate::metrics::Metrics;
use crate::relay::{HubHandle, OpenError, Relay};

/// Puts the download security headers on `headers`, over anything there.
fn secure(headers: &mut HeaderMap) {
    for (name, value) in DOWNLOAD_SECURITY_HEADERS {
        headers.insert(HeaderName::from_static(name), HeaderValue::from_static(value));
    }
}

/// One of the relay's own answers to a download request: plain text, the
/// download security headers.
fn own(relay: &Relay, status: StatusCode, body: &'static str) -> Response {
    Metrics::inc(&relay.metrics.downloads_refused_total);
    let mut response = (status, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], body).into_response();
    secure(response.headers_mut());
    response
}

/// A download path the relay does not serve, or a host it serves none on: 404.
pub(crate) fn not_found(relay: &Relay) -> Response {
    own(relay, StatusCode::NOT_FOUND, "not found\n")
}

/// 307 to a download on the downloads origin. `downloads` is the configured
/// origin and `path` a raw path [`parse_download_path`] took, so the target
/// is never the caller's to choose. No body, and no query (it means nothing
/// to a download).
fn redirect(relay: &Relay, downloads: &str, path: &str) -> Response {
    let Ok(to) = HeaderValue::from_str(&format!("{downloads}{path}")) else {
        return not_found(relay);
    };
    Metrics::inc(&relay.metrics.downloads_redirected_total);
    let mut response = (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, to)]).into_response();
    secure(response.headers_mut());
    response
}

/// The credit a hub gets toward the relay on a download stream: a quarter of
/// what its open downloads were not promised of its card share (`promised`:
/// their windows, added up), at most [`DOWNLOAD_WINDOW`] (2 MiB) and never
/// less than the relay's `window` (what cards get). At the default 2 MiB
/// share one alone gets 512 KiB, the next 384 KiB, then 288 KiB, down to
/// 64 KiB (from an 8 MiB share: 2 MiB, 1.5 MiB, as on Cloudflare). The first
/// 11 fit the share in full however slowly they are read, so slow callers
/// do not cut each other off.
pub(crate) fn download_window(config: &crate::Config, promised: usize) -> u32 {
    let left = config.card_buffer_per_hub.saturating_sub(promised);
    let quarter = u32::try_from(left / 4).unwrap_or(u32::MAX);
    config.window.max(DOWNLOAD_WINDOW).min(quarter).max(config.window)
}

/// A download's window, counted among its hub's until dropped (when its
/// caller has read the last of it, or it is cut off).
pub(crate) struct WindowShare {
    hub: Arc<HubHandle>,
    window: u32,
}

impl WindowShare {
    /// The window of one more download on `hub` ([`download_window`]),
    /// counted at once: two opened together never both take the same room.
    // `fetch_update` is deprecated for `try_update`, which Rust 1.88 (`rust-version`) lacks.
    #[allow(deprecated)]
    fn take(hub: &Arc<HubHandle>, config: &crate::Config) -> Self {
        let mut window = 0;
        let _ = hub
            .download_windows
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |promised| {
                window = download_window(config, promised);
                Some(promised + window as usize)
            });
        WindowShare {
            hub: hub.clone(),
            window,
        }
    }
}

impl Drop for WindowShare {
    fn drop(&mut self) {
        self.hub
            .download_windows
            .fetch_sub(self.window as usize, Ordering::SeqCst);
    }
}

/// The hub is not connected, or takes no downloads: 503, try again shortly.
fn offline(relay: &Relay) -> Response {
    with_retry_after(
        own(
            relay,
            StatusCode::SERVICE_UNAVAILABLE,
            "this Pill Hub is offline; try again shortly\n",
        ),
        DOWNLOAD_RETRY_AFTER_S,
    )
}

/// The hub is at its cap: 503, try again shortly.
fn busy(relay: &Relay) -> Response {
    with_retry_after(
        own(
            relay,
            StatusCode::SERVICE_UNAVAILABLE,
            "this Pill Hub is busy; try again shortly\n",
        ),
        DOWNLOAD_RETRY_AFTER_S,
    )
}

/// The request headers passed to the hub: `range` and `if-range` only (each
/// header's lines joined with `, `), at most [`MAX_CARD_HEADER_VALUE`]
/// bytes. Never a cookie, credential, referrer or origin.
fn forwarded_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for name in DOWNLOAD_REQUEST_HEADERS {
        let values: Option<Vec<&str>> = headers.get_all(*name).iter().map(|v| v.to_str().ok()).collect();
        let Some(values) = values.filter(|v| !v.is_empty()) else {
            continue;
        };
        let value = values.join(", ");
        if value.len() <= MAX_CARD_HEADER_VALUE {
            out.push(((*name).to_owned(), value));
        }
    }
    out
}

/// `/d/{*rest}`, any method.
pub(crate) async fn download(
    State(relay): State<Arc<Relay>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    let ip = client_ip(&relay.config, request.headers(), peer);
    if !relay.rate_card.check(&ip) {
        Metrics::inc(&relay.metrics.rate_limited_total);
        return with_retry_after(own(&relay, StatusCode::TOO_MANY_REQUESTS, "too many requests\n"), 60);
    }
    let (parts, _) = request.into_parts();
    let method = parts.method.as_str();
    if !download_method_allowed(method) {
        let mut response = own(&relay, StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n");
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static(DOWNLOAD_ALLOW));
        return response;
    }
    let Some(target) = parse_download_path(parts.uri.path()) else {
        return own(&relay, StatusCode::NOT_FOUND, "not found\n");
    };
    let Ok(hub_id) = HubId::parse(target.hub_id) else {
        return own(&relay, StatusCode::NOT_FOUND, "not found\n");
    };
    // Bounded, then never passed on: a link's secret is its path, and a
    // cache-buster must not change what the hub serves.
    if parts.uri.query().unwrap_or("").len() > MAX_CARD_QUERY {
        return own(&relay, StatusCode::URI_TOO_LONG, "query too long\n");
    }
    let served_at = match (&relay.config.downloads_origin, relay.config.downloads_origin()) {
        (None, _) => relay.origin().to_owned(),
        (Some(_), Some(downloads)) if host_is(&downloads, relay.origin(), &parts.headers) => downloads,
        (Some(_), Some(downloads)) if relay.config.downloads_redirect_relay_origin => {
            return redirect(&relay, &downloads, parts.uri.path());
        }
        // Set, but not here (or unusable, which `Config::validate` refuses):
        // never a file from the relay's own origin.
        (Some(_), _) => return not_found(&relay),
    };
    let is_head = parts.method == axum::http::Method::HEAD;
    let head = CardRequestHead {
        method: method.to_owned(),
        token: target.token.to_owned(),
        path: target.subpath(),
        query: String::new(),
        origin: served_at,
        headers: forwarded_headers(&parts.headers),
    };
    let Ok(head) = serde_json::to_vec(&head) else {
        return own(&relay, StatusCode::BAD_REQUEST, "bad request\n");
    };
    if head.len() > MAX_CARD_HEAD {
        return own(
            &relay,
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "request head too large\n",
        );
    }

    let Some(hub) = relay.hub(&hub_id).filter(|h| h.downloads.load(Ordering::SeqCst)) else {
        return offline(&relay);
    };
    if !hub.open_rate.check(&()) {
        Metrics::inc(&relay.metrics.rate_limited_total);
        return busy(&relay);
    }
    // A place among the hub's open cards (downloads count as cards), then
    // the request's share of the card budget, then the stream.
    let Some(slot) = CardSlot::take(&hub, relay.config.cards_per_hub()) else {
        return busy(&relay);
    };
    let frame_len = pill_link_protocol::frame::HEADER_LEN + 8 + head.len();
    let Some(charge) = relay.try_charge_card(&hub, u32::try_from(frame_len).unwrap_or(u32::MAX)) else {
        Metrics::inc(&relay.metrics.buffer_full_total);
        return busy(&relay);
    };
    // More than a card's: a file moves a window per round trip.
    let share = WindowShare::take(&hub, &relay.config);
    let window = share.window;
    let slot = slot.with_window(share);
    let opened = match hub.open_card(
        relay.config.max_streams_per_hub,
        window,
        relay.now_ms(),
        Bytes::from(head),
        Bytes::new(),
        charge,
    ) {
        Ok(parts) => parts,
        Err(OpenError::TooMany) => return busy(&relay),
        Err(OpenError::Gone) => return offline(&relay),
    };
    Metrics::inc(&relay.metrics.downloads_total);
    let max = relay.config.max_download_bytes;
    let state = CardState::new(
        &relay,
        &hub,
        opened,
        slot,
        relay.config.download_lifetime,
        max,
        Stream::Download,
    );
    // From here, dropping the request (the caller went away) ends the stream.
    let body = CardBody(state.clone());

    let (status, answer) = match state.first_head().await {
        Ok(first) => first,
        Err(HeadFailure::Timeout) => {
            return own(&relay, StatusCode::GATEWAY_TIMEOUT, "the hub did not answer in time\n");
        }
        Err(HeadFailure::Bad) => return own(&relay, StatusCode::BAD_GATEWAY, "bad answer from the hub\n"),
        Err(HeadFailure::Gone) => return own(&relay, StatusCode::BAD_GATEWAY, "the hub did not answer\n"),
    };
    let headers = match download_answer_headers(&answer, max, target.filename) {
        Ok(headers) => headers,
        Err(DownloadRefusal::TooLarge) => {
            state.end(close::LIMIT, "download body too large");
            return own(
                &relay,
                StatusCode::BAD_GATEWAY,
                "the file is too large for this relay\n",
            );
        }
    };

    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    let out = response.headers_mut();
    for (name, value) in &headers {
        if let (Ok(name), Ok(value)) = (HeaderName::try_from(name.as_str()), HeaderValue::from_str(value)) {
            out.append(name, value);
        }
    }
    secure(out);
    if !is_head && matches!(status, 204 | 205 | 304) {
        // A GET answered without a body claims no length for one; HEAD
        // keeps the file's.
        out.remove(header::CONTENT_LENGTH);
    }
    if is_head || matches!(status, 204 | 205 | 304) {
        // No body is ever sent: whatever the hub sends is dropped, and the
        // stream ends here rather than waiting on the hub's Close.
        state.end(close::NORMAL, "");
        return response;
    }
    *response.body_mut() = body.stream();
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_range_and_if_range_reach_the_hub() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("cookie", "sid=1"),
            ("authorization", "Bearer x"),
            ("referer", "https://evil.example"),
            ("origin", "https://evil.example"),
            ("user-agent", "curl/8"),
            ("accept", "*/*"),
            ("if-range", "\"v3\""),
            ("range", "bytes=0-1023"),
        ] {
            headers.append(HeaderName::from_static(name), HeaderValue::from_static(value));
        }
        assert_eq!(
            forwarded_headers(&headers),
            vec![
                ("range".to_owned(), "bytes=0-1023".to_owned()),
                ("if-range".to_owned(), "\"v3\"".to_owned()),
            ]
        );
        headers.append(header::RANGE, HeaderValue::from_static("bytes=2048-"));
        assert_eq!(forwarded_headers(&headers)[0].1, "bytes=0-1023, bytes=2048-");
        let mut long = HeaderMap::new();
        long.insert(
            header::RANGE,
            HeaderValue::from_str(&"1".repeat(MAX_CARD_HEADER_VALUE + 1)).unwrap(),
        );
        assert!(forwarded_headers(&long).is_empty());
        assert!(forwarded_headers(&HeaderMap::new()).is_empty());
    }

    #[test]
    fn a_download_alone_gets_at_most_a_quarter_of_the_hubs_card_share() {
        let download_window = |config: &crate::Config| super::download_window(config, 0);
        // The default 2 MiB share: 512 KiB.
        let defaults = crate::Config::default();
        assert_eq!(defaults.card_buffer_per_hub, 2 * 1024 * 1024);
        assert_eq!(download_window(&defaults), 512 * 1024);
        assert!(download_window(&defaults) > defaults.window);
        // An 8 MiB share or more: the whole 2 MiB.
        for share in [8 * 1024 * 1024, 16 * 1024 * 1024] {
            let big = crate::Config {
                card_buffer_per_hub: share,
                card_buffer_budget: 16 * 1024 * 1024,
                ..crate::Config::default()
            };
            assert_eq!(download_window(&big), 2 * 1024 * 1024, "{share}");
        }
        // A smaller share: a quarter of it, but never less than a card's window.
        let small = crate::Config {
            card_buffer_per_hub: 1200 * 1024,
            ..crate::Config::default()
        };
        assert_eq!(download_window(&small), 300 * 1024);
        let tiny = crate::Config {
            card_buffer_per_hub: 100 * 1024,
            ..crate::Config::default()
        };
        assert_eq!(download_window(&tiny), tiny.window);
        let wide = crate::Config {
            window: 4 * 1024 * 1024,
            card_buffer_per_hub: 16 * 1024 * 1024,
            card_buffer_budget: 16 * 1024 * 1024,
            ..crate::Config::default()
        };
        assert_eq!(download_window(&wide), 4 * 1024 * 1024);
    }

    #[test]
    fn downloads_open_at_once_share_the_hubs_card_share() {
        const KIB: usize = 1024;
        let defaults = crate::Config::default();
        let large = crate::Config {
            card_buffer_per_hub: 8 * 1024 * KIB,
            card_buffer_budget: 16 * 1024 * KIB,
            window: 256 * 1024,
            ..crate::Config::default()
        };
        // As the Cloudflare relay's downloadWindow, whose budget and floor `large` has.
        for (config, first) in [(&defaults, [512, 384, 288, 216]), (&large, [2048, 1536, 1152, 864])] {
            let (hub, _out) = HubHandle::new(
                HubId::parse(&"a".repeat(32)).unwrap(),
                1,
                16,
                crate::Rate::UNLIMITED,
                1024,
                config.card_buffer_per_hub,
            );
            let mut open: Vec<WindowShare> = (0..11).map(|_| WindowShare::take(&hub, config)).collect();
            let windows: Vec<usize> = open.iter().map(|s| s.window as usize).collect();
            assert_eq!(windows[..4], first.map(|k| k * KIB));
            assert!(windows.is_sorted_by(|a, b| a >= b), "{windows:?}");
            assert_eq!(windows[10], config.window as usize, "never below a card's");
            let promised: usize = windows.iter().sum();
            assert_eq!(hub.download_windows.load(Ordering::SeqCst), promised);
            assert!(promised <= config.card_buffer_per_hub, "11 fit it in full: {promised}");
            // Past the share: still a card's window.
            open.extend((0..9).map(|_| WindowShare::take(&hub, config)));
            assert_eq!(open[19].window, config.window);
            // Given back as they end.
            open.clear();
            assert_eq!(hub.download_windows.load(Ordering::SeqCst), 0);
            assert_eq!(WindowShare::take(&hub, config).window as usize, first[0] * KIB);
        }
    }

    #[test]
    fn the_security_headers_go_on_over_anything() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=60"));
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src *"),
        );
        secure(&mut headers);
        assert_eq!(headers[header::CACHE_CONTROL], "private, no-store, no-transform");
        assert_eq!(
            headers[header::CONTENT_SECURITY_POLICY],
            "sandbox; default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        );
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
        assert_eq!(headers["x-robots-tag"], "noindex, nofollow");
        assert_eq!(headers.get_all(header::CACHE_CONTROL).iter().count(), 1);
    }
}
