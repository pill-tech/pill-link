//! `/c/{hub_id}/{token}[/subpath]`: a card, answered by the hub through
//! its relay connection (`docs/protocol.md`, "Cards"). Plain HTTP, not
//! end-to-end encrypted: cards are for whoever holds the link.
//!
//! The order matters: whether this relay serves cards at all, the
//! per-address card rate (before the hub id is even read), the cards
//! origin, the request's shape, the hub, then for an unlock the brute-force
//! guard, and only then a stream to the hub.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use pill_link_protocol::card::{
    BUSY_PAGE, CacheFacts, CardAuth, CardRequestHead, CardResponseHead, CardScope, CardSubpath, LOCKED_PAGE,
    MAX_CARD_BODY, MAX_CARD_HEAD, MAX_CARD_HEADER_VALUE, MAX_CARD_QUERY, MAX_CARD_RESPONSE, MAX_SET_COOKIES,
    OFFLINE_PAGE, allow_header, card_auth, card_csp, card_path, is_plain_length, is_private, method_allowed,
    must_not_store, parse_card_path, request_header_forwarded, response_header_allowed, rewrite_location,
    rewrite_set_cookie,
};
use pill_link_protocol::download::is_download_route;
use pill_link_protocol::frame::data_cost;
use pill_link_protocol::mcp::{McpRoute, parse_mcp_path};
use pill_link_protocol::{Frame, HubId, close};

use crate::config::{hostname, split_authority};
use crate::download::WindowShare;
use crate::http::client_ip;
use crate::limit::{UnlockAttempt, UnlockOutcome};
use crate::metrics::Metrics;
use crate::relay::{DeviceOut, Grant, HubHandle, OpenError, Relay, StreamParts};

/// The card CSP if the real one could not be a header value: nothing runs,
/// loads or connects.
const FALLBACK_CSP: &str = "sandbox; default-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none'";

/// The card security headers, on every card answer (the relay's own too).
/// `scope` is the card a hub's answer is for, where its scripts may connect
/// (`None` on the relay's own pages: `connect-src 'none'`).
fn card_headers(relay: &Relay, headers: &mut HeaderMap, scope: Option<&CardScope>) {
    // Never an answer without a CSP: a value the header refuses (it cannot
    // happen with a checked scope and app origin) falls back to the strictest.
    let csp = HeaderValue::from_str(&card_csp(relay.config.app_origin().as_deref(), scope))
        .unwrap_or_else(|_| HeaderValue::from_static(FALLBACK_CSP));
    headers.insert(header::CONTENT_SECURITY_POLICY, csp);
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert("x-robots-tag", HeaderValue::from_static("noindex, nofollow"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
}

/// One of the relay's own answers to a card request: never cached.
fn own(relay: &Relay, status: StatusCode, body: &'static str, html: bool) -> Response {
    Metrics::inc(&relay.metrics.cards_refused_total);
    let kind = if html {
        "text/html; charset=utf-8"
    } else {
        "text/plain; charset=utf-8"
    };
    let mut response = (status, [(header::CONTENT_TYPE, kind)], body).into_response();
    card_headers(relay, response.headers_mut(), None);
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

pub(crate) fn with_retry_after(mut response: Response, secs: u64) -> Response {
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(secs.max(1)));
    response
}

fn offline(relay: &Relay) -> Response {
    with_retry_after(own(relay, StatusCode::SERVICE_UNAVAILABLE, OFFLINE_PAGE, true), 30)
}

fn busy(relay: &Relay) -> Response {
    with_retry_after(own(relay, StatusCode::SERVICE_UNAVAILABLE, BUSY_PAGE, true), 30)
}

/// Whether a request's `Host` is on the host of the canonical `origin`, a
/// user-content origin that must never answer the relay's own routes
/// ([`user_content_hosts_only`]). The fully qualified form (`host.`) is the
/// same host. An origin with no port of its own has its hostname on every
/// port. One that names a port, or shares its hostname with the relay's own
/// origin (`relay`; then only the port tells them apart), is matched with its
/// port.
pub(crate) fn host_is(origin: &str, relay: &str, headers: &HeaderMap) -> bool {
    let Some(host) = headers.get(header::HOST).and_then(|h| h.to_str().ok()) else {
        return false;
    };
    let host = host.trim().to_ascii_lowercase();
    let (name, port) = split_authority(&host);
    let name = name.strip_suffix('.').unwrap_or(name);
    let Some((scheme, authority)) = origin.split_once("://") else {
        return false;
    };
    let (want, want_port) = split_authority(authority);
    if name != want {
        return false;
    }
    if want_port.is_none() && hostname(relay).as_deref() != Some(want) {
        return true;
    }
    let default_port = if scheme == "https" { "443" } else { "80" };
    port.unwrap_or(default_port) == want_port.unwrap_or(default_port)
}

/// Whether a request for `path` is for a user-content host that does not
/// answer it. With a cards origin set, that host answers nothing but cards
/// and `/healthz`; with a downloads origin set, that one nothing but
/// downloads and `/healthz`; with an authorize origin set, that one nothing
/// but MCP authorization pages and `/healthz`.
fn refused_on_its_host(relay: &Relay, headers: &HeaderMap, path: &str) -> bool {
    let on = |origin: Option<String>| origin.is_some_and(|origin| host_is(&origin, relay.origin(), headers));
    let on_cards = on(relay.config.cards_origin());
    let on_downloads = on(relay.config.downloads_origin());
    let on_authorize = on(relay.config.mcp_authorize_origin());
    let answers = (on_cards && path.starts_with("/c/"))
        || (on_downloads && is_download_route(path))
        || (on_authorize && parse_mcp_path(path).is_some_and(|p| p.route == McpRoute::Authorize))
        || path == "/healthz";
    (on_cards || on_downloads || on_authorize) && !answers
}

/// Keeps the cards, downloads and authorize origins to what hubs serve, which never
/// shares an origin with the relay's own pages.
pub(crate) async fn user_content_hosts_only(State(relay): State<Arc<Relay>>, request: Request, next: Next) -> Response {
    let path = request.uri().path();
    if refused_on_its_host(&relay, request.headers(), path) {
        // A download's 404 still carries the download headers.
        if is_download_route(path) {
            return crate::download::not_found(&relay);
        }
        return (StatusCode::NOT_FOUND, "not found\n").into_response();
    }
    next.run(request).await
}

/// Takes back a pre-charged unlock if the request ends before the hub said
/// how it went.
struct Charged<'a> {
    relay: &'a Relay,
    attempt: Option<UnlockAttempt>,
}

impl Charged<'_> {
    fn settle(&mut self, outcome: UnlockOutcome) {
        if let Some(attempt) = self.attempt.take() {
            self.relay.card_guard.settle(attempt, outcome);
        }
    }
}

impl Drop for Charged<'_> {
    fn drop(&mut self) {
        self.settle(UnlockOutcome::Unknown);
    }
}

/// `/c/{*rest}`, any method.
pub(crate) async fn card(
    State(relay): State<Arc<Relay>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    // Cards are off unless this relay has a cards origin or opted in to
    // serving them on its own: nothing is read, limited or asked of a hub
    // for them then.
    if !relay.config.cards_enabled() {
        return own(&relay, StatusCode::NOT_FOUND, "not found\n", false);
    }
    let ip = client_ip(&relay.config, request.headers(), peer);
    if !relay.rate_card.check(&ip) {
        Metrics::inc(&relay.metrics.rate_limited_total);
        return with_retry_after(
            own(&relay, StatusCode::TOO_MANY_REQUESTS, "too many requests\n", false),
            60,
        );
    }
    let (parts, body) = request.into_parts();
    let path = parts.uri.path();
    let Some(card) = parse_card_path(path) else {
        return own(&relay, StatusCode::NOT_FOUND, "not found\n", false);
    };
    let Ok(hub_id) = HubId::parse(card.hub_id) else {
        return own(&relay, StatusCode::NOT_FOUND, "not found\n", false);
    };
    let query = parts.uri.query().unwrap_or("");
    let served_at = match relay.config.cards_origin() {
        Some(cards) if !host_is(&cards, relay.origin(), &parts.headers) => {
            let to = if query.is_empty() {
                format!("{cards}{path}")
            } else {
                format!("{cards}{path}?{query}")
            };
            let mut response = own(&relay, StatusCode::PERMANENT_REDIRECT, "", false);
            if let Ok(to) = HeaderValue::from_str(&to) {
                response.headers_mut().insert(header::LOCATION, to);
            }
            return response;
        }
        Some(cards) => cards,
        None => relay.origin().to_owned(),
    };
    let method = parts.method.as_str();
    if !method_allowed(method, card.kind) {
        let mut response = own(&relay, StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n", false);
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static(allow_header(card.kind)));
        return response;
    }
    if query.len() > MAX_CARD_QUERY {
        return own(&relay, StatusCode::URI_TOO_LONG, "query too long\n", false);
    }
    let post = parts.method == Method::POST;
    let is_head = parts.method == Method::HEAD;
    let body = if post {
        let declared = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        if declared.is_some_and(|n| n > MAX_CARD_BODY as u64) {
            return own(&relay, StatusCode::PAYLOAD_TOO_LARGE, "body too large\n", false);
        }
        match axum::body::to_bytes(body, MAX_CARD_BODY).await {
            Ok(bytes) => bytes,
            Err(_) => return own(&relay, StatusCode::PAYLOAD_TOO_LARGE, "body too large\n", false),
        }
    } else {
        Bytes::new()
    };
    let headers = forwarded_headers(&parts.headers);
    let cookie = parts.headers.contains_key(header::COOKIE);
    let head = CardRequestHead {
        method: method.to_owned(),
        token: card.token.to_owned(),
        path: card.subpath.to_owned(),
        query: query.to_owned(),
        origin: served_at.clone(),
        headers,
    };
    let Ok(head) = serde_json::to_vec(&head) else {
        return own(&relay, StatusCode::BAD_REQUEST, "bad request\n", false);
    };
    if head.len() > MAX_CARD_HEAD {
        return own(
            &relay,
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "request head too large\n",
            false,
        );
    }

    let Some(hub) = relay.hub(&hub_id).filter(|h| h.cards.load(Ordering::SeqCst)) else {
        return offline(&relay);
    };
    let unlock = card.kind == CardSubpath::Unlock;
    let mut charged = Charged {
        relay: &relay,
        attempt: None,
    };
    if unlock && post {
        match relay
            .card_guard
            .attempt(hub_id.as_str(), card.token, ip, relay.now_ms())
        {
            Ok(attempt) => charged.attempt = Some(attempt),
            Err(wait_ms) => {
                Metrics::inc(&relay.metrics.card_unlocks_held_total);
                let response = own(&relay, StatusCode::TOO_MANY_REQUESTS, LOCKED_PAGE, true);
                return with_retry_after(response, wait_ms.div_ceil(1000));
            }
        }
    }
    if !hub.open_rate.check(&()) {
        Metrics::inc(&relay.metrics.rate_limited_total);
        return busy(&relay);
    }
    // A place among the hub's open cards, then the request's share of the
    // card budget (a CardOpen may be far larger than a data frame), then
    // the stream.
    let Some(slot) = CardSlot::take(&hub, relay.config.cards_per_hub()) else {
        return busy(&relay);
    };
    let frame_len = pill_link_protocol::frame::HEADER_LEN + 8 + head.len() + body.len();
    let Some(charge) = relay.try_charge_card(&hub, u32::try_from(frame_len).unwrap_or(u32::MAX)) else {
        Metrics::inc(&relay.metrics.buffer_full_total);
        return busy(&relay);
    };
    let opened = match hub.open_card(
        relay.config.max_streams_per_hub,
        relay.config.window,
        relay.now_ms(),
        Bytes::from(head),
        body,
        charge,
    ) {
        Ok(parts) => parts,
        Err(OpenError::TooMany) => return busy(&relay),
        Err(OpenError::Gone) => return offline(&relay),
    };
    Metrics::inc(&relay.metrics.cards_total);
    let state = CardState::new(
        &relay,
        &hub,
        opened,
        slot,
        relay.config.card_lifetime,
        MAX_CARD_RESPONSE,
        Stream::Card,
    );
    // From here, dropping the request (the caller went away) ends the card.
    let body = CardBody(state.clone());

    let (status, answer) = match state.first_head().await {
        Ok(first) => first,
        Err(HeadFailure::Timeout) => {
            return own(
                &relay,
                StatusCode::GATEWAY_TIMEOUT,
                "the hub did not answer in time\n",
                false,
            );
        }
        Err(HeadFailure::Bad) => return own(&relay, StatusCode::BAD_GATEWAY, "bad answer from the hub\n", false),
        Err(HeadFailure::Gone) => return own(&relay, StatusCode::BAD_GATEWAY, "the hub did not answer\n", false),
    };
    if unlock && post {
        charged.settle(match card_auth(&answer) {
            Some(CardAuth::Ok) => UnlockOutcome::Ok,
            Some(CardAuth::Fail) => UnlockOutcome::Fail,
            None => UnlockOutcome::Unknown,
        });
    }

    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    let base = card_path(&hub_id, card.token);
    let out = response.headers_mut();
    let mut cookies = 0;
    let mut located = false;
    let mut sized = false;
    for (name, value) in &answer.headers {
        if !response_header_allowed(name) {
            continue;
        }
        let is_cookie = name.eq_ignore_ascii_case("set-cookie");
        let value = if is_cookie {
            // Only for this card, and only a few (docs/protocol.md, "Cookies").
            if cookies >= MAX_SET_COOKIES {
                continue;
            }
            let Some(cookie) = rewrite_set_cookie(value, &base) else {
                continue;
            };
            cookie
        } else if name.eq_ignore_ascii_case("location") {
            // Only within this card, and only one (docs/protocol.md,
            // "Redirects").
            let to = rewrite_location(value, &served_at, &base).filter(|_| !located);
            let Some(to) = to else { continue };
            located = true;
            to
        } else if name.eq_ignore_ascii_case("content-length") {
            // One length alone, the one the body is held to
            // ([`declared_length`]).
            let length = value.trim_matches([' ', '\t']);
            if sized || !is_plain_length(length) {
                continue;
            }
            sized = true;
            length.to_owned()
        } else {
            value.clone()
        };
        if let (Ok(name), Ok(value)) = (HeaderName::try_from(name.as_str()), HeaderValue::from_str(&value)) {
            out.append(name, value);
            // Counted only once it is really passed on, as on Cloudflare.
            if is_cookie {
                cookies += 1;
            }
        }
    }
    // Only ever the origin this relay serves the card at (its cards origin,
    // or its own canonical origin), never one read from the request.
    card_headers(&relay, out, CardScope::new(&served_at, &base).as_ref());
    if must_not_store(CacheFacts {
        post,
        unlock,
        cookie,
        private: is_private(&answer),
        status,
    }) {
        out.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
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

/// The request headers passed to the hub (`docs/protocol.md`, "Requests"):
/// the allowlist, values of at most [`MAX_CARD_HEADER_VALUE`] bytes, and
/// every `cookie` header joined into one with `; `.
fn forwarded_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (name, value) in headers {
        if !request_header_forwarded(name.as_str()) {
            continue;
        }
        let Ok(value) = value.to_str() else { continue };
        if value.len() > MAX_CARD_HEADER_VALUE {
            continue;
        }
        if *name == header::COOKIE
            && let Some((_, joined)) = out.iter_mut().find(|(n, _)| n == "cookie")
        {
            if joined.len() + 2 + value.len() <= MAX_CARD_HEADER_VALUE {
                joined.push_str("; ");
                joined.push_str(value);
            }
            continue;
        }
        out.push((name.as_str().to_owned(), value.to_owned()));
    }
    out
}

/// A place under one of a hub's caps, counted by the counter it names and
/// given back when dropped.
pub(crate) struct Slot {
    hub: Arc<HubHandle>,
    counter: fn(&HubHandle) -> &AtomicUsize,
}

impl Slot {
    // `fetch_update` is deprecated for `try_update`, which Rust 1.88 (`rust-version`) lacks.
    #[allow(deprecated)]
    pub(crate) fn take(hub: &Arc<HubHandle>, counter: fn(&HubHandle) -> &AtomicUsize, max: usize) -> Option<Self> {
        counter(hub)
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| (n < max).then_some(n + 1))
            .ok()
            .map(|_| Slot {
                hub: hub.clone(),
                counter,
            })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        (self.counter)(&self.hub).fetch_sub(1, Ordering::SeqCst);
    }
}

/// A place among a hub's open cards ([`Config::max_cards_per_hub`]), given
/// back when the card's state goes.
///
/// [`Config::max_cards_per_hub`]: crate::Config::max_cards_per_hub
///
/// A download's holds its window's share of the hub's card memory too.
pub(crate) struct CardSlot(#[allow(dead_code)] Slot, #[allow(dead_code)] Option<WindowShare>);

impl CardSlot {
    pub(crate) fn take(hub: &Arc<HubHandle>, max: usize) -> Option<Self> {
        Slot::take(hub, |h| &h.cards_open, max).map(|slot| CardSlot(slot, None))
    }

    /// The same place, holding `share` for as long.
    pub(crate) fn with_window(self, share: WindowShare) -> Self {
        CardSlot(self.0, Some(share))
    }
}

/// What a card stream carries: a card (`/c/…`), a download (`/d/…`) or an
/// MCP request (`/mcp/…`), for what it is called when it is cut off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stream {
    Card,
    Download,
    Mcp,
}

impl Stream {
    fn name(self) -> &'static str {
        match self {
            Stream::Card => "card",
            Stream::Download => "download",
            Stream::Mcp => "mcp",
        }
    }
}

/// The body length a hub's answer declares: its first plain
/// `content-length`, the one every answer's headers are filtered to.
fn declared_length(answer: &CardResponseHead) -> Option<u64> {
    let mut lengths = answer
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| value.trim_matches([' ', '\t']));
    lengths.find(|value| is_plain_length(value))?.parse().ok()
}

/// Why a card stream's head never came.
pub(crate) enum HeadFailure {
    /// Not within the head timeout (the hub is told 4008).
    Timeout,
    /// Out of order or malformed (the hub is told 4000).
    Bad,
    /// The hub ended the stream, or went away, first.
    Gone,
}

/// A card's stream while it is open, shared by the body the caller reads
/// and the watch on it ([`watch`]).
pub(crate) struct CardState {
    relay: Arc<Relay>,
    hub: Arc<HubHandle>,
    id: u32,
    /// What the hub sends. Held by the body while it waits for the hub; free
    /// while the caller is (or is not) reading what it was given.
    rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<DeviceOut>>,
    unacked: Arc<AtomicU64>,
    activity: Arc<AtomicU64>,
    grant: Arc<Grant>,
    /// Ended: nothing more to tell the hub.
    done: AtomicBool,
    /// Cut off by the watch: the body ends in an error.
    cut: AtomicBool,
    /// When it opened, and when the caller last asked for more (relay ms).
    opened_at: u64,
    polled_at: AtomicU64,
    /// Body bytes passed on so far.
    sent: AtomicU64,
    /// The body length the hub's head declared ([`declared_length`]): the
    /// body carries exactly this much, or fails. Unset: none declared.
    expected_length: OnceLock<u64>,
    /// How long it may be open in all, and the most its body may carry.
    lifetime: Duration,
    max_body: u64,
    kind: Stream,
    /// Its place among the hub's open cards, given back as soon as the card
    /// ends: hyper may hold the body (and so this state) for as long as a
    /// caller that stopped reading keeps its socket open.
    slot: std::sync::Mutex<Option<CardSlot>>,
}

impl CardState {
    /// The state of a stream just opened to `hub`, holding `slot`.
    pub(crate) fn new(
        relay: &Arc<Relay>,
        hub: &Arc<HubHandle>,
        opened: StreamParts,
        slot: CardSlot,
        lifetime: Duration,
        max_body: u64,
        kind: Stream,
    ) -> Arc<Self> {
        Arc::new(CardState {
            relay: relay.clone(),
            hub: hub.clone(),
            id: opened.id,
            rx: tokio::sync::Mutex::new(opened.to_device_rx),
            unacked: opened.unacked,
            activity: opened.activity,
            grant: opened.grant,
            done: AtomicBool::new(false),
            cut: AtomicBool::new(false),
            opened_at: relay.now_ms(),
            polled_at: AtomicU64::new(relay.now_ms()),
            sent: AtomicU64::new(0),
            expected_length: OnceLock::new(),
            slot: std::sync::Mutex::new(Some(slot)),
            lifetime,
            max_body,
            kind,
        })
    }

    /// Waits for the hub's head (within the head timeout and the stream's
    /// lifetime): its status (200 to 599) and headers. On a failure the
    /// stream has ended.
    pub(crate) async fn first_head(&self) -> Result<(u16, CardResponseHead), HeadFailure> {
        let relay = &self.relay;
        let head_wait = match self.kind {
            Stream::Card | Stream::Download => relay.config.card_head_timeout,
            Stream::Mcp => relay.config.mcp_head_timeout,
        }
        .min(self.lifetime_left());
        let first = {
            let mut rx = self.rx.lock().await;
            tokio::time::timeout(head_wait, rx.recv()).await
        };
        match first {
            Err(_) => {
                Metrics::inc(&relay.metrics.idle_closed_total);
                self.end(close::IDLE_TIMEOUT, &format!("no {} head in time", self.kind.name()));
                Err(HeadFailure::Timeout)
            }
            Ok(Some(DeviceOut::CardHead(status, json))) => match serde_json::from_slice::<CardResponseHead>(&json) {
                Ok(answer) if (200..=599).contains(&status) => {
                    if let Some(length) = declared_length(&answer) {
                        let _ = self.expected_length.set(length);
                    }
                    Ok((status, answer))
                }
                _ => {
                    Metrics::inc(&relay.metrics.protocol_errors_total);
                    self.end(close::PROTOCOL, &format!("bad {} head", self.kind.name()));
                    Err(HeadFailure::Bad)
                }
            },
            Ok(Some(DeviceOut::Data(..))) => {
                Metrics::inc(&relay.metrics.protocol_errors_total);
                self.end(close::PROTOCOL, &format!("{} data before its head", self.kind.name()));
                Err(HeadFailure::Bad)
            }
            Ok(Some(DeviceOut::Close(..)) | None) => {
                self.finish();
                Err(HeadFailure::Gone)
            }
        }
    }

    /// Marks the card ended and gives its slot back. Whether it already was.
    fn finish(&self) -> bool {
        let was = self.done.swap(true, Ordering::SeqCst);
        self.slot.lock().expect("card slot lock").take();
        self.drain();
        was
    }

    /// Throws away what waits for the caller, giving its budget back at
    /// once: an ended stream's body is never read again, and the watch may
    /// keep this state (and so the receiver) until its next tick. A no-op
    /// while the body holds the receiver (it ends itself as it reads on).
    fn drain(&self) {
        if let Ok(mut rx) = self.rx.try_lock() {
            while rx.try_recv().is_ok() {}
        }
    }

    /// Ends the stream at the hub, if it is still open there.
    pub(crate) fn end(&self, code: u16, reason: &str) {
        if self.finish() {
            return;
        }
        if self.hub.remove_stream(self.id).is_some() {
            self.hub.send(Frame::Close {
                stream: self.id,
                code,
                reason: reason.to_owned(),
            });
        }
        // Anything that arrived before the stream left the hub's table.
        self.drain();
    }

    fn lifetime_left(&self) -> Duration {
        let age = self.relay.now_ms().saturating_sub(self.opened_at);
        let lifetime = u64::try_from(self.lifetime.as_millis()).unwrap_or(u64::MAX);
        Duration::from_millis(lifetime.saturating_sub(age))
    }

    /// The next piece of the body: `None` once the hub finished it, an
    /// error to cut the body off.
    async fn next_chunk(&self) -> Option<Result<Bytes, std::io::Error>> {
        let cut = |why: &str| Some(Err(std::io::Error::other(why.to_owned())));
        let name = self.kind.name();
        if self.cut.load(Ordering::SeqCst) {
            return cut(&format!("the {name} was cut off"));
        }
        if self.done.load(Ordering::SeqCst) {
            return None;
        }
        self.polled_at.store(self.relay.now_ms(), Ordering::SeqCst);
        let config = &self.relay.config;
        let left = self.lifetime_left();
        let mut rx = self.rx.lock().await;
        let next = tokio::time::timeout(config.card_idle_timeout.min(left), rx.recv()).await;
        drop(rx);
        self.polled_at.store(self.relay.now_ms(), Ordering::SeqCst);
        if self.cut.load(Ordering::SeqCst) {
            return cut(&format!("the {name} was cut off"));
        }
        match next {
            Err(_) => {
                Metrics::inc(&self.relay.metrics.idle_closed_total);
                let why = if self.lifetime_left().is_zero() {
                    format!("{name} lifetime")
                } else {
                    format!("{name} body idle")
                };
                self.end(close::IDLE_TIMEOUT, &why);
                cut(&why)
            }
            Ok(Some(DeviceOut::Data(bytes, charge))) => {
                let cost = data_cost(bytes.len());
                let sent = self.sent.fetch_add(bytes.len() as u64, Ordering::SeqCst) + bytes.len() as u64;
                if self.expected_length.get().is_some_and(|&length| sent > length) {
                    Metrics::inc(&self.relay.metrics.protocol_errors_total);
                    let why = format!("{name} body exceeded content-length");
                    self.end(close::PROTOCOL, &why);
                    return cut(&why);
                }
                if sent > self.max_body {
                    let why = format!("{name} body too large");
                    self.end(close::LIMIT, &why);
                    return cut(&why);
                }
                // Handed on: the budget goes back, and the hub may send as
                // much again.
                drop(charge);
                self.unacked.fetch_sub(cost, Ordering::SeqCst);
                self.activity.store(self.relay.now_ms(), Ordering::Relaxed);
                self.hub.grant(self.id, &self.grant, cost);
                Some(Ok(bytes))
            }
            Ok(Some(DeviceOut::Close(code, _))) => {
                self.finish();
                let sent = self.sent.load(Ordering::SeqCst);
                if code != close::NORMAL {
                    cut(&format!("the hub cut the {name} off"))
                } else if self.expected_length.get().is_some_and(|&length| sent != length) {
                    // Never an end that reads as whole.
                    Metrics::inc(&self.relay.metrics.protocol_errors_total);
                    cut("hub closed response body before declared content-length")
                } else {
                    None
                }
            }
            Ok(Some(DeviceOut::CardHead(..))) => {
                Metrics::inc(&self.relay.metrics.protocol_errors_total);
                self.end(close::PROTOCOL, &format!("a second {name} head"));
                cut("bad answer from the hub")
            }
            Ok(None) => {
                self.finish();
                cut("the hub went away")
            }
        }
    }

    /// Ends the card from outside its body: the hub is told, what waits for
    /// the caller is thrown away (its budget given back), and the body ends
    /// in an error when next read.
    fn cut_off(&self, rx: Option<&mut tokio::sync::mpsc::Receiver<DeviceOut>>, why: &str) {
        Metrics::inc(&self.relay.metrics.idle_closed_total);
        self.cut.store(true, Ordering::SeqCst);
        self.end(close::IDLE_TIMEOUT, why);
        if let Some(rx) = rx {
            while rx.try_recv().is_ok() {}
        }
    }
}

/// The body a caller reads. Dropped before the hub finished (the caller
/// went away): the hub is told (1001).
pub(crate) struct CardBody(pub(crate) Arc<CardState>);

impl CardBody {
    /// The body the caller is answered with: the hub's `Data` frames, each
    /// granted back to the hub as the caller reads it (so what waits at the
    /// relay is never more than the stream's window), watched for a caller
    /// that stops reading and for the stream's lifetime ([`watch`]).
    pub(crate) fn stream(self) -> Body {
        let state = &self.0;
        // The caller's drain clock starts with its body, not with the head's wait.
        state.polled_at.store(state.relay.now_ms(), Ordering::SeqCst);
        tokio::spawn(watch(state.clone()));
        let body = futures_util::stream::unfold(self, |body| async move {
            let chunk = body.0.next_chunk().await?;
            Some((chunk, body))
        });
        Body::from_stream(body)
    }
}

impl Drop for CardBody {
    fn drop(&mut self) {
        self.0.end(close::GOING_AWAY, "the caller went away");
    }
}

/// Watches an open card for what its body cannot see while nobody reads
/// it: a caller that reads nothing of a waiting body for the drain timeout,
/// and the card's whole lifetime. hyper asks the body for more only as it
/// writes to the caller, so a caller that stops reading would otherwise keep
/// the card, and what it holds, for as long as its socket stays open.
async fn watch(state: Arc<CardState>) {
    let config = &state.relay.config;
    let tick = (config.card_drain_timeout.min(state.lifetime) / 4).max(Duration::from_millis(20));
    let drain = u64::try_from(config.card_drain_timeout.as_millis()).unwrap_or(u64::MAX);
    loop {
        tokio::time::sleep(tick).await;
        if state.done.load(Ordering::SeqCst) || state.cut.load(Ordering::SeqCst) {
            return;
        }
        if state.lifetime_left().is_zero() {
            // The body, if it waits for the hub, sees the cut once its own
            // wait (bounded by the lifetime) ends.
            let mut rx = state.rx.try_lock().ok();
            state.cut_off(rx.as_deref_mut(), &format!("{} lifetime", state.kind.name()));
            return;
        }
        // The body holds the receiver only while it waits for the hub: free,
        // nobody is asking for more.
        if let Ok(mut rx) = state.rx.try_lock() {
            let quiet = state
                .relay
                .now_ms()
                .saturating_sub(state.polled_at.load(Ordering::SeqCst));
            if quiet >= drain {
                state.cut_off(Some(&mut rx), "the caller is not reading");
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fallback_csp_is_a_header_that_lets_nothing_run() {
        let value = HeaderValue::from_static(FALLBACK_CSP);
        let text = value.to_str().unwrap();
        assert!(text.starts_with("sandbox;"), "{text}");
        assert!(
            text.contains("default-src 'none'")
                && text.contains("connect-src 'none'")
                && text.contains("form-action 'none'"),
            "{text}"
        );
        assert!(!text.contains("allow-"), "{text}");
    }

    #[test]
    fn a_declared_length_is_the_first_plain_one() {
        let declared = |values: &[&str]| {
            declared_length(&CardResponseHead {
                headers: values
                    .iter()
                    .map(|v| ("Content-Length".to_owned(), (*v).to_owned()))
                    .collect(),
            })
        };
        assert_eq!(declared(&[]), None);
        assert_eq!(declared(&["0"]), Some(0));
        assert_eq!(declared(&[" 0012\t", "7"]), Some(12));
        assert_eq!(declared(&["-1", "7"]), Some(7));
        for bad in ["", "+1", "1.5", "1, 1", "0x10", "99999999999999999999"] {
            assert_eq!(declared(&[bad]), None, "{bad}");
        }
    }

    #[test]
    fn hosts_match_their_origin() {
        let on = |origin: &str, relay: &str, host: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, HeaderValue::from_static(host));
            host_is(origin, relay, &headers)
        };
        // An origin with no port: its hostname, fully qualified or not, on
        // any port; a longer name never is.
        for (host, same) in [
            ("Cards.Pill.Link", true),
            ("cards.pill.link:443", true),
            ("cards.pill.link:8443", true),
            ("cards.pill.link:", true),
            ("cards.pill.link.", true),
            ("cards.pill.link.:443", true),
            ("cards.pill.link.:8443", true),
            ("pill.link", false),
            ("x.cards.pill.link", false),
            ("cards.pill.link.evil.example", false),
            ("[::1]", false),
        ] {
            assert_eq!(on("https://cards.pill.link", "https://pill.link", host), same, "{host}");
        }
        // One with a port: that port alone.
        for (host, same) in [
            ("localhost:9000", true),
            ("localhost.:9000", true),
            ("localhost:9001", false),
            ("localhost", false),
        ] {
            assert_eq!(
                on("http://localhost:9000", "http://127.0.0.1:9000", host),
                same,
                "{host}"
            );
        }
        // One that shares the relay's hostname: only the port tells them apart.
        for (host, same) in [
            ("pill.link", true),
            ("pill.link:443", true),
            ("pill.link:8443", false),
            ("pill.link:80", false),
        ] {
            assert_eq!(on("https://pill.link", "https://pill.link:8443", host), same, "{host}");
        }
        assert!(on("http://[::1]", "http://127.0.0.1:1", "[::1]:9000"));
        assert!(!on("http://[::1]:9000", "http://127.0.0.1:1", "[::1]:9001"));
        assert!(!host_is(
            "https://cards.pill.link",
            "https://pill.link",
            &HeaderMap::new()
        ));
    }
}
