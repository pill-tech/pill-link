//! `/c/{hub_id}/{token}[/subpath]`: a card, answered by the hub through
//! its relay connection (`docs/protocol.md`, "Cards"). Plain HTTP, not
//! end-to-end encrypted: cards are for whoever holds the link.
//!
//! The order matters: the per-address card rate first (before the hub id is
//! even read), the cards origin, the request's shape, the hub, then for an
//! unlock the brute-force guard, and only then a stream to the hub.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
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
    must_not_store, parse_card_path, request_header_forwarded, response_header_allowed, rewrite_set_cookie,
};
use pill_link_protocol::frame::data_cost;
use pill_link_protocol::{Frame, HubId, close};

use crate::http::client_ip;
use crate::limit::{UnlockAttempt, UnlockOutcome};
use crate::metrics::Metrics;
use crate::relay::{DeviceOut, Grant, HubHandle, OpenError, Relay};

/// The card CSP if the real one could not be a header value: nothing runs,
/// loads or connects.
const FALLBACK_CSP: &str = "sandbox; default-src 'none'; connect-src 'none'; base-uri 'none'";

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

fn with_retry_after(mut response: Response, secs: u64) -> Response {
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

/// The authority (`host[:port]`) of a canonical origin.
fn authority(origin: &str) -> &str {
    origin.split_once("://").map_or(origin, |(_, rest)| rest)
}

/// Whether a request's `Host` names the canonical `origin`.
fn host_is(origin: &str, headers: &HeaderMap) -> bool {
    let Some(host) = headers.get(header::HOST).and_then(|h| h.to_str().ok()) else {
        return false;
    };
    let host = host.trim().to_ascii_lowercase();
    let want = authority(origin);
    let default_port = if origin.starts_with("https://") { ":443" } else { ":80" };
    host == want || host.strip_suffix(default_port) == Some(want)
}

/// With a cards origin set, that host answers nothing but cards and
/// `/healthz`: card pages never share an origin with the relay's own pages.
pub(crate) async fn cards_host_only(State(relay): State<Arc<Relay>>, request: Request, next: Next) -> Response {
    if let Some(origin) = relay.config.cards_origin() {
        let path = request.uri().path();
        if host_is(&origin, request.headers()) && !path.starts_with("/c/") && path != "/healthz" {
            return (StatusCode::NOT_FOUND, "not found\n").into_response();
        }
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
        Some(cards) if !host_is(&cards, &parts.headers) => {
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
    let state = Arc::new(CardState {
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
        slot: std::sync::Mutex::new(Some(slot)),
    });
    // From here, dropping the request (the caller went away) ends the card.
    let body = CardBody(state.clone());

    // The head first, within its timeout.
    let head_wait = relay.config.card_head_timeout.min(relay.config.card_lifetime);
    let first = {
        let mut rx = state.rx.lock().await;
        tokio::time::timeout(head_wait, rx.recv()).await
    };
    let (status, answer) = match first {
        Err(_) => {
            Metrics::inc(&relay.metrics.idle_closed_total);
            state.end(close::IDLE_TIMEOUT, "no card head in time");
            return own(
                &relay,
                StatusCode::GATEWAY_TIMEOUT,
                "the hub did not answer in time\n",
                false,
            );
        }
        Ok(Some(DeviceOut::CardHead(status, json))) => match serde_json::from_slice::<CardResponseHead>(&json) {
            Ok(answer) if (200..=599).contains(&status) => (status, answer),
            _ => {
                Metrics::inc(&relay.metrics.protocol_errors_total);
                state.end(close::PROTOCOL, "bad card head");
                return own(&relay, StatusCode::BAD_GATEWAY, "bad answer from the hub\n", false);
            }
        },
        Ok(Some(DeviceOut::Data(..))) => {
            Metrics::inc(&relay.metrics.protocol_errors_total);
            state.end(close::PROTOCOL, "card data before its head");
            return own(&relay, StatusCode::BAD_GATEWAY, "bad answer from the hub\n", false);
        }
        Ok(Some(DeviceOut::Close(..)) | None) => {
            state.finish();
            return own(&relay, StatusCode::BAD_GATEWAY, "the hub did not answer\n", false);
        }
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
    for (name, value) in &answer.headers {
        if !response_header_allowed(name) {
            continue;
        }
        if name.eq_ignore_ascii_case("content-length") && !is_plain_length(value.trim()) {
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
    // The caller's drain clock starts with its body, not with the head's wait.
    state.polled_at.store(relay.now_ms(), Ordering::SeqCst);
    tokio::spawn(watch(state));
    let body = futures_util::stream::unfold(body, |body| async move {
        let chunk = body.0.next_chunk().await?;
        Some((chunk, body))
    });
    *response.body_mut() = Body::from_stream(body);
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

/// A place among a hub's open cards ([`Config::max_cards_per_hub`]), given
/// back when the card's state goes.
///
/// [`Config::max_cards_per_hub`]: crate::Config::max_cards_per_hub
struct CardSlot(Arc<HubHandle>);

impl CardSlot {
    fn take(hub: &Arc<HubHandle>, max: usize) -> Option<Self> {
        let open: &AtomicUsize = &hub.cards_open;
        open.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| (n < max).then_some(n + 1))
            .ok()
            .map(|_| CardSlot(hub.clone()))
    }
}

impl Drop for CardSlot {
    fn drop(&mut self) {
        self.0.cards_open.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A card's stream while it is open, shared by the body the caller reads
/// and the watch on it ([`watch`]).
struct CardState {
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
    /// Its place among the hub's open cards, given back as soon as the card
    /// ends: hyper may hold the body (and so this state) for as long as a
    /// caller that stopped reading keeps its socket open.
    slot: std::sync::Mutex<Option<CardSlot>>,
}

impl CardState {
    /// Marks the card ended and gives its slot back. Whether it already was.
    fn finish(&self) -> bool {
        let was = self.done.swap(true, Ordering::SeqCst);
        self.slot.lock().expect("card slot lock").take();
        was
    }

    /// Ends the stream at the hub, if it is still open there.
    fn end(&self, code: u16, reason: &str) {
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
    }

    fn lifetime_left(&self) -> Duration {
        let age = self.relay.now_ms().saturating_sub(self.opened_at);
        let lifetime = u64::try_from(self.relay.config.card_lifetime.as_millis()).unwrap_or(u64::MAX);
        Duration::from_millis(lifetime.saturating_sub(age))
    }

    /// The next piece of the body: `None` once the hub finished it, an
    /// error to cut the body off.
    async fn next_chunk(&self) -> Option<Result<Bytes, std::io::Error>> {
        let cut = |why: &str| Some(Err(std::io::Error::other(why.to_owned())));
        if self.cut.load(Ordering::SeqCst) {
            return cut("the card was cut off");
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
            return cut("the card was cut off");
        }
        match next {
            Err(_) => {
                Metrics::inc(&self.relay.metrics.idle_closed_total);
                let why = if self.lifetime_left().is_zero() {
                    "card lifetime"
                } else {
                    "card body idle"
                };
                self.end(close::IDLE_TIMEOUT, why);
                cut(why)
            }
            Ok(Some(DeviceOut::Data(bytes, charge))) => {
                let cost = data_cost(bytes.len());
                let sent = self.sent.fetch_add(bytes.len() as u64, Ordering::SeqCst) + bytes.len() as u64;
                if sent > MAX_CARD_RESPONSE {
                    self.end(close::LIMIT, "card body too large");
                    return cut("card body too large");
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
                if code == close::NORMAL {
                    None
                } else {
                    cut("the hub cut the card off")
                }
            }
            Ok(Some(DeviceOut::CardHead(..))) => {
                Metrics::inc(&self.relay.metrics.protocol_errors_total);
                self.end(close::PROTOCOL, "a second card head");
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
struct CardBody(Arc<CardState>);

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
    let tick = (config.card_drain_timeout.min(config.card_lifetime) / 4).max(Duration::from_millis(20));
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
            state.cut_off(rx.as_deref_mut(), "card lifetime");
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
            text.contains("default-src 'none'") && text.contains("connect-src 'none'"),
            "{text}"
        );
        assert!(!text.contains("allow-"), "{text}");
    }

    #[test]
    fn hosts_match_their_origin() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("Cards.Pill.Link"));
        assert!(host_is("https://cards.pill.link", &headers));
        headers.insert(header::HOST, HeaderValue::from_static("cards.pill.link:443"));
        assert!(host_is("https://cards.pill.link", &headers));
        headers.insert(header::HOST, HeaderValue::from_static("cards.pill.link:8443"));
        assert!(!host_is("https://cards.pill.link", &headers));
        headers.insert(header::HOST, HeaderValue::from_static("pill.link"));
        assert!(!host_is("https://cards.pill.link", &headers));
        headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:9000"));
        assert!(host_is("http://127.0.0.1:9000", &headers));
        assert!(!host_is("https://cards.pill.link", &HeaderMap::new()));
    }
}
