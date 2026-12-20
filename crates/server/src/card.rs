//! `/c/{hub_id}/{token}[/subpath]`: a card, answered by the hub through
//! its relay connection (`docs/protocol.md`, "Cards"). Plain HTTP, not
//! end-to-end encrypted: cards are for whoever holds the link.
//!
//! The order matters: the per-address card rate first (before the hub id is
//! even read), the cards origin, the request's shape, the hub, then for an
//! unlock the brute-force guard, and only then a stream to the hub.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use pill_link_protocol::card::{
    BUSY_PAGE, CARD_HEAD_TIMEOUT_MS, CARD_IDLE_TIMEOUT_MS, CacheFacts, CardAuth, CardRequestHead, CardResponseHead,
    CardSubpath, LOCKED_PAGE, MAX_CARD_BODY, MAX_CARD_HEAD, MAX_CARD_HEADER_VALUE, MAX_CARD_QUERY, MAX_CARD_RESPONSE,
    OFFLINE_PAGE, allow_header, card_auth, card_csp, is_plain_length, is_private, method_allowed, must_not_store,
    parse_card_path, request_header_forwarded, response_header_allowed,
};
use pill_link_protocol::frame::data_cost;
use pill_link_protocol::{Frame, HubId, close};

use crate::http::client_ip;
use crate::limit::{UnlockAttempt, UnlockOutcome};
use crate::metrics::Metrics;
use crate::relay::{DeviceOut, HubHandle, OpenError, Relay, StreamParts};

const HEAD_TIMEOUT: Duration = Duration::from_millis(CARD_HEAD_TIMEOUT_MS);
const IDLE_TIMEOUT: Duration = Duration::from_millis(CARD_IDLE_TIMEOUT_MS);

/// The card security headers, on every card answer (the relay's own too).
fn card_headers(relay: &Relay, headers: &mut HeaderMap) {
    let csp = card_csp(relay.config.app_origin().as_deref());
    if let Ok(csp) = HeaderValue::from_str(&csp) {
        headers.insert(header::CONTENT_SECURITY_POLICY, csp);
    }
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
    card_headers(relay, response.headers_mut());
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
    let headers: Vec<(String, String)> = parts
        .headers
        .iter()
        .filter(|(name, _)| request_header_forwarded(name.as_str()))
        .filter_map(|(name, value)| {
            let value = value.to_str().ok()?;
            (value.len() <= MAX_CARD_HEADER_VALUE).then(|| (name.as_str().to_owned(), value.to_owned()))
        })
        .collect();
    let cookie = parts.headers.contains_key(header::COOKIE);
    let head = CardRequestHead {
        method: method.to_owned(),
        token: card.token.to_owned(),
        path: card.subpath.to_owned(),
        query: query.to_owned(),
        origin: served_at,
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
        let key = format!("{hub_id}/{}", card.token);
        match relay.card_guard.attempt(&key, ip, relay.now_ms()) {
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
    let opened = match hub.open_card(
        relay.config.max_streams_per_hub,
        relay.config.window,
        relay.now_ms(),
        Bytes::from(head),
        body,
    ) {
        Ok(parts) => parts,
        Err(OpenError::TooMany) => return busy(&relay),
        Err(OpenError::Gone) => return offline(&relay),
    };
    Metrics::inc(&relay.metrics.cards_total);
    let mut stream = CardStream {
        relay: relay.clone(),
        hub,
        parts: opened,
        done: false,
        sent: 0,
    };

    // The head first, within its timeout.
    let (status, answer) = match tokio::time::timeout(HEAD_TIMEOUT, stream.parts.to_device_rx.recv()).await {
        Err(_) => {
            Metrics::inc(&relay.metrics.idle_closed_total);
            stream.end(close::IDLE_TIMEOUT, "no card head in time");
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
                stream.end(close::PROTOCOL, "bad card head");
                return own(&relay, StatusCode::BAD_GATEWAY, "bad answer from the hub\n", false);
            }
        },
        Ok(Some(DeviceOut::Data(..))) => {
            Metrics::inc(&relay.metrics.protocol_errors_total);
            stream.end(close::PROTOCOL, "card data before its head");
            return own(&relay, StatusCode::BAD_GATEWAY, "bad answer from the hub\n", false);
        }
        Ok(Some(DeviceOut::Close(..)) | None) => {
            stream.done = true;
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
    let out = response.headers_mut();
    for (name, value) in &answer.headers {
        if !response_header_allowed(name) {
            continue;
        }
        if name.eq_ignore_ascii_case("content-length") && !is_plain_length(value.trim()) {
            continue;
        }
        if let (Ok(name), Ok(value)) = (HeaderName::try_from(name.as_str()), HeaderValue::from_str(value)) {
            out.append(name, value);
        }
    }
    card_headers(&relay, out);
    if must_not_store(CacheFacts {
        post,
        unlock,
        cookie,
        private: is_private(&answer),
        status,
    }) {
        out.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    if is_head {
        // A HEAD's body is never sent: whatever the hub sends is dropped.
        stream.end(close::NORMAL, "");
        return response;
    }
    let body = futures_util::stream::unfold(stream, |mut stream| async move {
        let chunk = stream.next_chunk().await?;
        Some((chunk, stream))
    });
    *response.body_mut() = Body::from_stream(body);
    response
}

/// A card's stream while its body flows. Dropped before the hub finished
/// (the caller went away): the hub is told (1001).
struct CardStream {
    relay: Arc<Relay>,
    hub: Arc<HubHandle>,
    parts: StreamParts,
    /// Ended, one way or another: nothing more to tell the hub.
    done: bool,
    /// Body bytes passed on so far.
    sent: u64,
}

impl CardStream {
    /// Ends the stream at the hub, if it is still open there.
    fn end(&mut self, code: u16, reason: &str) {
        self.done = true;
        if self.hub.remove_stream(self.parts.id).is_some() {
            self.hub.send(Frame::Close {
                stream: self.parts.id,
                code,
                reason: reason.to_owned(),
            });
        }
    }

    /// The next piece of the body: `None` once the hub finished it, an
    /// error to cut the body off.
    async fn next_chunk(&mut self) -> Option<Result<Bytes, std::io::Error>> {
        if self.done {
            return None;
        }
        let cut = |why: &str| Some(Err(std::io::Error::other(why.to_owned())));
        match tokio::time::timeout(IDLE_TIMEOUT, self.parts.to_device_rx.recv()).await {
            Err(_) => {
                Metrics::inc(&self.relay.metrics.idle_closed_total);
                self.end(close::IDLE_TIMEOUT, "card body idle");
                cut("the hub stopped sending")
            }
            Ok(Some(DeviceOut::Data(bytes, charge))) => {
                let cost = data_cost(bytes.len());
                self.sent += bytes.len() as u64;
                if self.sent > MAX_CARD_RESPONSE {
                    self.end(close::LIMIT, "card body too large");
                    return cut("card body too large");
                }
                // Handed on: the budget goes back, and the hub may send as
                // much again.
                drop(charge);
                self.parts.unacked.fetch_sub(cost, Ordering::SeqCst);
                self.parts.activity.store(self.relay.now_ms(), Ordering::Relaxed);
                self.hub.grant(self.parts.id, &self.parts.grant, cost);
                Some(Ok(bytes))
            }
            Ok(Some(DeviceOut::Close(code, _))) => {
                self.done = true;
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
                self.done = true;
                cut("the hub went away")
            }
        }
    }
}

impl Drop for CardStream {
    fn drop(&mut self) {
        if !self.done {
            self.end(close::GOING_AWAY, "the caller went away");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
