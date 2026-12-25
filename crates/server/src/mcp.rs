//! `/mcp/{hub_id}` (its OAuth endpoints below it, and its discovery
//! documents under `/.well-known/`): a hub's MCP server, answered through
//! its relay connection (`docs/protocol.md`, "MCP"). Plain HTTPS, not
//! end-to-end encrypted, for agents that can only be given a URL.
//!
//! On the wire it is a card stream ([`CardState`]), within the cards'
//! budget and per-hub cap; only the limits differ, and a body too large for
//! `CardOpen` follows as data, never held here whole ([`upload`]).
//!
//! The relay holds a caller's `Authorization` and bodies only while it
//! passes them on: it neither checks, stores, counts nor logs them.
//!
//! The authorization page, the one route a person sees, is served on an
//! origin of its own ([`Config::mcp_authorize_origin`]), or, with none, on
//! the relay's when it opted in; anywhere else it is a 404.
//!
//! The order: the per-address rate, the path, where it was asked, the rate
//! per address and hub, a browser's preflight, the method, the query, the
//! headers, the hub, the body's beginning, then a stream to the hub.
//!
//! [`Config::mcp_authorize_origin`]: crate::Config::mcp_authorize_origin

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::body::{Body, BodyDataStream, Bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::BytesMut;
use futures_util::StreamExt;
use pill_link_protocol::card::{CardRequestHead, MAX_CARD_BODY, MAX_CARD_HEAD, MAX_CARD_HEADER_VALUE};
use pill_link_protocol::download::{DOWNLOAD_CSP, is_plain_value};
use pill_link_protocol::frame::data_cost;
use pill_link_protocol::mcp::{
    MAX_MCP_BODY, MAX_MCP_QUERY, MAX_MCP_RESPONSE, MAX_MCP_UPLOADS, MCP_CORS_ALLOW_HEADERS, MCP_CORS_HEADERS,
    MCP_CORS_MAX_AGE, MCP_REQUEST_HEADERS, MCP_SECURITY_HEADERS, McpRoute, McpTooLarge, mcp_answer_headers, mcp_csp,
    mcp_opening, parse_mcp_path,
};
use pill_link_protocol::{Frame, HubId, close};
use serde_json::json;
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::card::{CardBody, CardSlot, CardState, HeadFailure, Slot, Stream, host_is, with_retry_after};
use crate::http::client_ip;
use crate::metrics::Metrics;
use crate::relay::{HubHandle, HubOut, OpenError, Relay, budget_cost};

fn put(headers: &mut HeaderMap, pairs: &[(&'static str, &'static str)]) {
    for (name, value) in pairs {
        headers.insert(HeaderName::from_static(name), HeaderValue::from_static(value));
    }
}

/// Puts the relay's own headers on an answer to `route`, over anything
/// there.
fn secure(headers: &mut HeaderMap, route: McpRoute, csp: &str) {
    put(headers, MCP_SECURITY_HEADERS);
    // Never an answer without a CSP.
    let csp = HeaderValue::from_str(csp).unwrap_or(HeaderValue::from_static(DOWNLOAD_CSP));
    headers.insert(header::CONTENT_SECURITY_POLICY, csp);
    if route.cors() {
        put(headers, MCP_CORS_HEADERS);
    }
}

/// One of the relay's own answers: `{"error": …}`, which nothing of the
/// request is ever in.
fn own(relay: &Relay, route: McpRoute, status: StatusCode, error: &'static str) -> Response {
    Metrics::inc(&relay.metrics.mcp_refused_total);
    let mut response = (status, axum::Json(json!({ "error": error }))).into_response();
    secure(response.headers_mut(), route, DOWNLOAD_CSP);
    response
}

/// The hub is not connected, or takes no MCP requests.
fn offline(relay: &Relay, route: McpRoute) -> Response {
    let error = "this Pill Hub is offline; try again shortly";
    with_retry_after(own(relay, route, StatusCode::SERVICE_UNAVAILABLE, error), 30)
}

/// The hub is at one of its caps.
fn busy(relay: &Relay, route: McpRoute) -> Response {
    let error = "this Pill Hub is busy; try again shortly";
    with_retry_after(own(relay, route, StatusCode::SERVICE_UNAVAILABLE, error), 30)
}

/// A browser asking whether a script may call: answered here, so it never
/// reaches the hub.
fn preflight(route: McpRoute) -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    let headers = response.headers_mut();
    secure(headers, route, DOWNLOAD_CSP);
    put(
        headers,
        &[
            ("access-control-allow-methods", route.allow_header()),
            ("access-control-allow-headers", MCP_CORS_ALLOW_HEADERS),
            ("access-control-max-age", MCP_CORS_MAX_AGE),
        ],
    );
    response
}

/// What the relay answers instead of asking the hub.
type Refusal = (StatusCode, &'static str);

/// The request headers passed to the hub: [`MCP_REQUEST_HEADERS`] with a
/// plain value (each header's lines joined with `, `). Refused: an encoded
/// body (the hub is never told of an encoding), a header longer than
/// [`MAX_CARD_HEADER_VALUE`], and a credential that is not plain ASCII. One
/// quietly dropped would only read as a wrong one.
fn forwarded_headers(headers: &HeaderMap) -> Result<Vec<(String, String)>, Refusal> {
    let encoded = |v: &HeaderValue| {
        let v = v.as_bytes().trim_ascii();
        !v.is_empty() && !v.eq_ignore_ascii_case(b"identity")
    };
    if headers.get_all(header::CONTENT_ENCODING).iter().any(encoded) {
        let error = "encoded request bodies are not supported";
        return Err((StatusCode::UNSUPPORTED_MEDIA_TYPE, error));
    }
    let mut out = Vec::new();
    for name in MCP_REQUEST_HEADERS {
        let lines: Vec<&HeaderValue> = headers.get_all(*name).iter().collect();
        if lines.is_empty() {
            continue;
        }
        if lines.iter().map(|v| v.len() + 2).sum::<usize>() - 2 > MAX_CARD_HEADER_VALUE {
            return Err((StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE, "request headers too large"));
        }
        let values: Option<Vec<&str>> = lines.iter().map(|v| v.to_str().ok()).collect();
        match values.map(|v| v.join(", ")).filter(|v| is_plain_value(v)) {
            Some(value) => out.push(((*name).to_owned(), value)),
            None if *name == "authorization" => {
                return Err((StatusCode::BAD_REQUEST, "malformed Authorization header"));
            }
            None => {}
        }
    }
    Ok(out)
}

/// Where a request for `route` is served, or `None` for a 404: an
/// authorization page on its own origin's host alone, or on the relay's when
/// it opted in and has none; the rest on the relay's.
fn served_at(relay: &Relay, route: McpRoute, headers: &HeaderMap) -> Option<String> {
    let config = &relay.config;
    let own = relay.origin().to_owned();
    if route != McpRoute::Authorize {
        return Some(own);
    }
    match &config.mcp_authorize_origin {
        // One that is unusable (`Config::validate` refuses it) is no host's.
        Some(_) => config
            .mcp_authorize_origin()
            .filter(|origin| host_is(origin, relay.origin(), headers)),
        None => config.mcp_authorize_allow_relay_origin.then_some(own),
    }
}

/// A `POST`'s body once its beginning is read.
struct Upload {
    /// What goes in `CardOpen`.
    opening: Bytes,
    /// Its whole length.
    total: usize,
    /// Read past the opening, and what is still to come.
    read: BytesMut,
    rest: BodyDataStream,
}

/// Reads what `CardOpen` takes of a body, within the idle timeout in all. One
/// longer than that must have said its length (`411`): the hub is told it
/// before the rest is here.
async fn open_body(relay: &Relay, declared: Option<u64>, body: Body) -> Result<Upload, Refusal> {
    match timeout(relay.config.card_idle_timeout, read_opening(declared, body)).await {
        Ok(opened) => opened,
        Err(_) => Err((StatusCode::REQUEST_TIMEOUT, "the request body took too long")),
    }
}

async fn read_opening(declared: Option<u64>, body: Body) -> Result<Upload, Refusal> {
    let declared = match declared.map(usize::try_from) {
        None => None,
        Some(Ok(n)) if n <= MAX_MCP_BODY => Some(n),
        Some(_) => return Err((StatusCode::PAYLOAD_TOO_LARGE, "request body too large")),
    };
    let short = (StatusCode::BAD_REQUEST, "the request body was cut short");
    let want = declared.map(mcp_opening);
    let mut rest = body.into_data_stream();
    let mut read = BytesMut::new();
    while want.is_none_or(|want| read.len() < want) {
        match rest.next().await {
            Some(Ok(bytes)) if want.is_none() && read.len() + bytes.len() > MAX_CARD_BODY => {
                let error = "a request body over 64 KiB needs a Content-Length";
                return Err((StatusCode::LENGTH_REQUIRED, error));
            }
            Some(Ok(bytes)) => read.extend_from_slice(&bytes),
            None if want.is_none() => break,
            None | Some(Err(_)) => return Err(short),
        }
    }
    let total = declared.unwrap_or(read.len());
    let opening = read.split_to(mcp_opening(total)).freeze();
    Ok(Upload {
        opening,
        total,
        read,
        rest,
    })
}

/// Why a body did not reach the hub whole.
enum UploadEnd {
    /// The caller left, or sent less than it said.
    Short,
    /// The caller stopped sending.
    Stopped,
    /// It did not all arrive in time.
    TooLong,
    /// The hub grants no more credit.
    Stalled,
    /// The hub ended the stream (it may have answered already).
    Hub,
}

/// Passes on what of the body did not fit `CardOpen`, as `Data` frames
/// within the hub's credit. Nothing piles up here: the caller is read only
/// as the hub takes more, a whole frame at a time however it cut its own, so
/// a trickle neither costs a frame's overhead per byte nor starts the idle
/// clock again.
async fn upload(
    relay: &Relay,
    hub: &HubHandle,
    stream: u32,
    credit: &Semaphore,
    mut body: Upload,
) -> Result<(), UploadEnd> {
    let idle = relay.config.card_idle_timeout;
    let mut left = body.total - body.opening.len();
    while left > 0 {
        let size = left.min(relay.config.max_frame as usize);
        let whole = async {
            while body.read.len() < size {
                match body.rest.next().await {
                    Some(Ok(bytes)) => body.read.extend_from_slice(&bytes),
                    None | Some(Err(_)) => return false,
                }
            }
            true
        };
        match timeout(idle, whole).await {
            Ok(true) => {}
            Ok(false) => return Err(UploadEnd::Short),
            Err(_) => return Err(UploadEnd::Stopped),
        }
        let payload = body.read.split_to(size).freeze();
        let cost = u32::try_from(data_cost(size)).unwrap_or(u32::MAX);
        match timeout(idle, credit.acquire_many(cost)).await {
            Ok(Ok(permit)) => permit.forget(),
            Ok(Err(_)) => return Err(UploadEnd::Hub),
            Err(_) => return Err(UploadEnd::Stalled),
        }
        let room = async {
            let charge = relay.charge_card(hub, budget_cost(size)).await?;
            let slot = hub.data_slots.clone().acquire_owned().await.ok()?;
            Some((charge, slot))
        };
        let (charge, slot) = match timeout(idle, room).await {
            Ok(Some(room)) => room,
            Ok(None) => return Err(UploadEnd::Hub),
            Err(_) => return Err(UploadEnd::Stalled),
        };
        relay.metrics.relayed(size);
        let frame = Frame::Data { stream, payload }.encode();
        let item = HubOut::Data {
            frame,
            _charge: charge,
            _slot: slot,
        };
        if !hub.send_data(item).await {
            return Err(UploadEnd::Hub);
        }
        left -= size;
    }
    Ok(())
}

/// Every MCP route, any method.
pub(crate) async fn mcp(
    State(relay): State<Arc<Relay>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let target = parse_mcp_path(parts.uri.path());
    let route = target.as_ref().map_or(McpRoute::Endpoint, |t| t.route);
    let refuse = |status, error| own(&relay, route, status, error);
    let limited = || {
        Metrics::inc(&relay.metrics.rate_limited_total);
        with_retry_after(refuse(StatusCode::TOO_MANY_REQUESTS, "too many requests"), 60)
    };
    let ip = client_ip(&relay.config, &parts.headers, peer);
    if !relay.rate_mcp_address.check(&ip) {
        return limited();
    }
    let Some((target, hub_id)) = target.and_then(|t| HubId::parse(t.hub_id).ok().map(|id| (t, id))) else {
        return refuse(StatusCode::NOT_FOUND, "not found");
    };
    let Some(origin) = served_at(&relay, route, &parts.headers) else {
        return refuse(StatusCode::NOT_FOUND, "not found");
    };
    if !relay.rate_mcp.check(&(hub_id.clone(), ip)) {
        return limited();
    }
    if parts.method == Method::OPTIONS && route.cors() {
        return preflight(route);
    }
    if !route.allows(parts.method.as_str()) {
        let mut response = refuse(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static(route.allow_header()));
        return response;
    }
    let query = parts.uri.query().unwrap_or("");
    if query.len() > MAX_MCP_QUERY {
        return refuse(StatusCode::URI_TOO_LONG, "query too long");
    }
    let mut headers = match forwarded_headers(&parts.headers) {
        Ok(headers) => headers,
        Err((status, error)) => return refuse(status, error),
    };
    // Before a byte of the body is read; asked again below, once it is.
    let takes = |hub: &Arc<HubHandle>| hub.mcp.load(Ordering::SeqCst);
    if relay.hub(&hub_id).filter(takes).is_none() {
        return offline(&relay, route);
    }
    let post = parts.method == Method::POST;
    let declared = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    let body = if post { body } else { Body::empty() };
    let body = match open_body(&relay, declared.filter(|_| post), body).await {
        Ok(body) => body,
        Err((status, error)) => return refuse(status, error),
    };
    if post {
        // Counted here, never copied from the caller's own header.
        headers.push(("content-length".to_owned(), body.total.to_string()));
    }
    let head = CardRequestHead {
        method: parts.method.as_str().to_owned(),
        token: String::new(),
        path: target.path,
        query: query.to_owned(),
        origin: origin.clone(),
        headers,
    };
    let head = match serde_json::to_vec(&head) {
        Ok(head) if head.len() <= MAX_CARD_HEAD => head,
        _ => {
            return refuse(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE, "request headers too large");
        }
    };

    let Some(hub) = relay.hub(&hub_id).filter(takes) else {
        return offline(&relay, route);
    };
    if !hub.open_rate.check(&()) {
        Metrics::inc(&relay.metrics.rate_limited_total);
        return busy(&relay, route);
    }
    // A place among the hub's open cards (and, for a long body, among its
    // uploads), the opening's share of the card budget, then the stream.
    let Some(slot) = CardSlot::take(&hub, relay.config.cards_per_hub()) else {
        return busy(&relay, route);
    };
    let uploading = if body.total > body.opening.len() {
        let Some(place) = Slot::take(&hub, |h| &h.mcp_uploads, MAX_MCP_UPLOADS) else {
            return busy(&relay, route);
        };
        // Anyone may know a hub's id: one address must not hold every place.
        let Some(own) = hub.mcp_uploads_per_ip.acquire(ip) else {
            Metrics::inc(&relay.metrics.rate_limited_total);
            let error = "too many large requests at once from this address";
            return with_retry_after(refuse(StatusCode::TOO_MANY_REQUESTS, error), 30);
        };
        Some((place, own))
    } else {
        None
    };
    let frame_len = pill_link_protocol::frame::HEADER_LEN + 8 + head.len() + body.opening.len();
    let Some(charge) = relay.try_charge_card(&hub, u32::try_from(frame_len).unwrap_or(u32::MAX)) else {
        Metrics::inc(&relay.metrics.buffer_full_total);
        return busy(&relay, route);
    };
    let opened = match hub.open_card(
        relay.config.max_streams_per_hub,
        relay.config.window,
        relay.now_ms(),
        Bytes::from(head),
        body.opening.clone(),
        charge,
    ) {
        Ok(parts) => parts,
        Err(OpenError::TooMany) => return busy(&relay, route),
        Err(OpenError::Gone) => return offline(&relay, route),
    };
    Metrics::inc(&relay.metrics.mcp_total);
    let (stream, credit) = (opened.id, opened.credit.clone());
    let lifetime = relay.config.card_lifetime;
    let state = CardState::new(&relay, &hub, opened, slot, lifetime, MAX_MCP_RESPONSE, Stream::Mcp);
    // From here, dropping the request (the caller went away) ends the stream.
    let answer_body = CardBody(state.clone());

    if let Some(places) = uploading {
        let limit = relay.config.mcp_upload_timeout.min(lifetime);
        let sent = timeout(limit, upload(&relay, &hub, stream, &credit, body)).await;
        drop(places);
        match sent.unwrap_or(Err(UploadEnd::TooLong)) {
            // A hub may answer without reading it all: its head, if it sent one, is next.
            Ok(()) | Err(UploadEnd::Hub) => {}
            Err(UploadEnd::Stopped) => {
                state.end(close::IDLE_TIMEOUT, "the request body stopped");
                return refuse(StatusCode::REQUEST_TIMEOUT, "the request body stopped");
            }
            Err(UploadEnd::TooLong) => {
                state.end(close::IDLE_TIMEOUT, "the request body took too long");
                return refuse(StatusCode::REQUEST_TIMEOUT, "the request body took too long");
            }
            Err(UploadEnd::Short) => {
                state.end(close::GOING_AWAY, "the request body was cut short");
                return refuse(StatusCode::BAD_REQUEST, "the request body was cut short");
            }
            Err(UploadEnd::Stalled) => {
                state.end(close::IDLE_TIMEOUT, "the hub is not reading");
                return refuse(StatusCode::GATEWAY_TIMEOUT, "the hub did not answer in time");
            }
        }
    }

    let (status, answer) = match state.first_head().await {
        Ok(first) => first,
        Err(HeadFailure::Timeout) => {
            return refuse(StatusCode::GATEWAY_TIMEOUT, "the hub did not answer in time");
        }
        Err(HeadFailure::Bad) => return refuse(StatusCode::BAD_GATEWAY, "bad answer from the hub"),
        Err(HeadFailure::Gone) => return refuse(StatusCode::BAD_GATEWAY, "the hub did not answer"),
    };
    let headers = match mcp_answer_headers(&answer, route, &origin, hub_id.as_str()) {
        Ok(headers) => headers,
        Err(McpTooLarge) => {
            state.end(close::LIMIT, "mcp body too large");
            return refuse(StatusCode::BAD_GATEWAY, "the answer is too large for this relay");
        }
    };
    let is_head = parts.method == Method::HEAD;
    let bodyless = matches!(status, 204 | 205 | 304);
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    let out = response.headers_mut();
    for (name, value) in &headers {
        if let (Ok(name), Ok(value)) = (HeaderName::try_from(name.as_str()), HeaderValue::from_str(value)) {
            out.append(name, value);
        }
    }
    secure(out, route, &mcp_csp(route, &origin, hub_id.as_str()));
    if bodyless && !is_head {
        out.remove(header::CONTENT_LENGTH);
    }
    if bodyless || is_head {
        // No body is ever sent: the stream ends here rather than waiting on
        // the hub's Close.
        state.end(close::NORMAL, "");
        return response;
    }
    *response.body_mut() = answer_body.stream();
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_callers_credential_reaches_the_hub_and_its_cookies_do_not() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("cookie", "sid=1"),
            ("referer", "https://evil.example"),
            ("x-forwarded-for", "203.0.113.9"),
            ("content-length", "7"),
            ("origin", "https://claude.ai"),
            ("mcp-session-id", "s1"),
            ("authorization", "Bearer pea_x"),
            ("accept", "application/json"),
        ] {
            headers.append(HeaderName::from_static(name), HeaderValue::from_static(value));
        }
        headers.append(header::ACCEPT, HeaderValue::from_static("text/event-stream"));
        let sent = forwarded_headers(&headers).unwrap();
        let sent: Vec<(&str, &str)> = sent.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
        assert_eq!(
            sent,
            [
                ("accept", "application/json, text/event-stream"),
                ("authorization", "Bearer pea_x"),
                ("mcp-session-id", "s1"),
                ("origin", "https://claude.ai"),
            ]
        );
        let status = |name: HeaderName, value: &[u8]| {
            let mut headers = headers.clone();
            headers.insert(name, HeaderValue::from_bytes(value).unwrap());
            forwarded_headers(&headers)
                .map(|sent| sent.len())
                .map_err(|(s, _)| s.as_u16())
        };
        let auth = header::AUTHORIZATION;
        assert_eq!(status(auth.clone(), &[b'x'; MAX_CARD_HEADER_VALUE]), Ok(4));
        assert_eq!(status(auth.clone(), &[b'x'; MAX_CARD_HEADER_VALUE + 1]), Err(431));
        assert_eq!(status(auth, "Bearer pea_\u{e9}".as_bytes()), Err(400), "never dropped");
        assert_eq!(
            status(header::USER_AGENT, b"caf\xe9"),
            Ok(4),
            "only a credential is worth it"
        );
        for (encoding, expected) in [
            ("gzip", Err(415)),
            ("identity, br", Err(415)),
            ("Identity", Ok(4)),
            ("", Ok(4)),
        ] {
            assert_eq!(
                status(header::CONTENT_ENCODING, encoding.as_bytes()),
                expected,
                "{encoding}"
            );
        }
    }
}
