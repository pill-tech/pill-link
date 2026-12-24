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
//! The order: the per-address rate, the path, a browser's preflight, the
//! method, the query, the body's length, the hub, then a stream to it.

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

use crate::card::{CardBody, CardSlot, CardState, HeadFailure, Slot, Stream, with_retry_after};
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

/// The request headers passed to the hub: [`MCP_REQUEST_HEADERS`] with a
/// plain value (each header's lines joined with `, `). `None` when one is
/// longer than [`MAX_CARD_HEADER_VALUE`]: a credential quietly dropped would
/// only read as a wrong one.
fn forwarded_headers(headers: &HeaderMap) -> Option<Vec<(String, String)>> {
    let mut out = Vec::new();
    for name in MCP_REQUEST_HEADERS {
        let values: Option<Vec<&str>> = headers.get_all(*name).iter().map(|v| v.to_str().ok()).collect();
        let Some(values) = values.filter(|v| !v.is_empty()) else {
            continue;
        };
        let value = values.join(", ");
        if value.len() > MAX_CARD_HEADER_VALUE {
            return None;
        }
        if is_plain_value(&value) {
            out.push(((*name).to_owned(), value));
        }
    }
    Some(out)
}

/// A `POST`'s body once its beginning is read.
struct Upload {
    /// What goes in `CardOpen`.
    opening: Bytes,
    /// Its whole length.
    total: usize,
    /// Read past the opening, and what is still to come.
    read: Bytes,
    rest: BodyDataStream,
}

/// Reads what `CardOpen` takes of a body. One longer than that must have
/// said its length (`411`): the hub is told it before the rest is here.
async fn open_body(relay: &Relay, declared: Option<u64>, body: Body) -> Result<Upload, (StatusCode, &'static str)> {
    let declared = match declared.map(usize::try_from) {
        None => None,
        Some(Ok(n)) if n <= MAX_MCP_BODY => Some(n),
        Some(_) => return Err((StatusCode::PAYLOAD_TOO_LARGE, "request body too large")),
    };
    let want = declared.map_or(MAX_CARD_BODY + 1, mcp_opening);
    let mut rest = body.into_data_stream();
    let mut read = BytesMut::new();
    while read.len() < want {
        match timeout(relay.config.card_idle_timeout, rest.next()).await {
            Ok(Some(Ok(bytes))) => read.extend_from_slice(&bytes),
            Ok(None) => break,
            Ok(Some(Err(_))) => return Err((StatusCode::BAD_REQUEST, "the request body was cut short")),
            Err(_) => return Err((StatusCode::REQUEST_TIMEOUT, "the request body stopped")),
        }
    }
    let total = match declared {
        Some(_) if read.len() < want => return Err((StatusCode::BAD_REQUEST, "the request body was cut short")),
        Some(n) => n,
        None if read.len() > MAX_CARD_BODY => {
            return Err((
                StatusCode::LENGTH_REQUIRED,
                "a request body over 64 KiB needs a Content-Length",
            ));
        }
        None => read.len(),
    };
    let opening = read.split_to(mcp_opening(total)).freeze();
    Ok(Upload {
        opening,
        total,
        read: read.freeze(),
        rest,
    })
}

/// Why a body did not reach the hub whole.
enum UploadEnd {
    /// The caller left, or sent less than it said.
    Short,
    /// The caller stopped sending.
    Stopped,
    /// The hub grants no more credit.
    Stalled,
    /// The hub ended the stream (it may have answered already).
    Hub,
}

/// Passes on what of the body did not fit `CardOpen`, as `Data` frames
/// within the hub's credit. Nothing piles up here: the caller is read only
/// as the hub takes more.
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
        if body.read.is_empty() {
            body.read = match timeout(idle, body.rest.next()).await {
                Ok(Some(Ok(bytes))) => bytes,
                Ok(_) => return Err(UploadEnd::Short),
                Err(_) => return Err(UploadEnd::Stopped),
            };
            continue;
        }
        let size = body.read.len().min(relay.config.max_frame as usize).min(left);
        let payload = body.read.split_to(size);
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
    if !relay.rate_mcp.check(&client_ip(&relay.config, &parts.headers, peer)) {
        Metrics::inc(&relay.metrics.rate_limited_total);
        return with_retry_after(refuse(StatusCode::TOO_MANY_REQUESTS, "too many requests"), 60);
    }
    let Some((target, hub_id)) = target.and_then(|t| HubId::parse(t.hub_id).ok().map(|id| (t, id))) else {
        return refuse(StatusCode::NOT_FOUND, "not found");
    };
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
    let Some(mut headers) = forwarded_headers(&parts.headers) else {
        return refuse(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE, "request headers too large");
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
        origin: relay.origin().to_owned(),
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
        Some(place)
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

    if let Some(place) = uploading {
        let sent = timeout(lifetime, upload(&relay, &hub, stream, &credit, body)).await;
        drop(place);
        match sent.unwrap_or(Err(UploadEnd::Stalled)) {
            // A hub may answer without reading it all: its head, if it sent one, is next.
            Ok(()) | Err(UploadEnd::Hub) => {}
            Err(UploadEnd::Stopped) => {
                state.end(close::IDLE_TIMEOUT, "the request body stopped");
                return refuse(StatusCode::REQUEST_TIMEOUT, "the request body stopped");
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
    let headers = match mcp_answer_headers(&answer, route, relay.origin(), hub_id.as_str()) {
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
    secure(out, route, &mcp_csp(route, relay.origin(), hub_id.as_str()));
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
        let long = HeaderValue::from_str(&"x".repeat(MAX_CARD_HEADER_VALUE + 1)).unwrap();
        headers.insert(header::AUTHORIZATION, long);
        assert!(forwarded_headers(&headers).is_none(), "refused, never dropped");
    }
}
