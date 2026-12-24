//! `POST /v1/push/send`: a hub's signed push, checked here and handed to a
//! [`PushDispatcher`] (APNs, FCM) unread.
//!
//! The relay holds nothing: no device token, ciphertext or hub id is kept
//! or logged. It checks the request exactly as the Cloudflare relay does
//! (`pill_link_protocol::push`, `cf/src/push.ts`): the origin, the clock,
//! the fields, the signature, then the topic allowlist, a per-hub limit and,
//! for a hub not connected here, a small one its whole address shares.
//!
//! A self-hosted relay has no APNs or FCM credentials of its own: without a
//! dispatcher ([`crate::Config::push`]) every well-formed push is answered
//! 503 `push_not_configured`, after its signature is checked. pill.link
//! (`cf/`) sends to Apple and Google itself.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

use axum::Json;
use axum::body::{Body, to_bytes};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use pill_link_protocol::push::MAX_PUSH_BODY;
use pill_link_protocol::{HubId, PushSendRequest, PushSendResponse, unix_ms};

use crate::http::client_ip;
use crate::metrics::Metrics;
use crate::relay::Relay;

/// A push whose signature checked out, for a dispatcher to deliver. Its
/// `Debug` leaves out the device token and the envelope.
#[derive(Clone, PartialEq, Eq)]
pub struct PushDelivery {
    /// The hub that signed it; devices know their hub by it (`h` in the payload).
    pub hub_id: HubId,
    /// The request as the hub sent it: `ciphertext` is still base64url.
    pub request: PushSendRequest,
    /// The APNs topic: the request's, or the relay's default.
    pub topic: String,
}

impl std::fmt::Debug for PushDelivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushDelivery")
            .field("hub_id", &self.hub_id)
            .field("request", &self.request)
            .field("topic", &self.topic)
            .finish()
    }
}

/// What became of a push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushOutcome {
    /// The provider took it (200).
    Delivered,
    /// The token is dead: the hub should forget it (410, `drop_token`).
    InvalidToken,
    /// The provider is throttling (429).
    Throttled {
        /// Seconds to wait, if the provider said.
        retry_after: Option<u64>,
    },
    /// The provider could not be reached or failed (502).
    Unavailable,
    /// The provider refused it for another reason (502).
    Rejected {
        /// The provider's reason word.
        reason: Option<String>,
    },
    /// No credentials for this provider (503).
    NotConfigured,
}

/// A boxed future of a [`PushOutcome`].
pub type PushFuture<'a> = Pin<Box<dyn Future<Output = PushOutcome> + Send + 'a>>;

/// Delivers checked pushes to APNs and FCM. Implementations must not store
/// or log the delivery.
pub trait PushDispatcher: Send + Sync + 'static {
    /// Hands `delivery` to its provider.
    fn dispatch<'a>(&'a self, delivery: &'a PushDelivery) -> PushFuture<'a>;
}

/// The default: no provider credentials. Every push is 503.
#[derive(Debug, Clone, Copy, Default)]
pub struct NotConfigured;

impl PushDispatcher for NotConfigured {
    fn dispatch<'a>(&'a self, _: &'a PushDelivery) -> PushFuture<'a> {
        Box::pin(async { PushOutcome::NotConfigured })
    }
}

/// Accepts every push and drops it (local development, tests).
#[derive(Debug, Clone, Copy, Default)]
pub struct DiscardPushes;

impl PushDispatcher for DiscardPushes {
    fn dispatch<'a>(&'a self, _: &'a PushDelivery) -> PushFuture<'a> {
        Box::pin(async { PushOutcome::Delivered })
    }
}

fn reply(status: StatusCode, body: PushSendResponse, retry_after: Option<u64>) -> Response {
    let mut response = (status, Json(body)).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(secs) = retry_after {
        headers.insert(header::RETRY_AFTER, HeaderValue::from(secs));
    }
    response
}

fn refuse(relay: &Relay, status: StatusCode, error: &str) -> Response {
    Metrics::inc(&relay.metrics.pushes_refused_total);
    reply(status, PushSendResponse::refused(error), None)
}

fn status(code: u16) -> StatusCode {
    StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST)
}

/// The route: a per-address limit before the body is read, then JSON of at
/// most [`MAX_PUSH_BODY`] bytes, then [`handle`].
pub(crate) async fn send(
    State(relay): State<Arc<Relay>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let ip = client_ip(&relay.config, &headers, peer);
    if !relay.rate_push.check(&ip) {
        Metrics::inc(&relay.metrics.rate_limited_total);
        return refuse(&relay, StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    }
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
    if !json {
        return refuse(&relay, StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type");
    }
    // The body gets the same deadline as the headers: headers sent, then
    // nothing, must not hold a connection slot (5,500 relay-wide, 256 per
    // address) for good.
    let bytes = match tokio::time::timeout(relay.config.header_read_timeout, to_bytes(body, MAX_PUSH_BODY)).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => return refuse(&relay, StatusCode::PAYLOAD_TOO_LARGE, "too_large"),
        Err(_) => return refuse(&relay, StatusCode::REQUEST_TIMEOUT, "timeout"),
    };
    handle(&relay, ip, &bytes, unix_ms()).await
}

/// Checks a push body from `ip` at `now_ms` and dispatches it.
pub(crate) async fn handle(relay: &Relay, ip: IpAddr, body: &[u8], now_ms: u64) -> Response {
    let Ok(request) = serde_json::from_slice::<PushSendRequest>(body) else {
        return refuse(relay, StatusCode::BAD_REQUEST, "malformed");
    };
    let verified = match request.verify(relay.origin(), now_ms) {
        Ok(verified) => verified,
        Err(err) => return refuse(relay, status(err.status()), err.code()),
    };
    let topic = match &request.topic {
        Some(topic) if !relay.config.push_topics.contains(topic) => {
            return refuse(relay, StatusCode::FORBIDDEN, "topic_not_allowed");
        }
        Some(topic) => topic.clone(),
        // Validated non-empty.
        None => relay.config.push_topics[0].clone(),
    };
    // Per hub as well as per address: one hub cannot spray from many addresses.
    if !relay.rate_push_hub.check(&verified.hub_id) {
        Metrics::inc(&relay.metrics.rate_limited_total);
        return refuse(relay, StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    }
    // A hub's key costs nothing to make, so a limit per hub alone is evaded
    // by signing each push with a new one. Only a hub that is connected here
    // (it proved its key, within the connection limits) has an allowance of
    // its own; all others at one address share a small one. Not refused
    // outright: a hub between connections still has notifications to send.
    if relay.hub(&verified.hub_id).is_none() && !relay.rate_push_unconnected.check(&ip) {
        Metrics::inc(&relay.metrics.rate_limited_total);
        return refuse(relay, StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    }
    let delivery = PushDelivery {
        hub_id: verified.hub_id,
        request,
        topic,
    };
    match relay.push.dispatch(&delivery).await {
        PushOutcome::Delivered => {
            Metrics::inc(&relay.metrics.pushes_total);
            reply(StatusCode::OK, PushSendResponse::delivered(), None)
        }
        PushOutcome::InvalidToken => {
            Metrics::inc(&relay.metrics.pushes_refused_total);
            let body = PushSendResponse {
                drop_token: true,
                ..PushSendResponse::refused("invalid_token")
            };
            reply(StatusCode::GONE, body, None)
        }
        PushOutcome::Throttled { retry_after } => {
            Metrics::inc(&relay.metrics.pushes_refused_total);
            reply(
                StatusCode::TOO_MANY_REQUESTS,
                PushSendResponse::refused("provider_throttled"),
                retry_after,
            )
        }
        PushOutcome::Unavailable => refuse(relay, StatusCode::BAD_GATEWAY, "provider_unavailable"),
        PushOutcome::Rejected { reason } => {
            Metrics::inc(&relay.metrics.pushes_refused_total);
            // Only a reason word: never free text that could echo a token.
            let reason = reason
                .filter(|r| (1..=64).contains(&r.len()) && r.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_'));
            let body = PushSendResponse {
                reason,
                ..PushSendResponse::refused("provider_rejected")
            };
            reply(StatusCode::BAD_GATEWAY, body, None)
        }
        PushOutcome::NotConfigured => refuse(relay, StatusCode::SERVICE_UNAVAILABLE, "push_not_configured"),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::Ordering;

    use pill_link_crypto::HubIdentity;
    use pill_link_protocol::push::{PUSH_MAX_SKEW_MS, sign_push};
    use pill_link_protocol::{PushEnvironment, PushParams, PushPriority, PushProvider};

    use super::*;
    use crate::Config;
    use crate::config::Rate;

    const ORIGIN: &str = "https://pill.link";
    const IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 9));
    const NOW: u64 = 1_797_282_000_000;

    /// A dispatcher that records what it was given and answers `outcome`.
    struct Recorder {
        outcome: PushOutcome,
        seen: Mutex<Vec<PushDelivery>>,
    }

    impl PushDispatcher for Recorder {
        fn dispatch<'a>(&'a self, delivery: &'a PushDelivery) -> PushFuture<'a> {
            self.seen.lock().unwrap().push(delivery.clone());
            let outcome = self.outcome.clone();
            Box::pin(async move { outcome })
        }
    }

    fn relay_with(
        outcome: Option<PushOutcome>,
        tweak: impl FnOnce(&mut Config),
    ) -> (Arc<Relay>, Option<Arc<Recorder>>) {
        let recorder = outcome.map(|outcome| {
            Arc::new(Recorder {
                outcome,
                seen: Mutex::new(Vec::new()),
            })
        });
        let mut config = Config {
            public_url: Some(ORIGIN.into()),
            push: recorder.clone().map(|r| r as Arc<dyn PushDispatcher>),
            ..Config::default()
        };
        tweak(&mut config);
        (Relay::bound(config, "127.0.0.1:0".parse().unwrap()), recorder)
    }

    fn hub(seed: u8) -> HubIdentity {
        HubIdentity::from_secret_bytes(&[seed; 32])
    }

    fn params() -> PushParams {
        PushParams {
            provider: PushProvider::Apns,
            environment: PushEnvironment::Production,
            priority: PushPriority::High,
            ttl_secs: 3600,
            device_token: "a1".repeat(32),
            ciphertext: vec![9; 80],
            collapse_id: None,
            topic: None,
        }
    }

    fn body(request: &PushSendRequest) -> Vec<u8> {
        serde_json::to_vec(request).unwrap()
    }

    async fn read(response: Response) -> (u16, serde_json::Value, HeaderMap) {
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), 1 << 16).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap(), headers)
    }

    #[tokio::test]
    async fn a_good_push_reaches_the_dispatcher_with_the_default_topic() {
        let (relay, recorder) = relay_with(Some(PushOutcome::Delivered), |_| {});
        let key = hub(1);
        let request = sign_push(key.signing_key(), ORIGIN, &params(), NOW);
        let (status, json, headers) = read(handle(&relay, IP, &body(&request), NOW).await).await;
        assert_eq!((status, json), (200, serde_json::json!({ "ok": true })));
        assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
        let seen = recorder.unwrap().seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].topic, "dev.pill.app");
        assert_eq!(seen[0].request, request);
        assert_eq!(seen[0].hub_id, key.hub_id());
        assert_eq!(relay.metrics.pushes_total.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn refusals_never_reach_the_dispatcher() {
        let (relay, recorder) = relay_with(Some(PushOutcome::Delivered), |c| {
            c.push_topics = vec!["dev.pill.app".into(), "dev.pill.app.voip".into()];
        });
        let key = hub(1);
        let key = key.signing_key();
        let good = sign_push(key, ORIGIN, &params(), NOW);
        let mut forged = good.clone();
        forged.ttl_secs += 1;
        let mut other_topic = params();
        other_topic.topic = Some("com.other.app".into());
        let cases: Vec<(Vec<u8>, u64, u16, &str)> = vec![
            (b"{".to_vec(), NOW, 400, "malformed"),
            (b"[]".to_vec(), NOW, 400, "malformed"),
            (vec![0x7b, 0xff, 0x7d], NOW, 400, "malformed"),
            (body(&forged), NOW, 401, "bad_signature"),
            (
                body(&sign_push(key, "https://evil.example", &params(), NOW)),
                NOW,
                401,
                "wrong_origin",
            ),
            (body(&good), NOW + PUSH_MAX_SKEW_MS + 1, 401, "stale_timestamp"),
            (
                body(&sign_push(key, ORIGIN, &other_topic, NOW)),
                NOW,
                403,
                "topic_not_allowed",
            ),
        ];
        for (bytes, now, want_status, want_error) in cases {
            let (status, json, _) = read(handle(&relay, IP, &bytes, now).await).await;
            assert_eq!(status, want_status, "{want_error}");
            assert_eq!(json, serde_json::json!({ "ok": false, "error": want_error }));
        }
        assert!(recorder.as_ref().unwrap().seen.lock().unwrap().is_empty());
        let mut voip = params();
        voip.topic = Some("dev.pill.app.voip".into());
        let (status, _, _) = read(handle(&relay, IP, &body(&sign_push(key, ORIGIN, &voip, NOW)), NOW).await).await;
        assert_eq!(status, 200);
        assert_eq!(recorder.unwrap().seen.lock().unwrap()[0].topic, "dev.pill.app.voip");
    }

    #[tokio::test]
    async fn without_a_dispatcher_every_push_is_503() {
        let (relay, _) = relay_with(None, |_| {});
        let request = sign_push(hub(1).signing_key(), ORIGIN, &params(), NOW);
        let (status, json, _) = read(handle(&relay, IP, &body(&request), NOW).await).await;
        assert_eq!(status, 503);
        assert_eq!(json, serde_json::json!({ "ok": false, "error": "push_not_configured" }));
    }

    #[tokio::test]
    async fn outcomes_map_to_statuses() {
        let cases = [
            (
                PushOutcome::InvalidToken,
                410,
                serde_json::json!({ "ok": false, "error": "invalid_token", "drop_token": true }),
                None,
            ),
            (
                PushOutcome::Throttled { retry_after: Some(30) },
                429,
                serde_json::json!({ "ok": false, "error": "provider_throttled" }),
                Some("30"),
            ),
            (
                PushOutcome::Unavailable,
                502,
                serde_json::json!({ "ok": false, "error": "provider_unavailable" }),
                None,
            ),
            (
                PushOutcome::Rejected {
                    reason: Some("PayloadTooLarge".into()),
                },
                502,
                serde_json::json!({ "ok": false, "error": "provider_rejected", "reason": "PayloadTooLarge" }),
                None,
            ),
            (
                PushOutcome::Rejected {
                    reason: Some("token a1a1 echoed".into()),
                },
                502,
                serde_json::json!({ "ok": false, "error": "provider_rejected" }),
                None,
            ),
        ];
        for (outcome, want_status, want_json, want_retry) in cases {
            let (relay, _) = relay_with(Some(outcome.clone()), |_| {});
            let request = sign_push(hub(1).signing_key(), ORIGIN, &params(), NOW);
            let (status, json, headers) = read(handle(&relay, IP, &body(&request), NOW).await).await;
            assert_eq!((status, json), (want_status, want_json), "{outcome:?}");
            assert_eq!(
                headers.get(header::RETRY_AFTER).map(|v| v.to_str().unwrap()),
                want_retry,
                "{outcome:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_new_key_for_every_push_gets_no_new_allowance() {
        let (relay, recorder) = relay_with(Some(PushOutcome::Delivered), |c| {
            c.rate_push_unconnected = Rate::new(1, 2);
        });
        let push = |seed: u8| body(&sign_push(hub(seed).signing_key(), ORIGIN, &params(), NOW));
        for seed in 1..=2 {
            assert_eq!(handle(&relay, IP, &push(seed), NOW).await.status(), 200);
        }
        for seed in 3..=10 {
            let (status, json, _) = read(handle(&relay, IP, &push(seed), NOW).await).await;
            assert_eq!(
                (status, json),
                (429, serde_json::json!({ "ok": false, "error": "rate_limited" })),
                "{seed}"
            );
        }
        assert_eq!(recorder.unwrap().seen.lock().unwrap().len(), 2);
        // Another address has its own.
        let other = "198.51.100.7".parse().unwrap();
        assert_eq!(handle(&relay, other, &push(3), NOW).await.status(), 200);
    }

    #[tokio::test]
    async fn each_hub_has_its_own_allowance() {
        let (relay, _) = relay_with(Some(PushOutcome::Delivered), |c| c.rate_push = Rate::new(1, 1));
        let one = sign_push(hub(1).signing_key(), ORIGIN, &params(), NOW);
        let two = sign_push(hub(2).signing_key(), ORIGIN, &params(), NOW);
        assert_eq!(handle(&relay, IP, &body(&one), NOW).await.status(), 200);
        let (status, json, _) = read(handle(&relay, IP, &body(&one), NOW).await).await;
        assert_eq!(
            (status, json),
            (429, serde_json::json!({ "ok": false, "error": "rate_limited" }))
        );
        assert_eq!(handle(&relay, IP, &body(&two), NOW).await.status(), 200);
        // A forged push never spends a hub's allowance.
        let mut forged = sign_push(hub(3).signing_key(), ORIGIN, &params(), NOW);
        forged.ttl_secs += 1;
        assert_eq!(handle(&relay, IP, &body(&forged), NOW).await.status(), 401);
        let three = sign_push(hub(3).signing_key(), ORIGIN, &params(), NOW);
        assert_eq!(handle(&relay, IP, &body(&three), NOW).await.status(), 200);
    }
}
