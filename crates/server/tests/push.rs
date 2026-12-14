//! POST /v1/push/send end to end: a hub signs a push with
//! pill-link-client's `send_push`, a relay on loopback checks it and hands
//! it to a dispatcher, and the hub reads the answer.

mod common;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pill_link_client::{
    HubIdentity, PushEnvironment, PushParams, PushPriority, PushProvider, PushSigner, post_push, send_push,
};
use pill_link_protocol::unix_ms;
use pill_link_server::push::PushFuture;
use pill_link_server::{Config, PushDelivery, PushDispatcher, PushOutcome, Rate, RunningRelay};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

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

fn recorder(outcome: PushOutcome) -> Arc<Recorder> {
    Arc::new(Recorder {
        outcome,
        seen: Mutex::new(Vec::new()),
    })
}

fn params() -> PushParams {
    PushParams {
        provider: PushProvider::Fcm,
        environment: PushEnvironment::Production,
        priority: PushPriority::High,
        ttl_secs: 600,
        device_token: "fMEP0vJqS0:APA91bH-token_value.with:colons".into(),
        ciphertext: vec![0x42; 120],
        collapse_id: Some("thread-1".into()),
        topic: None,
    }
}

async fn relay_with(dispatcher: Option<Arc<Recorder>>, tweak: impl FnOnce(&mut Config)) -> RunningRelay {
    let mut config = Config {
        push: dispatcher.map(|d| d as Arc<dyn PushDispatcher>),
        ..common::config()
    };
    tweak(&mut config);
    common::relay(config).await
}

/// A raw request, for what the client never sends.
async fn raw(addr: SocketAddr, request: String) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap();
    let out = String::from_utf8_lossy(&out).into_owned();
    let status = out.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    (status, out)
}

fn post(addr: SocketAddr, content_type: &str, body: &str) -> String {
    format!(
        "POST /v1/push/send HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[tokio::test]
async fn a_hub_pushes_through_the_relay() {
    let dispatcher = recorder(PushOutcome::Delivered);
    let relay = relay_with(Some(dispatcher.clone()), |_| {}).await;
    let identity = HubIdentity::generate();
    let reply = send_push(&relay.url(), &identity, &params()).await.unwrap();
    assert!(reply.delivered(), "{reply:?}");
    assert!(!reply.drop_token());
    let seen = dispatcher.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].hub_id, identity.hub_id());
    assert_eq!(seen[0].topic, "dev.pill.app");
    assert_eq!(seen[0].request.collapse_id.as_deref(), Some("thread-1"));
    assert_eq!(seen[0].request.origin, relay.relay().origin());
    relay.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_dead_token_comes_back_as_drop_token() {
    let relay = relay_with(Some(recorder(PushOutcome::InvalidToken)), |_| {}).await;
    let reply = send_push(&relay.url(), &HubIdentity::generate(), &params())
        .await
        .unwrap();
    assert_eq!(reply.status, 410);
    assert!(reply.drop_token());
    assert_eq!(reply.response.error.as_deref(), Some("invalid_token"));
    relay.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_relay_without_a_dispatcher_answers_503_after_checking() {
    let relay = relay_with(None, |_| {}).await;
    let identity = HubIdentity::generate();
    let reply = send_push(&relay.url(), &identity, &params()).await.unwrap();
    assert_eq!(reply.status, 503);
    assert_eq!(reply.response.error.as_deref(), Some("push_not_configured"));
    // A push signed for another relay is refused for that first.
    let mut request = identity.sign_push("https://pill.link", &params(), unix_ms()).unwrap();
    let reply = post_push(&relay.url(), &request).await.unwrap();
    assert_eq!(
        (reply.status, reply.response.error.as_deref()),
        (401, Some("wrong_origin"))
    );
    request = identity.sign_push(&relay.url(), &params(), unix_ms() - 31_000).unwrap();
    let reply = post_push(&relay.url(), &request).await.unwrap();
    assert_eq!(
        (reply.status, reply.response.error.as_deref()),
        (401, Some("stale_timestamp"))
    );
    relay.shutdown().await.unwrap();
}

#[tokio::test]
async fn the_route_takes_post_json_up_to_8_kib() {
    let relay = relay_with(Some(recorder(PushOutcome::Delivered)), |_| {}).await;
    let addr = relay.addr();
    let (status, _) = raw(
        addr,
        format!("GET /v1/push/send HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 405);
    let (status, text) = raw(addr, post(addr, "text/plain", "{}")).await;
    assert_eq!(status, 415);
    assert!(text.contains("unsupported_media_type"));
    let (status, text) = raw(addr, post(addr, "application/json", &"x".repeat(8193))).await;
    assert_eq!(status, 413);
    assert!(text.contains("too_large"));
    let (status, text) = raw(addr, post(addr, "application/json; charset=utf-8", "{\"v\":1}")).await;
    assert_eq!(status, 400);
    assert!(text.contains("\"error\":\"malformed\""));
    assert!(text.to_ascii_lowercase().contains("cache-control: no-store"));
    assert!(text.to_ascii_lowercase().contains("x-content-type-options: nosniff"));
    relay.shutdown().await.unwrap();
}

#[tokio::test]
async fn pushes_are_limited_per_address() {
    let relay = relay_with(Some(recorder(PushOutcome::Delivered)), |c| {
        c.rate_push = Rate::new(1, 1)
    })
    .await;
    let first = send_push(&relay.url(), &HubIdentity::generate(), &params())
        .await
        .unwrap();
    assert!(first.delivered());
    // Another hub, same address: the address's allowance is spent.
    let second = send_push(&relay.url(), &HubIdentity::generate(), &params())
        .await
        .unwrap();
    assert_eq!(
        (second.status, second.response.error.as_deref()),
        (429, Some("rate_limited"))
    );
    relay.shutdown().await.unwrap();
}
