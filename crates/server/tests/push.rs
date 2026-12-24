//! POST /v1/push/send end to end: a hub signs a push with
//! pill-link-client's `send_push`, a relay on loopback checks it and hands
//! it to a dispatcher, and the hub reads the answer.

mod common;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pill_link_client::{
    HubConnection, HubIdentity, PushEnvironment, PushParams, PushPriority, PushProvider, PushSigner, post_push,
    send_push,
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

#[tokio::test]
async fn a_connected_hub_is_not_held_to_the_unconnected_allowance() {
    let relay = relay_with(Some(recorder(PushOutcome::Delivered)), |c| {
        c.rate_push_unconnected = Rate::new(1, 1);
    })
    .await;
    let push = async |identity: &HubIdentity| {
        let reply = send_push(&relay.url(), identity, &params()).await.unwrap();
        (reply.status, reply.response.error)
    };
    let refused = (429, Some("rate_limited".to_owned()));
    // One push from any hub that is not connected spends the address's.
    assert_eq!(push(&HubIdentity::generate()).await, (200, None));
    assert_eq!(push(&HubIdentity::generate()).await, refused);
    // A hub that proves its key by connecting has its own, for as long as it stays.
    let identity = Arc::new(HubIdentity::generate());
    assert_eq!(push(&identity).await, refused);
    let connection = HubConnection::connect(&relay.url(), identity.clone()).await.unwrap();
    for _ in 0..3 {
        assert_eq!(push(&identity).await, (200, None));
    }
    connection.close().await;
    let hub_id = identity.hub_id();
    let gone = || relay.relay().hubs_online() == 0;
    common::eventually(&format!("{hub_id} is gone"), gone).await;
    assert_eq!(push(&identity).await, refused);
    relay.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_stalled_body_is_cut_off_with_408() {
    let dispatcher = recorder(PushOutcome::Delivered);
    let relay = relay_with(Some(dispatcher.clone()), |c| {
        c.header_read_timeout = Duration::from_millis(300);
    })
    .await;
    let addr = relay.addr();
    // Headers sent in full, then a promise of 8 KiB that never comes.
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "POST /v1/push/send HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: 8192\r\n\r\n{{\"v\":"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let started = std::time::Instant::now();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut out))
        .await
        .expect("the relay answers and closes instead of waiting for good")
        .unwrap();
    let out = String::from_utf8_lossy(&out);
    assert!(out.starts_with("HTTP/1.1 408"), "{out}");
    assert!(out.contains("\"error\":\"timeout\""), "{out}");
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(dispatcher.seen.lock().unwrap().is_empty());
    relay.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_slow_drip_body_is_cut_off_too() {
    let relay = relay_with(Some(recorder(PushOutcome::Delivered)), |c| {
        c.header_read_timeout = Duration::from_millis(400);
    })
    .await;
    let addr = relay.addr();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "POST /v1/push/send HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: 64\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    // A byte every 100 ms: each read is quick, the whole body is not.
    let drip = tokio::spawn(async move {
        for _ in 0..64 {
            if stream.write_all(b" ").await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let mut out = Vec::new();
        let _ = stream.read_to_end(&mut out).await;
        String::from_utf8_lossy(&out).into_owned()
    });
    let out = tokio::time::timeout(Duration::from_secs(10), drip)
        .await
        .unwrap()
        .unwrap();
    assert!(out.starts_with("HTTP/1.1 408"), "{out}");
    relay.shutdown().await.unwrap();
}

#[test]
fn a_delivery_never_shows_its_token_or_envelope_in_debug() {
    let identity = HubIdentity::from_secret_bytes(&[3; 32]);
    let request = identity.sign_push("https://pill.link", &params(), unix_ms()).unwrap();
    let delivery = PushDelivery {
        hub_id: identity.hub_id(),
        request: request.clone(),
        topic: "dev.pill.app".into(),
    };
    let shown = format!("{delivery:?} {:?}", params());
    assert!(shown.contains(identity.hub_id().as_str()));
    assert!(!shown.contains(&request.device_token), "{shown}");
    assert!(!shown.contains(&request.ciphertext), "{shown}");
}
