//! Limits: frame sizes, flow-control windows, rate limits, stream caps,
//! and the plain HTTP endpoints.

mod common;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::*;
use futures_util::SinkExt;
use pill_link_client::{ClientError, HubIdentity, connect_device};
use pill_link_protocol::{Frame, close};
use pill_link_server::Rate;
use tokio_tungstenite::tungstenite::Message;

async fn raw_device(relay_url: &str, identity: &HubIdentity) -> Ws {
    let url = format!("{}/v1/tunnel/{}", ws_base(relay_url), identity.hub_id());
    tokio_tungstenite::connect_async(url).await.unwrap().0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_oversized_device_frame_is_refused() {
    let relay = relay(config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let _hub = echo_hub(&relay, &identity, b"").await;
    let mut device = raw_device(&relay.url(), &identity).await;
    let too_big = vec![0u8; pill_link_protocol::DEFAULT_MAX_FRAME as usize + 1];
    device.send(Message::Binary(Bytes::from(too_big))).await.unwrap();
    assert_eq!(close_code(&mut device).await, close::TOO_BIG);
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn text_frames_from_a_device_are_refused() {
    let relay = relay(config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let _hub = echo_hub(&relay, &identity, b"").await;
    let mut device = raw_device(&relay.url(), &identity).await;
    device.send(Message::Text("hello".into())).await.unwrap();
    assert_eq!(close_code(&mut device).await, close::UNSUPPORTED_DATA);
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_oversized_hub_frame_drops_the_hub() {
    let relay = relay(config()).await;
    let identity = HubIdentity::generate();
    let (mut hub, limits) = raw_hub(&relay.url(), &identity).await;
    assert_eq!(relay.relay().hubs_online(), 1);
    let frame = Frame::Data {
        stream: 1,
        payload: Bytes::from(vec![0u8; limits.max_frame as usize + 1]),
    };
    let _ = hub.send(Message::Binary(frame.encode())).await;
    assert!(
        next_frame(&mut hub, Duration::from_secs(5)).await.is_none(),
        "the connection ends"
    );
    eventually("hub offline", || relay.relay().hubs_online() == 0).await;
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_relay_holds_device_data_to_the_hubs_window() {
    let mut config = config();
    config.max_frame = pill_link_protocol::MIN_MAX_FRAME;
    config.window = pill_link_protocol::MIN_MAX_FRAME * 2;
    let window = config.window as usize;
    let relay = relay(config).await;
    let identity = HubIdentity::generate();
    let (mut hub, limits) = raw_hub(&relay.url(), &identity).await;
    assert_eq!(limits.window as usize, window);

    let mut device = raw_device(&relay.url(), &identity).await;
    let Some(Frame::Open { stream, window: opened }) = next_frame(&mut hub, Duration::from_secs(5)).await else {
        panic!("expected an open");
    };
    assert_eq!(opened as usize, window);

    // The device sends far more than the window; the hub grants nothing.
    const CHUNK: usize = 8192;
    for i in 0..12u8 {
        device.send(Message::Binary(Bytes::from(vec![i; CHUNK]))).await.unwrap();
    }
    let mut received = 0;
    while let Some(frame) = next_frame(&mut hub, Duration::from_millis(700)).await {
        let Frame::Data { stream: s, payload } = frame else {
            panic!("unexpected {frame:?}")
        };
        assert_eq!(s, stream);
        received += payload.len();
    }
    assert_eq!(received, (window / CHUNK) * CHUNK, "no more than the window");

    // Granting room lets exactly that much more through.
    hub.send(Message::Binary(
        Frame::Window {
            stream,
            credit: (2 * CHUNK) as u32,
        }
        .encode(),
    ))
    .await
    .unwrap();
    let mut more = 0;
    while let Some(Frame::Data { payload, .. }) = next_frame(&mut hub, Duration::from_millis(700)).await {
        more += payload.len();
    }
    assert_eq!(more, 2 * CHUNK);
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_granting_more_than_the_window_loses_the_stream() {
    let relay = relay(config()).await;
    let identity = HubIdentity::generate();
    let (mut hub, _) = raw_hub(&relay.url(), &identity).await;
    let mut device = raw_device(&relay.url(), &identity).await;
    let Some(Frame::Open { stream, .. }) = next_frame(&mut hub, Duration::from_secs(5)).await else {
        panic!()
    };
    hub.send(Message::Binary(Frame::Window { stream, credit: 1 }.encode()))
        .await
        .unwrap();
    assert_eq!(close_code(&mut device).await, close::PROTOCOL);
    match next_frame(&mut hub, Duration::from_secs(5)).await {
        Some(Frame::Close { stream: s, code, .. }) => {
            assert_eq!(s, stream);
            assert_eq!(code, close::PROTOCOL);
        }
        other => panic!("expected a close, got {other:?}"),
    }
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn data_from_the_hub_reaches_the_device_unchanged() {
    // The relay passes payloads byte for byte, whatever they hold.
    let relay = relay(config()).await;
    let identity = HubIdentity::generate();
    let (mut hub, _) = raw_hub(&relay.url(), &identity).await;
    let mut device = raw_device(&relay.url(), &identity).await;
    let Some(Frame::Open { stream, .. }) = next_frame(&mut hub, Duration::from_secs(5)).await else {
        panic!()
    };
    let payload = Bytes::from_static(b"\x00\xffopaque");
    hub.send(Message::Binary(
        Frame::Data {
            stream,
            payload: payload.clone(),
        }
        .encode(),
    ))
    .await
    .unwrap();
    use futures_util::StreamExt;
    let got = loop {
        match device.next().await.unwrap().unwrap() {
            Message::Binary(bytes) => break bytes,
            _ => continue,
        }
    };
    assert_eq!(got, payload);
    // And grants the hub its room back once written.
    match next_frame(&mut hub, Duration::from_secs(5)).await {
        Some(Frame::Window { stream: s, credit }) => {
            assert_eq!(s, stream);
            assert_eq!(credit as usize, payload.len());
        }
        other => panic!("expected a window, got {other:?}"),
    }
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tunnels_are_rate_limited_per_address() {
    let mut config = config();
    config.rate_tunnel = Rate::new(1, 2);
    let relay = relay(config).await;
    let identity = HubIdentity::generate();
    let url = format!("{}/v1/tunnel/{}", ws_base(&relay.url()), identity.hub_id());
    for _ in 0..2 {
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        assert_eq!(close_code(&mut ws).await, close::HUB_OFFLINE);
    }
    match tokio_tungstenite::connect_async(&url).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => assert_eq!(response.status().as_u16(), 429),
        other => panic!("expected 429, got {:?}", other.map(|_| ())),
    }
    assert!(relay.relay().hubs_online() == 0);
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_tunnels_are_capped_per_address() {
    let mut config = config();
    config.max_tunnels_per_ip = 1;
    let relay = relay(config).await;
    let identity = Arc::new(HubIdentity::generate());
    let _hub = echo_hub(&relay, &identity, b"").await;
    let first = connect_device(&relay.url(), &identity.hub_key()).await.unwrap();
    match connect_device(&relay.url(), &identity.hub_key()).await {
        Err(ClientError::Refused(429)) => {}
        other => panic!("expected 429, got {:?}", other.map(|_| ())),
    }
    first.close("").await.unwrap();
    eventually("slot released", || relay.relay().tunnels_open() == 0).await;
    let _again = connect_device(&relay.url(), &identity.hub_key()).await.unwrap();
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streams_per_hub_are_capped() {
    let mut config = config();
    config.max_streams_per_hub = 2;
    let relay = relay(config).await;
    let identity = Arc::new(HubIdentity::generate());
    let _hub = echo_hub(&relay, &identity, b"").await;
    let _a = connect_device(&relay.url(), &identity.hub_key()).await.unwrap();
    let _b = connect_device(&relay.url(), &identity.hub_key()).await.unwrap();
    match connect_device(&relay.url(), &identity.hub_key()).await {
        Err(ClientError::Closed { code, .. }) => assert_eq!(code, close::LIMIT),
        other => panic!("expected the limit, got {:?}", other.map(|_| ())),
    }
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hub_connections_are_rate_limited() {
    let mut config = config();
    config.rate_hub_connect = Rate::new(1, 1);
    let relay = relay(config).await;
    let identity = Arc::new(HubIdentity::generate());
    let _first = pill_link_client::HubConnection::connect(&relay.url(), identity.clone())
        .await
        .unwrap();
    match pill_link_client::HubConnection::connect(&relay.url(), identity.clone()).await {
        Err(ClientError::Refused(429)) => {}
        other => panic!("expected 429, got {:?}", other.map(|_| ())),
    }
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn health_and_status() {
    let relay = relay(config()).await;
    let (status, head, body) = get(relay.addr(), "/healthz", &[]).await;
    assert_eq!(status, 200);
    assert!(head.contains("cache-control: no-store"));
    assert!(head.contains("x-content-type-options: nosniff"));
    let health: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(health["ok"], true);
    assert_eq!(health["hubs"], 0);
    assert_eq!(health["tunnels"], 0);

    let identity = Arc::new(HubIdentity::generate());
    let path = format!("/v1/hub/{}/status", identity.hub_id());
    let (status, head, body) = get(relay.addr(), &path, &[]).await;
    assert_eq!(status, 200);
    assert!(head.contains("access-control-allow-origin: *"));
    assert_eq!(body, r#"{"online":false}"#);

    let _hub = echo_hub(&relay, &identity, b"").await;
    let _device = connect_device(&relay.url(), &identity.hub_key()).await.unwrap();
    let (_, _, body) = get(relay.addr(), &path, &[]).await;
    assert_eq!(body, r#"{"online":true}"#);
    let (_, _, body) = get(relay.addr(), "/healthz", &[]).await;
    let health: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(health["hubs"], 1);
    assert_eq!(health["tunnels"], 1);
    // Health names no hub.
    assert!(!body.contains(identity.hub_id().as_str()));

    let (status, _, _) = get(relay.addr(), "/v1/hub/NOT-AN-ID/status", &[]).await;
    assert_eq!(status, 400);
    let (status, _, _) = get(relay.addr(), "/v1/tunnel/NOT-AN-ID", &[]).await;
    assert_eq!(status, 400);
    let (status, _, _) = get(relay.addr(), "/nope", &[]).await;
    assert_eq!(status, 404);
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_is_rate_limited() {
    let mut config = config();
    config.rate_status = Rate::new(1, 2);
    let relay = relay(config).await;
    let path = format!("/v1/hub/{}/status", HubIdentity::generate().hub_id());
    assert_eq!(get(relay.addr(), &path, &[]).await.0, 200);
    assert_eq!(get(relay.addr(), &path, &[]).await.0, 200);
    assert_eq!(get(relay.addr(), &path, &[]).await.0, 429);
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pairing_links_land_without_the_fragment() {
    let identity = HubIdentity::generate();
    let path = format!("/pair/{}", identity.hub_id());

    let relay_page = relay(config()).await;
    let (status, head, body) = get(relay_page.addr(), &path, &[]).await;
    assert_eq!(status, 200);
    assert!(head.contains("content-security-policy: default-src 'none'"));
    assert!(body.contains("Open this link in Pill"));
    assert!(body.contains(identity.hub_id().as_str()));
    assert_eq!(get(relay_page.addr(), "/pair/x", &[]).await.0, 400);
    relay_page.shutdown().await.unwrap();

    let mut config = config();
    config.app_url = Some("https://app.example.com/connect".into());
    config.public_url = Some("https://relay.example.com".into());
    let relay_redirect = relay(config).await;
    let (status, head, _) = get(relay_redirect.addr(), &path, &[]).await;
    assert_eq!(status, 303);
    let expected = format!(
        "location: https://app.example.com/connect?relay=https%3a%2f%2frelay.example.com&hub={}",
        identity.hub_id()
    );
    assert!(head.contains(&expected), "{head}");
    relay_redirect.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_need_their_token() {
    let relay_off = relay(config()).await;
    assert_eq!(get(relay_off.addr(), "/metrics", &[]).await.0, 404);
    relay_off.shutdown().await.unwrap();

    let mut config = config();
    config.metrics_token = Some("metrics-token-0123456789".into());
    let relay = relay(config).await;
    assert_eq!(get(relay.addr(), "/metrics", &[]).await.0, 401);
    assert_eq!(
        get(relay.addr(), "/metrics", &[("Authorization", "Bearer wrong")])
            .await
            .0,
        401
    );
    let (status, _, body) = get(
        relay.addr(),
        "/metrics",
        &[("Authorization", "Bearer metrics-token-0123456789")],
    )
    .await;
    assert_eq!(status, 200);
    assert!(body.contains("pill_link_hubs_online 0"));
    assert!(body.contains("pill_link_bytes_relayed_total"));
    relay.shutdown().await.unwrap();
}
