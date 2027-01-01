//! Limits: frame sizes, flow-control windows, rate limits, stream caps,
//! and the plain HTTP endpoints.

mod common;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::*;
use futures_util::SinkExt;
use pill_link_client::{ClientError, HubIdentity, connect_device};
use pill_link_protocol::frame::data_cost;
use pill_link_protocol::{Frame, close};
use pill_link_server::{Rate, RunningRelay};
use tokio::io::{AsyncWriteExt, DuplexStream};
use tokio_tungstenite::tungstenite::Message;

async fn raw_device(relay_url: &str, identity: &HubIdentity) -> Ws {
    let url = format!("{}/v1/tunnel/{}", ws_base(relay_url), identity.hub_id());
    tokio_tungstenite::connect_async(url).await.unwrap().0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_oversized_device_frame_is_refused() {
    // Refused at the frame's header, without the relay buffering the rest:
    // just over max_frame, and far over it.
    let relay = relay(config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let _hub = echo_hub(&relay, &identity, b"").await;
    for size in [pill_link_protocol::DEFAULT_MAX_FRAME as usize + 1, 1024 * 1024] {
        let mut device = raw_device(&relay.url(), &identity).await;
        device
            .send(Message::Binary(Bytes::from(vec![0u8; size])))
            .await
            .unwrap();
        assert_eq!(close_code(&mut device).await, close::TOO_BIG, "{size} bytes");
    }
    eventually("tunnels closed", || relay.relay().tunnels_open() == 0).await;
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
    // Each frame costs its payload and its header.
    const CHUNK: usize = 8192;
    let cost = data_cost(CHUNK) as usize;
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
    assert_eq!(received, (window / cost) * CHUNK, "no more than the window");
    let left = window - (window / cost) * cost;

    // Granting room for two more frames lets exactly those through.
    hub.send(Message::Binary(
        Frame::Window {
            stream,
            credit: (2 * cost - left) as u32,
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
            assert_eq!(u64::from(credit), data_cost(payload.len()));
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
async fn pairing_links_are_limited_per_address_before_the_id_is_read() {
    let mut config = config();
    config.app_url = Some("https://app.pill.link".into());
    config.rate_pair = Rate::new(1, 3);
    let relay = relay(config).await;
    let hub = HubIdentity::generate().hub_id();
    let path = format!("/pair/{hub}");
    assert_eq!(get(relay.addr(), &path, &[]).await.0, 303);
    assert_eq!(get(relay.addr(), "/pair/NOPE", &[]).await.0, 400);
    // Not UTF-8 once decoded: still this route's 400, and still counted.
    assert_eq!(get(relay.addr(), "/pair/%FF", &[]).await.0, 400);
    for path in [path.as_str(), "/pair/NOPE", "/pair/%FF"] {
        let (status, head, body) = get(relay.addr(), path, &[]).await;
        assert_eq!((status, body.as_str()), (429, "too many pairing requests"), "{path}");
        assert!(head.contains("cache-control: no-store"), "{head}");
        assert!(!head.contains("location:"), "{head}");
    }
    // Its own allowance: secret links and status lookups still answer.
    assert_eq!(get(relay.addr(), &format!("/secret/{hub}"), &[]).await.0, 303);
    assert_eq!(get(relay.addr(), &format!("/v1/hub/{hub}/status"), &[]).await.0, 200);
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn empty_data_frames_are_refused_both_ways() {
    // From a device: the stream closes with a protocol error.
    let relay = relay(config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let _hub = echo_hub(&relay, &identity, b"").await;
    let mut device = raw_device(&relay.url(), &identity).await;
    device.send(Message::Binary(Bytes::new())).await.unwrap();
    assert_eq!(close_code(&mut device).await, close::PROTOCOL);

    // From a hub: the hub is dropped.
    let other = HubIdentity::generate();
    let (mut hub, _) = raw_hub(&relay.url(), &other).await;
    let mut device = raw_device(&relay.url(), &other).await;
    let Some(Frame::Open { stream, .. }) = next_frame(&mut hub, Duration::from_secs(5)).await else {
        panic!("expected an open")
    };
    let mut empty = vec![2u8];
    empty.extend_from_slice(&stream.to_be_bytes());
    hub.send(Message::Binary(Bytes::from(empty))).await.unwrap();
    let (code, _) = bye_code(&mut hub).await;
    assert_eq!(code, close::PROTOCOL);
    assert_eq!(close_code(&mut device).await, close::HUB_GONE);
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ping_flood_is_cut_off_and_pongs_are_coalesced() {
    let relay = relay(config()).await;
    let identity = HubIdentity::generate();
    let (mut hub, _) = raw_hub(&relay.url(), &identity).await;
    // Thousands of pings, without reading a single answer.
    let mut sent = 0;
    for nonce in 0..5000u64 {
        if hub.send(Message::Binary(Frame::Ping { nonce }.encode())).await.is_err() {
            break;
        }
        sent += 1;
    }
    assert!(sent > 20);
    // The relay answered at most the burst, then dropped the hub.
    let mut pongs = 0;
    let code = loop {
        match tokio::time::timeout(Duration::from_secs(5), futures_util::StreamExt::next(&mut hub))
            .await
            .expect("answers in time")
        {
            Some(Ok(Message::Binary(bytes))) => {
                if let Ok(Frame::Pong { .. }) = Frame::decode(&bytes) {
                    pongs += 1;
                }
            }
            Some(Ok(Message::Text(text))) => {
                if let Ok(pill_link_protocol::RelayMessage::Bye { code, .. }) = serde_json::from_str(text.as_str()) {
                    break code;
                }
            }
            Some(Ok(_)) => {}
            Some(Err(_)) | None => break 1006,
        }
    };
    assert_eq!(code, close::LIMIT);
    assert!(pongs <= 11, "{pongs} pongs");
    eventually("hub dropped", || relay.relay().hubs_online() == 0).await;
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_hub_does_not_grow_the_relay() {
    // A hub that reads nothing and grants nothing, while its devices push
    // as fast as they can: the relay forwards at most a window per stream,
    // holds the devices back, then drops the silent hub and lets go of
    // everything.
    let mut config = config();
    config.max_frame = pill_link_protocol::MIN_MAX_FRAME;
    config.window = pill_link_protocol::MIN_MAX_FRAME * 2;
    let window = config.window as usize;
    let relay = relay(config).await;
    let identity = HubIdentity::generate();
    let (mut hub, _) = raw_hub(&relay.url(), &identity).await;
    const DEVICES: usize = 4;
    const FRAME: usize = 16 * 1024;
    let mut pushers = Vec::new();
    for _ in 0..DEVICES {
        let mut device = raw_device(&relay.url(), &identity).await;
        pushers.push(tokio::spawn(async move {
            // Far more than any socket buffers hold.
            for _ in 0..8192 {
                let frame = Bytes::from(vec![7u8; FRAME]);
                if device.send(Message::Binary(frame)).await.is_err() {
                    break;
                }
            }
        }));
    }
    // Per stream at most a window of credit is queued (credit and budget
    // count the same bytes), plus the one frame read and waiting for credit.
    let bound = DEVICES * (window + data_cost(FRAME) as usize);
    for _ in 0..40 {
        let buffered = relay.relay().buffered_bytes();
        assert!(buffered <= bound, "relay buffered {buffered} bytes, bound {bound}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(pushers.iter().all(|p| !p.is_finished()), "the devices are held back");
    // The hub answers no pings: dropped, and every byte let go.
    eventually("silent hub dropped", || relay.relay().hubs_online() == 0).await;
    eventually("buffers freed", || relay.relay().buffered_bytes() == 0).await;
    // What reached the hub was within the window of each stream.
    let mut received = 0;
    while let Some(frame) = next_frame(&mut hub, Duration::from_secs(2)).await {
        if let Frame::Data { payload, .. } = frame {
            received += payload.len();
        }
    }
    assert!(received > 0);
    assert!(received <= DEVICES * window, "{received} bytes reached the hub");
    for pusher in pushers {
        pusher.abort();
    }
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hubs_are_capped_per_address() {
    let mut config = config();
    config.max_hubs_per_ip = 2;
    let relay = relay(config).await;
    let _a = echo_hub(&relay, &Arc::new(HubIdentity::generate()), b"").await;
    let _b = echo_hub(&relay, &Arc::new(HubIdentity::generate()), b"").await;
    match pill_link_client::HubConnection::connect(&relay.url(), Arc::new(HubIdentity::generate())).await {
        Err(ClientError::Rejected { code, .. }) => assert_eq!(code, close::LIMIT),
        other => panic!("expected the limit, got {:?}", other.map(|_| ())),
    }
    assert_eq!(relay.relay().hubs_online(), 2);
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sockets_waiting_to_authenticate_are_capped() {
    let mut config = config();
    config.max_pending_auth = 1;
    config.auth_timeout = Duration::from_secs(2);
    let relay = relay(config).await;
    // One socket holds the only slot by never answering its challenge.
    let (_waiting, _) = raw_challenge(&relay.url()).await;
    match pill_link_client::HubConnection::connect(&relay.url(), Arc::new(HubIdentity::generate())).await {
        Err(ClientError::Refused(503)) => {}
        other => panic!("expected 503, got {:?}", other.map(|_| ())),
    }
    // Once it times out, the slot is free again.
    eventually("slot freed", || relay.relay().pending_auth() == 0).await;
    let _hub = pill_link_client::HubConnection::connect(&relay.url(), Arc::new(HubIdentity::generate()))
        .await
        .unwrap();
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_request_headers_are_cut_off() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut config = config();
    config.header_read_timeout = Duration::from_millis(300);
    let relay = relay(config).await;
    let mut slow = tokio::net::TcpStream::connect(relay.addr()).await.unwrap();
    slow.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n").await.unwrap();
    let mut buf = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), slow.read_to_end(&mut buf)).await;
    assert!(read.is_ok(), "the relay closed the slow connection");
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connections_are_capped() {
    let mut config = config();
    config.max_connections = 2;
    let relay = relay(config).await;
    let first = tokio::net::TcpStream::connect(relay.addr()).await.unwrap();
    let _second = tokio::net::TcpStream::connect(relay.addr()).await.unwrap();
    // A third is not served while two are open...
    let third = tokio::spawn({
        let addr = relay.addr();
        async move { get(addr, "/healthz", &[]).await.0 }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!third.is_finished());
    // ...and is once one closes.
    drop(first);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), third)
            .await
            .unwrap()
            .unwrap(),
        200
    );
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hsts_is_sent_over_https_only() {
    let relay = relay(config()).await;
    let (_, head, _) = get(relay.addr(), "/healthz", &[]).await;
    assert!(!head.contains("strict-transport-security"));
    let (_, head, _) = get(relay.addr(), "/healthz", &[("X-Forwarded-Proto", "https")]).await;
    assert!(
        head.contains("strict-transport-security: max-age=31536000\r\n"),
        "{head}"
    );
    assert!(!head.contains("includesubdomains"), "{head}");
    relay.shutdown().await.unwrap();

    let mut config = common::config();
    config.hsts_include_subdomains = true;
    let relay = common::relay(config).await;
    let (_, head, _) = get(relay.addr(), "/healthz", &[("X-Forwarded-Proto", "https")]).await;
    assert!(
        head.contains("strict-transport-security: max-age=31536000; includesubdomains"),
        "{head}"
    );
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_refuses_a_relay_whose_window_is_too_small() {
    // A fake relay that welcomes the hub with a window no sealed frame fits.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        let challenge = pill_link_protocol::Challenge::new([1; 32], pill_link_protocol::unix_ms());
        ws.send(Message::Text(
            serde_json::to_string(&challenge.message()).unwrap().into(),
        ))
        .await
        .unwrap();
        let _auth = futures_util::StreamExt::next(&mut ws).await;
        let identity_id = HubIdentity::from_secret_bytes(&[9; 32]).hub_id();
        let welcome = pill_link_protocol::RelayMessage::Welcome {
            v: 1,
            hub_id: identity_id,
            replaced: false,
            limits: pill_link_protocol::Limits {
                max_frame: 65_536,
                window: 1000,
                max_streams: 4,
                ping_interval_ms: 20_000,
                idle_timeout_ms: 300_000,
            },
        };
        ws.send(Message::Text(serde_json::to_string(&welcome).unwrap().into()))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    let identity = Arc::new(HubIdentity::from_secret_bytes(&[9; 32]));
    match pill_link_client::HubConnection::connect(&format!("http://{addr}"), identity).await {
        Err(ClientError::Protocol(why)) => assert!(why.contains("too small"), "{why}"),
        other => panic!("expected a refusal, got {:?}", other.map(|_| ())),
    }
}

/// A raw device tunnel to `identity`'s hub that says it comes from `ip`
/// (through a relay that trusts `x-forwarded-for`).
async fn raw_device_from(relay_url: &str, identity: &HubIdentity, ip: &str) -> Ws {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let url = format!("{}/v1/tunnel/{}", ws_base(relay_url), identity.hub_id());
    let mut request = url.into_client_request().unwrap();
    request.headers_mut().insert("x-forwarded-for", ip.parse().unwrap());
    tokio_tungstenite::connect_async(request).await.unwrap().0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_of_stream_opens_from_one_address_does_not_lock_out_another() {
    // Someone who knows a hub's id opens streams to it as fast as
    // they may: they use up their own address's opens, not the hub's.
    let mut config = config();
    config.client_ip_header = Some("x-forwarded-for".parse().unwrap());
    config.rate_stream_open = Rate::new(1, 2);
    let relay = relay(config).await;
    let identity = HubIdentity::generate();
    let (mut hub, _) = raw_hub(&relay.url(), &identity).await;
    let mut attacker = Vec::new();
    for _ in 0..2 {
        attacker.push(raw_device_from(&relay.url(), &identity, "203.0.113.1").await);
        assert!(matches!(
            next_frame(&mut hub, Duration::from_secs(5)).await,
            Some(Frame::Open { .. })
        ));
    }
    let mut refused = raw_device_from(&relay.url(), &identity, "203.0.113.1").await;
    assert_eq!(close_code(&mut refused).await, close::LIMIT);
    // Another address still opens a stream to the same hub.
    let _device = raw_device_from(&relay.url(), &identity, "198.51.100.7").await;
    match next_frame(&mut hub, Duration::from_secs(5)).await {
        Some(Frame::Open { .. }) => {}
        other => panic!("expected an open, got {other:?}"),
    }
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connections_are_capped_per_address_before_any_request() {
    // Sockets that never send a request count against their
    // address as soon as they are accepted.
    use tokio::io::AsyncReadExt;
    let mut config = config();
    config.max_connections_per_ip = 2;
    let relay = relay(config).await;
    let first = tokio::net::TcpStream::connect(relay.addr()).await.unwrap();
    let _second = tokio::net::TcpStream::connect(relay.addr()).await.unwrap();
    // A third from the same address is dropped at once, unread.
    let mut third = tokio::net::TcpStream::connect(relay.addr()).await.unwrap();
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(5), third.read(&mut buf))
        .await
        .expect("dropped promptly");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    // Once one closes, the address may connect again.
    drop(first);
    let mut served = false;
    for _ in 0..100 {
        let probe = tokio::spawn({
            let addr = relay.addr();
            async move { get(addr, "/healthz", &[]).await.0 }
        });
        if let Ok(Ok(200)) = tokio::time::timeout(Duration::from_secs(5), probe).await {
            served = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(served, "the address is served again");
    relay.shutdown().await.unwrap();

    // Behind a proxy every connection comes from the proxy: not capped.
    let mut config = common::config();
    config.max_connections_per_ip = 1;
    config.client_ip_header = Some("fly-client-ip".parse().unwrap());
    let relay = common::relay(config).await;
    let _held = tokio::net::TcpStream::connect(relay.addr()).await.unwrap();
    assert_eq!(get(relay.addr(), "/healthz", &[]).await.0, 200);
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_flooding_its_devices_cannot_starve_another_hub() {
    // An attacker hub floods frames, big and one-byte, into
    // devices that never read. Its streams are shed (4029) once its own
    // share is spent, and another hub and its device keep talking with
    // nothing dropped, though the relay-wide budget holds only a few
    // windows.
    use futures_util::StreamExt;
    use std::collections::HashMap;
    use std::sync::Mutex;

    let mut config = config();
    let window = config.window as usize;
    config.buffer_budget = 6 * window;
    config.max_buffer_per_hub = 2 * window;
    config.write_timeout = Duration::from_secs(2);
    let share = config.max_buffer_per_hub;
    let relay = relay(config).await;

    let attacker = HubIdentity::generate();
    let (hub, _) = raw_hub(&relay.url(), &attacker).await;
    let (sink, mut frames) = hub.split();
    let sink = Arc::new(tokio::sync::Mutex::new(sink));
    const DEVICES: usize = 6;
    let mut devices = Vec::new();
    for _ in 0..DEVICES {
        // Devices that never read, with small socket buffers so they fill
        // quickly.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        let tcp = socket.connect(relay.addr()).await.unwrap();
        let url = format!("{}/v1/tunnel/{}", ws_base(&relay.url()), attacker.hub_id());
        devices.push(tokio_tungstenite::client_async(url, tcp).await.unwrap().0);
    }
    // Credit per stream with when the relay last granted any, and how each
    // stream was closed.
    type Credit = HashMap<u32, (u64, std::time::Instant)>;
    let credit: Arc<Mutex<Credit>> = Arc::default();
    let closed: Arc<Mutex<HashMap<u32, u16>>> = Arc::default();
    let reader = tokio::spawn({
        let (credit, closed, sink) = (credit.clone(), closed.clone(), sink.clone());
        async move {
            while let Some(Ok(message)) = frames.next().await {
                let Message::Binary(bytes) = message else { continue };
                let now = std::time::Instant::now();
                match Frame::decode(&bytes).unwrap() {
                    Frame::Open { stream, window } => {
                        credit.lock().unwrap().insert(stream, (u64::from(window), now));
                    }
                    Frame::Window { stream, credit: more } => {
                        let mut credit = credit.lock().unwrap();
                        let entry = credit.entry(stream).or_insert((0, now));
                        *entry = (entry.0 + u64::from(more), now);
                    }
                    Frame::Close { stream, code, .. } => {
                        closed.lock().unwrap().insert(stream, code);
                    }
                    Frame::Ping { nonce } => {
                        let pong = Message::Binary(Frame::Pong { nonce }.encode());
                        let _ = sink.lock().await.send(pong).await;
                    }
                    _ => {}
                }
            }
        }
    });
    let big = Bytes::from(vec![1u8; pill_link_protocol::DEFAULT_MAX_FRAME as usize]);
    let tiny = Bytes::from_static(b"x");
    let flood = tokio::spawn({
        let (credit, closed, sink) = (credit.clone(), closed.clone(), sink.clone());
        async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            while tokio::time::Instant::now() < deadline {
                let mut batch = Vec::new();
                {
                    let mut credit = credit.lock().unwrap();
                    let closed = closed.lock().unwrap();
                    for (stream, (left, granted)) in credit.iter_mut() {
                        if closed.contains_key(stream) {
                            continue;
                        }
                        // Big frames while they fit; once the device has
                        // stopped draining (no grant for a while), one-byte
                        // frames for every last bit of the credit.
                        while *left >= data_cost(big.len()) {
                            *left -= data_cost(big.len());
                            batch.push(Frame::Data {
                                stream: *stream,
                                payload: big.clone(),
                            });
                        }
                        if granted.elapsed() > Duration::from_millis(100) {
                            while *left >= data_cost(1) {
                                *left -= data_cost(1);
                                batch.push(Frame::Data {
                                    stream: *stream,
                                    payload: tiny.clone(),
                                });
                            }
                        }
                    }
                }
                if batch.is_empty() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    continue;
                }
                let mut sink = sink.lock().await;
                for frame in batch {
                    if sink.send(Message::Binary(frame.encode())).await.is_err() {
                        return;
                    }
                }
            }
        }
    });
    // The attacker's share fills, and its streams start being shed.
    let shed = || closed.lock().unwrap().values().filter(|c| **c == close::LIMIT).count();
    for _ in 0..2000 {
        if shed() > 0 {
            break;
        }
        assert!(
            relay.relay().buffered_bytes() <= share,
            "{}",
            relay.relay().buffered_bytes()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(shed() > 0, "the attacker's streams are shed");

    // Meanwhile another hub and its device carry every message, both ways.
    let victim = Arc::new(HubIdentity::generate());
    let _hub = echo_hub(&relay, &victim, b"echo:").await;
    let mut device = connect_device(&relay.url(), &victim.hub_key()).await.unwrap();
    for i in 0..50u32 {
        let message = vec![(i % 251) as u8; 4000];
        device.send(&message).await.unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(5), device.recv())
            .await
            .expect("answered in time")
            .unwrap()
            .unwrap();
        assert_eq!(&answer[..5], b"echo:");
        assert_eq!(&answer[5..], &message[..]);
        // The attacker never holds more than its share; the victim at most
        // a window each way on top.
        assert!(relay.relay().buffered_bytes() <= share + 2 * window);
    }
    device.close("").await.unwrap();
    flood.abort();
    reader.abort();
    drop(devices);
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_stops_reading_is_closed_after_one_write_timeout() {
    // Once, not twice: the relay does not wait a second write timeout to
    // close a connection the device is not reading.
    let limit = Duration::from_secs(4);
    let mut config = config();
    config.write_timeout = limit;
    let relay = relay(config).await;
    let identity = HubIdentity::generate();
    let (mut hub, _) = raw_hub(&relay.url(), &identity).await;

    // A device that never reads, with a small socket buffer so it fills
    // quickly.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    let tcp = socket.connect(relay.addr()).await.unwrap();
    let url = format!("{}/v1/tunnel/{}", ws_base(&relay.url()), identity.hub_id());
    let device = tokio_tungstenite::client_async(url, tcp).await.unwrap().0;
    let (stream, mut credit) = match next_frame(&mut hub, Duration::from_secs(5)).await {
        Some(Frame::Open { stream, window }) => (stream, u64::from(window)),
        other => panic!("expected an open, got {other:?}"),
    };

    // The hub sends all it may. Every grant is a finished write, so the
    // write that stalls starts at the last one.
    let payload = Bytes::from(vec![1u8; 16 * 1024]);
    let mut last_written = std::time::Instant::now();
    let (code, waited) = loop {
        while credit >= data_cost(payload.len()) {
            credit -= data_cost(payload.len());
            let frame = Frame::Data {
                stream,
                payload: payload.clone(),
            };
            hub.send(Message::Binary(frame.encode())).await.unwrap();
        }
        match next_frame(&mut hub, 4 * limit).await {
            Some(Frame::Window { credit: more, .. }) => {
                credit += u64::from(more);
                last_written = std::time::Instant::now();
            }
            Some(Frame::Close { code, .. }) => break (code, last_written.elapsed()),
            other => panic!("expected a window or a close, got {other:?}"),
        }
    };
    assert_eq!(code, close::IDLE_TIMEOUT);
    assert!(waited > limit / 2, "closed too soon: {waited:?}");
    assert!(waited < limit * 3 / 2, "closed after {waited:?}, not one {limit:?}");
    // Its slot and its share of the buffer are free too.
    eventually("the tunnel is gone", || relay.relay().tunnels_open() == 0).await;
    eventually("its buffer share is back", || relay.relay().buffered_bytes() == 0).await;
    drop(device);
    relay.shutdown().await.unwrap();
}

const METRICS_TOKEN: &str = "metrics-token-0123456789";

/// How many writes the relay has given up on.
async fn write_timeouts(relay: &RunningRelay) -> u64 {
    let bearer = format!("Bearer {METRICS_TOKEN}");
    let (status, _, body) = get(relay.addr(), "/metrics", &[("Authorization", &bearer)]).await;
    assert_eq!(status, 200);
    body.lines()
        .find_map(|line| line.strip_prefix("pill_link_write_timeouts_total "))
        .expect("the metric is there")
        .parse()
        .unwrap()
}

/// Waits until the relay has dropped its end of `pipe`. Reads nothing and
/// sends nothing (an empty write only fails once the other end is gone): a
/// stray byte would end the connection as a broken frame.
async fn dropped(mut pipe: DuplexStream) {
    while pipe.write(&[]).await.is_ok() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_does_not_read_its_close_is_dropped_after_one_write_timeout() {
    // The close is the only thing the relay writes to this device, and it
    // does not fit the pipe: the write that stalls is the close itself.
    let limit = Duration::from_secs(2);
    let mut config = config();
    config.write_timeout = limit;
    config.ping_interval = Duration::from_secs(60);
    config.metrics_token = Some(METRICS_TOKEN.into());
    let relay = relay(config).await;
    let identity = HubIdentity::generate();
    let (mut hub, _) = raw_hub(&relay.url(), &identity).await;
    let device = piped(&relay, &format!("/v1/tunnel/{}", identity.hub_id()), 16).await;
    let stream = match next_frame(&mut hub, Duration::from_secs(5)).await {
        Some(Frame::Open { stream, .. }) => stream,
        other => panic!("expected an open, got {other:?}"),
    };
    assert_eq!(relay.relay().tunnels_open(), 1);

    let close = Frame::Close {
        stream,
        code: close::NORMAL,
        reason: "a reason longer than the pipe".into(),
    };
    let sent = std::time::Instant::now();
    hub.send(Message::Binary(close.encode())).await.unwrap();
    tokio::time::timeout(4 * limit, dropped(device.into_inner()))
        .await
        .expect("the device is dropped");
    let waited = sent.elapsed();
    assert!(waited > limit / 2, "dropped too soon: {waited:?}");
    assert!(waited < limit * 3 / 2, "dropped after {waited:?}, not one {limit:?}");
    eventually("the tunnel is gone", || relay.relay().tunnels_open() == 0).await;
    // It ended as a stalled write, not as a close the device got.
    assert_eq!(write_timeouts(&relay).await, 1);
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_that_stalls_a_write_is_dropped_without_a_second_wait() {
    let limit = Duration::from_secs(3);
    let mut config = config();
    config.write_timeout = limit;
    // The write timeout ends this hub, not a missed heartbeat.
    config.ping_interval = Duration::from_secs(60);
    config.metrics_token = Some(METRICS_TOKEN.into());
    let relay = relay(config).await;
    let identity = HubIdentity::generate();
    let mut hub = piped(&relay, "/v1/hub/connect", 16).await;
    authenticate(&mut hub, &relay.url(), &identity).await;

    // The hub reads nothing more. One frame stalls in its writer; the ones
    // behind it hold their buffer share in its queue.
    let mut device = raw_device(&relay.url(), &identity).await;
    let sent = std::time::Instant::now();
    for _ in 0..3 {
        device
            .send(Message::Binary(Bytes::from(vec![1u8; 16 * 1024])))
            .await
            .unwrap();
    }
    eventually("the frames are queued", || {
        relay.relay().buffered_bytes() >= 3 * 16 * 1024
    })
    .await;
    eventually("the hub is offline", || relay.relay().hubs_online() == 0).await;
    let offline = std::time::Instant::now();
    let waited = sent.elapsed();
    assert!(waited > limit / 2, "offline too soon: {waited:?}");
    assert!(waited < limit * 3 / 2, "offline after {waited:?}, not one {limit:?}");

    // Its socket and its queue's buffer share go with it.
    tokio::time::timeout(4 * limit, dropped(hub.into_inner()))
        .await
        .expect("the hub is dropped");
    eventually("its buffer share is back", || relay.relay().buffered_bytes() == 0).await;
    let lingered = offline.elapsed();
    assert!(lingered < limit / 2, "held for {lingered:?} after the stall");
    assert_eq!(write_timeouts(&relay).await, 1);
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_that_does_not_read_its_bye_is_dropped_after_one_write_timeout() {
    // Under half the five seconds a hub's writer gets to finish, so a
    // second wait would show.
    let limit = Duration::from_secs(2);
    let mut config = config();
    config.write_timeout = limit;
    config.ping_interval = Duration::from_secs(60);
    let relay = relay(config).await;
    let identity = HubIdentity::generate();
    let mut hub = piped(&relay, "/v1/hub/connect", 16).await;
    authenticate(&mut hub, &relay.url(), &identity).await;

    // Another connection takes its place: the relay says bye to this one.
    let taken_over = std::time::Instant::now();
    let _successor = raw_hub(&relay.url(), &identity).await;
    tokio::time::timeout(4 * limit, dropped(hub.into_inner()))
        .await
        .expect("the hub is dropped");
    let waited = taken_over.elapsed();
    assert!(waited > limit / 2, "dropped too soon: {waited:?}");
    assert!(waited < limit * 3 / 2, "dropped after {waited:?}, not one {limit:?}");
    relay.shutdown().await.unwrap();
}
