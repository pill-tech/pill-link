//! The hub's connect path with its id (`/v1/hub/connect/{hub_id}`) next to
//! the legacy one, and the hub's RFC 6455 heartbeat.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use futures_util::{SinkExt, StreamExt};
use pill_link_client::{HubConnection, HubIdentity, connect_device};
use pill_link_protocol::{Frame, HubMessage, RelayMessage, auth::decode_challenge, close, unix_ms};
use tokio_tungstenite::tungstenite::Message;

/// A raw hub on `path` that answers the challenge as `identity`: the
/// relay's first answer after that (welcome or bye).
async fn raw_auth(relay_url: &str, path: &str, identity: &HubIdentity) -> (Ws, RelayMessage) {
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("{}{path}", ws_base(relay_url)))
        .await
        .unwrap();
    let challenge = match next_relay_message(&mut ws).await {
        RelayMessage::Challenge { challenge, .. } => decode_challenge(&challenge).unwrap(),
        other => panic!("expected a challenge, got {other:?}"),
    };
    let origin = pill_link_protocol::canonical_origin(relay_url).unwrap();
    let auth = HubMessage::Auth(identity.sign_auth(&origin, &challenge, unix_ms()));
    ws.send(Message::Text(serde_json::to_string(&auth).unwrap().into()))
        .await
        .unwrap();
    let answer = next_relay_message(&mut ws).await;
    (ws, answer)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_connects_with_its_id_in_the_path() {
    let relay = relay(config()).await;
    let identity = HubIdentity::generate();
    let path = pill_link_protocol::hub_connect_path(&identity.hub_id());
    let (_ws, answer) = raw_auth(&relay.url(), &path, &identity).await;
    match answer {
        RelayMessage::Welcome { hub_id, replaced, .. } => {
            assert_eq!(hub_id, identity.hub_id());
            assert!(!replaced);
        }
        other => panic!("expected a welcome, got {other:?}"),
    }
    eventually("hub online", || relay.relay().hubs_online() == 1).await;
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_legacy_path_still_takes_older_hubs() {
    let relay = relay(config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let (_ws, answer) = raw_auth(&relay.url(), pill_link_protocol::HUB_CONNECT_PATH, &identity).await;
    assert!(matches!(answer, RelayMessage::Welcome { .. }), "{answer:?}");
    eventually("hub online", || relay.relay().hubs_online() == 1).await;
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proof_for_another_id_than_the_path_is_refused() {
    // The hub names one id in the path and proves another key: the proof is
    // valid, but not for the hub it claimed to be.
    let relay = relay(config()).await;
    let named = HubIdentity::generate();
    let prover = HubIdentity::generate();
    let path = pill_link_protocol::hub_connect_path(&named.hub_id());
    let (mut ws, answer) = raw_auth(&relay.url(), &path, &prover).await;
    match answer {
        RelayMessage::Bye { code, reason } => {
            assert_eq!(code, close::AUTH_FAILED);
            assert!(reason.contains("hub id"), "{reason}");
        }
        other => panic!("expected a bye, got {other:?}"),
    }
    assert_eq!(close_code(&mut ws).await, close::AUTH_FAILED);
    assert_eq!(relay.relay().hubs_online(), 0);
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_id_in_the_connect_path_is_refused_before_the_upgrade() {
    let relay = relay(config()).await;
    for bad in ["NOPE", "aaaa", &"1".repeat(32)] {
        let url = format!("{}/v1/hub/connect/{bad}", ws_base(&relay.url()));
        match tokio_tungstenite::connect_async(url).await {
            Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
                assert_eq!(response.status(), 400, "{bad}");
            }
            other => panic!("expected HTTP 400 for {bad}, got {:?}", other.map(|_| ())),
        }
    }
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_client_dials_its_id_and_serves_streams() {
    let relay = relay(config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let _hub = echo_hub(&relay, &identity, b"echo:").await;
    let mut device = connect_device(&relay.url(), &identity.hub_key()).await.unwrap();
    device.send(b"hi").await.unwrap();
    assert_eq!(device.recv().await.unwrap().unwrap(), b"echo:hi");
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_pings_from_a_hub_keep_it_alive_and_are_answered() {
    // ping_interval 1 s: a hub the relay hears nothing from for 3 s is
    // dropped. This hub sends only RFC 6455 pings (no frame, not even a pong
    // to the relay's pings), and they alone keep it online.
    let relay = relay(config()).await;
    let identity = HubIdentity::generate();
    let (ws, _) = raw_hub(&relay.url(), &identity).await;
    let (mut sink, mut stream) = ws.split();
    let pongs = Arc::new(AtomicUsize::new(0));
    let seen = pongs.clone();
    let reader = tokio::spawn(async move {
        while let Some(Ok(message)) = stream.next().await {
            match message {
                Message::Pong(payload) => {
                    assert_eq!(payload.len(), 8, "the pong echoes the 8-byte nonce");
                    seen.fetch_add(1, Ordering::SeqCst);
                }
                Message::Text(text) => {
                    if let Ok(RelayMessage::Bye { code, .. }) = serde_json::from_str(text.as_str()) {
                        return Some(code);
                    }
                }
                _ => {}
            }
        }
        None
    });
    for n in 0..9u64 {
        sink.send(Message::Ping(n.to_be_bytes().to_vec().into())).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    // 4.5 s with nothing but pings: still online, every ping answered.
    assert_eq!(relay.relay().hubs_online(), 1);
    eventually("pongs", || pongs.load(Ordering::SeqCst) >= 9).await;
    // Silent from now on: dropped for its missed heartbeat.
    let code = tokio::time::timeout(Duration::from_secs(10), reader)
        .await
        .expect("dropped in time")
        .unwrap();
    assert_eq!(code, Some(close::HEARTBEAT_TIMEOUT));
    eventually("hub dropped", || relay.relay().hubs_online() == 0).await;
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_websocket_ping_flood_from_a_hub_is_cut_off() {
    let relay = relay(config()).await;
    let identity = HubIdentity::generate();
    let (mut hub, _) = raw_hub(&relay.url(), &identity).await;
    for n in 0..5000u64 {
        if hub.send(Message::Ping(n.to_be_bytes().to_vec().into())).await.is_err() {
            break;
        }
    }
    assert_eq!(bye_code(&mut hub).await.0, close::LIMIT);
    eventually("hub dropped", || relay.relay().hubs_online() == 0).await;
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_client_heartbeat_is_a_websocket_ping_not_a_frame() {
    // Everything the hub sends goes through a recording proxy; over a few
    // heartbeats it sends RFC 6455 pings with an 8-byte nonce, and never a
    // binary Ping frame (which would wake a Durable Object relay).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = listener.local_addr().unwrap();
    let (hub_proxy, hub_wire) = recording_proxy(relay_addr).await;
    let mut config = config();
    config.public_url = Some(format!("http://{hub_proxy}"));
    let relay = pill_link_server::RunningRelay::start_on(listener, config).unwrap();

    let identity = Arc::new(HubIdentity::generate());
    let connection = HubConnection::connect(&format!("http://{hub_proxy}"), identity.clone())
        .await
        .unwrap();
    // The welcome announced a 1 s ping interval: wait out a few.
    tokio::time::sleep(Duration::from_millis(3500)).await;
    assert!(connection.disconnect().is_none(), "{:?}", connection.disconnect());

    let (pings, frame_pings, frame_pongs) = {
        let wires = hub_wire.lock().unwrap();
        let wire = wires.first().unwrap().lock().unwrap();
        let up = ws_frames(&wire.up);
        let frame = |payload: &Vec<u8>| Frame::decode(&payload.clone().into());
        (
            up.iter().filter(|(op, p)| *op == 0x9 && p.len() == 8).count(),
            up.iter()
                .filter(|(op, p)| *op == 0x2 && matches!(frame(p), Ok(Frame::Ping { .. })))
                .count(),
            up.iter()
                .filter(|(op, p)| *op == 0x2 && matches!(frame(p), Ok(Frame::Pong { .. })))
                .count(),
        )
    };
    assert!(pings >= 2, "the hub sent {pings} websocket pings");
    assert_eq!(frame_pings, 0, "binary Ping frames from the hub");
    // The relay still pings with frames, and the hub answers them.
    assert!(frame_pongs >= 2, "the hub answered {frame_pongs} of the relay's pings");
    connection.close().await;
    relay.shutdown().await.unwrap();
}
