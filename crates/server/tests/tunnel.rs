//! End to end: a real relay on loopback, a hub and devices, through the
//! public client library.

mod common;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use futures_util::SinkExt;
use pill_link_client::{
    ClientError, DeviceOptions, HubConnection, HubIdentity, HubOptions, ServeEnd, connect_device, connect_device_url,
    serve, tunnel_url,
};
use pill_link_crypto::CryptoError;
use pill_link_protocol::close;

const SECRET: &[u8] = b"pill-secret-workspace-data:4f7c1e9a";
const SECRET_REPLY: &[u8] = b"pill-secret-hub-answer:b81d02f6";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_sees_only_ciphertext() {
    // The hub reaches the relay through a proxy, so the relay's origin is
    // the proxy's: that is the address the hub dialed and signs.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = listener.local_addr().unwrap();
    let (hub_proxy, hub_wire) = recording_proxy(relay_addr).await;
    let (device_proxy, device_wire) = recording_proxy(relay_addr).await;
    let mut config = config();
    config.public_url = Some(format!("http://{hub_proxy}"));
    let relay = pill_link_server::RunningRelay::start_on(listener, config).unwrap();

    let identity = Arc::new(HubIdentity::generate());
    let mut hub = HubConnection::connect(&format!("http://{hub_proxy}"), identity.clone())
        .await
        .unwrap();
    let hub_task = tokio::spawn(async move {
        let pending = hub.accept().await.unwrap();
        let mut stream = pending.handshake().await.unwrap();
        let mut seen = Vec::new();
        while let Some(message) = stream.recv().await.unwrap() {
            seen.push(message.clone());
            let mut answer = SECRET_REPLY.to_vec();
            answer.extend_from_slice(&message);
            stream.send(&answer).await.unwrap();
        }
        seen
    });

    let mut device = connect_device(&format!("http://{device_proxy}"), &identity.hub_key())
        .await
        .unwrap();
    // A Pill feed message, an HTTP request and a large binary body.
    let messages: Vec<Vec<u8>> = vec![
        [
            br#"{"t":"pair","token":""#.as_slice(),
            SECRET,
            br#"","name":"Pixel 9"}"#,
        ]
        .concat(),
        [
            b"GET /api/secret HTTP/1.1\r\nauthorization: Bearer ".as_slice(),
            SECRET,
            b"\r\n\r\n",
        ]
        .concat(),
        SECRET.repeat(4000),
    ];
    for message in &messages {
        device.send(message).await.unwrap();
        let answer = device.recv().await.unwrap().unwrap();
        assert_eq!(answer, [SECRET_REPLY, message.as_slice()].concat());
    }
    device.close("done").await.unwrap();
    let seen = tokio::time::timeout(Duration::from_secs(5), hub_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(seen, messages);

    let mut payloads = 0;
    let mut hellos = 0;
    let mut controls = 0;
    for wires in [&hub_wire, &device_wire] {
        for wire in wires.lock().unwrap().iter() {
            let wire = wire.lock().unwrap();
            for raw in [&wire.up, &wire.down] {
                // Not in the raw bytes...
                assert!(
                    !contains(raw, SECRET) && !contains(raw, SECRET_REPLY),
                    "plaintext on the wire"
                );
                // ...nor in any frame's payload once its mask is removed.
                for (opcode, payload) in ws_frames(raw) {
                    assert!(!contains(&payload, SECRET), "plaintext in a relayed frame");
                    assert!(!contains(&payload, SECRET_REPLY), "plaintext in a relayed frame");
                    payloads += 1;
                    if payload.starts_with(b"PLK1\x01") {
                        hellos += 1;
                    }
                    if opcode == 1 && (contains(&payload, br#""t":"auth""#) || contains(&payload, br#""t":"welcome""#))
                    {
                        controls += 1;
                    }
                }
            }
        }
    }
    // The capture really saw the traffic: the device's (masked) hello, the
    // hub's hello as relayed in a data frame, and the hub's auth and welcome.
    assert!(payloads > 20, "{payloads}");
    assert_eq!(hellos, 1, "the device's hello, unmasked");
    assert_eq!(controls, 2);
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_streams_at_once() {
    let relay = relay(config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let _hub = echo_hub(&relay, &identity, b"echo:").await;

    let mut tasks = Vec::new();
    for n in 0..16u32 {
        let url = relay.url();
        let key = identity.hub_key();
        tasks.push(tokio::spawn(async move {
            let mut device = connect_device(&url, &key).await.unwrap();
            for i in 0..20u32 {
                let size = if i == 7 {
                    200_000
                } else {
                    (n * 31 + i * 17) as usize % 3000
                };
                let message: Vec<u8> = (0..size).map(|j| (j as u32 ^ n ^ i) as u8).collect();
                device.send(&message).await.unwrap();
                let answer = device.recv().await.unwrap().unwrap();
                assert_eq!(&answer[..5], b"echo:");
                assert_eq!(&answer[5..], &message[..]);
            }
            let id = device.session_id();
            device.close("").await.unwrap();
            id
        }));
    }
    let mut ids = HashSet::new();
    for task in tasks {
        assert!(
            ids.insert(
                tokio::time::timeout(Duration::from_secs(30), task)
                    .await
                    .unwrap()
                    .unwrap()
            )
        );
    }
    assert_eq!(ids.len(), 16);
    eventually("streams released", || relay.relay().tunnels_open() == 0).await;
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_directions_stream_at_once() {
    // The hub pushes a large burst while the device is still sending: the
    // windows must not deadlock either side.
    let relay = relay(config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let mut hub = HubConnection::connect(&relay.url(), identity.clone()).await.unwrap();
    tokio::spawn(async move {
        let stream = hub.accept().await.unwrap().handshake().await.unwrap();
        let (mut tx, mut rx) = stream.split();
        let push = tokio::spawn(async move {
            for i in 0..200u32 {
                tx.send(&vec![i as u8; 8_000]).await.unwrap();
            }
            tx
        });
        let mut got = 0;
        while let Ok(Some(_)) = rx.recv().await {
            got += 1;
            if got == 200 {
                break;
            }
        }
        let tx = push.await.unwrap();
        tx.close("all sent").await.unwrap();
        drop(hub);
    });
    let device = connect_device(&relay.url(), &identity.hub_key()).await.unwrap();
    let (mut tx, mut rx) = device.split();
    let send = tokio::spawn(async move {
        for i in 0..200u32 {
            tx.send(&vec![i as u8; 8_000]).await.unwrap();
        }
    });
    let mut received = 0;
    while let Some(message) = tokio::time::timeout(Duration::from_secs(20), rx.recv())
        .await
        .unwrap()
        .unwrap()
    {
        assert_eq!(message, vec![received as u8; 8_000]);
        received += 1;
    }
    assert_eq!(received, 200);
    send.await.unwrap();
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_hub_connection_takes_over_and_closes_stale_streams() {
    let relay = relay(config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let first = echo_hub(&relay, &identity, b"first:").await;

    let mut old_device = connect_device(&relay.url(), &identity.hub_key()).await.unwrap();
    old_device.send(b"hi").await.unwrap();
    assert_eq!(old_device.recv().await.unwrap().unwrap(), b"first:hi");

    let second = HubConnection::connect(&relay.url(), identity.clone()).await.unwrap();
    assert!(second.welcome().replaced);
    let _second = spawn_echo_hub(second, b"second:");

    // The old connection was told why and its streams were closed.
    let old = tokio::time::timeout(Duration::from_secs(5), first)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(old.disconnect().unwrap().code, close::REPLACED);
    match old_device.recv().await {
        Err(ClientError::Closed { code, .. }) => assert_eq!(code, close::HUB_GONE),
        other => panic!("stale stream should be closed, got {other:?}"),
    }

    // New streams reach the new connection.
    let mut device = connect_device(&relay.url(), &identity.hub_key()).await.unwrap();
    device.send(b"hi").await.unwrap();
    assert_eq!(device.recv().await.unwrap().unwrap(), b"second:hi");
    assert_eq!(relay.relay().hubs_online(), 1);
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hub_disconnect_closes_streams_and_reconnect_serves_new_ones() {
    let relay = relay(config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let mut hub = HubConnection::connect(&relay.url(), identity.clone()).await.unwrap();
    let accept = tokio::spawn(async move {
        let pending = hub.accept().await.unwrap();
        let stream = pending.handshake().await.unwrap();
        (hub, stream)
    });
    let mut device = connect_device(&relay.url(), &identity.hub_key()).await.unwrap();
    let (hub, _stream) = accept.await.unwrap();

    hub.close().await;
    match tokio::time::timeout(Duration::from_secs(5), device.recv())
        .await
        .unwrap()
    {
        Err(ClientError::Closed { code, .. }) => assert_eq!(code, close::HUB_GONE),
        other => panic!("expected the stream closed, got {other:?}"),
    }
    eventually("hub offline", || relay.relay().hubs_online() == 0).await;
    match connect_device(&relay.url(), &identity.hub_key()).await {
        Err(ClientError::Closed { code, .. }) => assert_eq!(code, close::HUB_OFFLINE),
        other => panic!("expected hub offline, got {:?}", other.map(|_| ())),
    }

    let _hub = echo_hub(&relay, &identity, b"back:").await;
    let mut device = connect_device(&relay.url(), &identity.hub_key()).await.unwrap();
    device.send(b"x").await.unwrap();
    assert_eq!(device.recv().await.unwrap().unwrap(), b"back:x");
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_closing_its_end_reaches_the_hub() {
    let relay = relay(config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let mut hub = HubConnection::connect(&relay.url(), identity.clone()).await.unwrap();
    let hub_side = tokio::spawn(async move {
        let mut stream = hub.accept().await.unwrap().handshake().await.unwrap();
        let first = stream.recv().await;
        let second = stream.recv().await;
        (first.unwrap(), second.unwrap())
    });
    let mut device = connect_device(&relay.url(), &identity.hub_key()).await.unwrap();
    device.send(b"one").await.unwrap();
    device.close("bye").await.unwrap();
    let (first, second) = tokio::time::timeout(Duration::from_secs(5), hub_side)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first, Some(b"one".to_vec()));
    assert_eq!(second, None, "an end-to-end close, not a cut");
    eventually("stream released", || relay.relay().tunnels_open() == 0).await;
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_vanishes_is_a_cut_not_a_close() {
    let relay = relay(config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let mut hub = HubConnection::connect(&relay.url(), identity.clone()).await.unwrap();
    let hub_side = tokio::spawn(async move {
        let mut stream = hub.accept().await.unwrap().handshake().await.unwrap();
        stream.recv().await
    });
    let device = connect_device(&relay.url(), &identity.hub_key()).await.unwrap();
    drop(device);
    let result = tokio::time::timeout(Duration::from_secs(5), hub_side)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(ClientError::Closed { .. })), "{result:?}");
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_refuses_a_hub_with_another_key() {
    // The relay connects the device to the hub named in the URL, but the
    // device was given another key: the handshake fails end to end.
    let relay = relay(config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let _hub = echo_hub(&relay, &identity, b"").await;
    let other = HubIdentity::generate();
    let url = tunnel_url(&relay.url(), &identity.hub_id()).unwrap();
    match connect_device_url(&url, &other.hub_key(), DeviceOptions::default()).await {
        Err(ClientError::Crypto(CryptoError::BadSignature)) => {}
        other => panic!("expected a bad signature, got {:?}", other.map(|_| ())),
    }
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_with_a_forged_key_is_refused() {
    let relay = relay(config()).await;
    let victim = HubIdentity::generate();
    let attacker = HubIdentity::generate();
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("{}/v1/hub/connect", ws_base(&relay.url())))
        .await
        .unwrap();
    let challenge = match next_relay_message(&mut ws).await {
        pill_link_protocol::RelayMessage::Challenge { challenge, .. } => {
            pill_link_protocol::auth::decode_challenge(&challenge).unwrap()
        }
        other => panic!("{other:?}"),
    };
    let origin = pill_link_protocol::canonical_origin(&relay.url()).unwrap();
    let mut auth = attacker.sign_auth(&origin, &challenge, pill_link_protocol::unix_ms());
    auth.hub_key = victim.hub_key().to_string();
    let text = serde_json::to_string(&pill_link_protocol::HubMessage::Auth(auth)).unwrap();
    ws.send(tokio_tungstenite::tungstenite::Message::Text(text.into()))
        .await
        .unwrap();
    match next_relay_message(&mut ws).await {
        pill_link_protocol::RelayMessage::Bye { code, .. } => assert_eq!(code, close::AUTH_FAILED),
        other => panic!("{other:?}"),
    }
    assert_eq!(relay.relay().hubs_online(), 0);
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_with_a_stale_clock_is_refused() {
    let relay = relay(config()).await;
    let identity = HubIdentity::generate();
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("{}/v1/hub/connect", ws_base(&relay.url())))
        .await
        .unwrap();
    let challenge = match next_relay_message(&mut ws).await {
        pill_link_protocol::RelayMessage::Challenge { challenge, .. } => {
            pill_link_protocol::auth::decode_challenge(&challenge).unwrap()
        }
        other => panic!("{other:?}"),
    };
    let origin = pill_link_protocol::canonical_origin(&relay.url()).unwrap();
    let auth = identity.sign_auth(&origin, &challenge, pill_link_protocol::unix_ms() - 10 * 60 * 1000);
    let text = serde_json::to_string(&pill_link_protocol::HubMessage::Auth(auth)).unwrap();
    ws.send(tokio_tungstenite::tungstenite::Message::Text(text.into()))
        .await
        .unwrap();
    match next_relay_message(&mut ws).await {
        pill_link_protocol::RelayMessage::Bye { code, reason } => {
            assert_eq!(code, close::AUTH_FAILED);
            assert!(reason.contains("timestamp"), "{reason}");
        }
        other => panic!("{other:?}"),
    }
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_streams_are_closed() {
    let mut config = config();
    config.idle_timeout = Duration::from_millis(400);
    // No pings (which a live device answers) before the idle timeout.
    config.ping_interval = Duration::from_secs(30);
    let relay = relay(config).await;
    let identity = Arc::new(HubIdentity::generate());
    let _hub = echo_hub(&relay, &identity, b"").await;
    let mut device = connect_device(&relay.url(), &identity.hub_key()).await.unwrap();
    match tokio::time::timeout(Duration::from_secs(5), device.recv())
        .await
        .unwrap()
    {
        Err(ClientError::Closed { code, .. }) => assert_eq!(code, close::IDLE_TIMEOUT),
        other => panic!("expected an idle close, got {other:?}"),
    }
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_closes_everything_in_time() {
    let relay = relay(config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let hub = echo_hub(&relay, &identity, b"").await;
    let mut device = connect_device(&relay.url(), &identity.hub_key()).await.unwrap();
    device.send(b"x").await.unwrap();
    assert_eq!(device.recv().await.unwrap().unwrap(), b"x");

    let started = std::time::Instant::now();
    relay.shutdown().await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    match device.recv().await {
        Err(ClientError::Closed { code, .. }) => assert_eq!(code, close::GOING_AWAY),
        other => panic!("{other:?}"),
    }
    let hub = tokio::time::timeout(Duration::from_secs(5), hub)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(hub.disconnect().unwrap().code, close::GOING_AWAY);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serve_reconnects_after_the_relay_restarts() {
    let first = relay(config()).await;
    let addr = first.addr();
    let identity = Arc::new(HubIdentity::generate());
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let url = first.url();
    let served = {
        let identity = identity.clone();
        tokio::spawn(async move {
            serve(&url, identity, HubOptions::default(), stopped, |stream| {
                echo(stream, b"served:")
            })
            .await
        })
    };
    eventually("hub online", || first.relay().hubs_online() == 1).await;
    let mut device = connect_device(&first.url(), &identity.hub_key()).await.unwrap();
    device.send(b"1").await.unwrap();
    assert_eq!(device.recv().await.unwrap().unwrap(), b"served:1");

    first.shutdown().await.unwrap();
    let mut config = config();
    config.listen = addr;
    let second = relay(config).await;
    let second_relay = second.relay().clone();
    eventually("hub back online", || second_relay.hubs_online() == 1).await;
    let mut device = connect_device(&second.url(), &identity.hub_key()).await.unwrap();
    device.send(b"2").await.unwrap();
    assert_eq!(device.recv().await.unwrap().unwrap(), b"served:2");

    stop.send(true).unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), served)
            .await
            .unwrap()
            .unwrap(),
        ServeEnd::Shutdown
    );
    second.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serve_stops_when_another_connection_takes_over() {
    let relay = relay(config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let (_stop, stopped) = tokio::sync::watch::channel(false);
    let url = relay.url();
    let served = {
        let identity = identity.clone();
        let options = HubOptions {
            stop_after_replaced: 1,
            ..HubOptions::default()
        };
        tokio::spawn(async move { serve(&url, identity, options, stopped, |s| echo(s, b"")).await })
    };
    eventually("hub online", || relay.relay().hubs_online() == 1).await;
    let _other = echo_hub(&relay, &identity, b"").await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), served)
            .await
            .unwrap()
            .unwrap(),
        ServeEnd::Replaced
    );
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serve_rides_out_a_takeover_below_its_threshold() {
    // A rolling upgrade: the old process briefly reconnects and takes the
    // hub over. The new one waits and takes it back instead of stopping.
    let relay = relay(config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let url = relay.url();
    let served = {
        let identity = identity.clone();
        let options = HubOptions {
            stop_after_replaced: 2,
            replaced_backoff: Duration::from_millis(200),
            ..HubOptions::default()
        };
        tokio::spawn(async move { serve(&url, identity, options, stopped, |s| echo(s, b"served:")).await })
    };
    eventually("hub online", || relay.relay().hubs_online() == 1).await;
    let old = HubConnection::connect(&relay.url(), identity.clone()).await.unwrap();
    assert!(old.welcome().replaced);
    // serve() comes back and takes over from the old process.
    let old = spawn_echo_hub(old, b"old:");
    let old = tokio::time::timeout(Duration::from_secs(5), old)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(old.disconnect().unwrap().code, close::REPLACED);
    let mut device = connect_device(&relay.url(), &identity.hub_key()).await.unwrap();
    device.send(b"x").await.unwrap();
    assert_eq!(device.recv().await.unwrap().unwrap(), b"served:x");
    assert!(!served.is_finished());
    stop.send(true).unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), served)
            .await
            .unwrap()
            .unwrap(),
        ServeEnd::Shutdown
    );
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quiet_streams_stay_open_while_the_device_answers_pings() {
    // A Pill feed with nothing to say for longer than the idle timeout is
    // still healthy: the device answering the relay's pings keeps it open.
    let mut config = config();
    config.idle_timeout = Duration::from_millis(1200);
    config.ping_interval = Duration::from_millis(200);
    let relay = relay(config).await;
    let identity = Arc::new(HubIdentity::generate());
    let _hub = echo_hub(&relay, &identity, b"").await;
    let mut device = connect_device(&relay.url(), &identity.hub_key()).await.unwrap();
    // The device must be reading to answer pings.
    let quiet = tokio::time::timeout(Duration::from_millis(3000), device.recv()).await;
    assert!(quiet.is_err(), "the stream ended while quiet: {quiet:?}");
    device.send(b"still here").await.unwrap();
    assert_eq!(device.recv().await.unwrap().unwrap(), b"still here");
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proof_for_another_relay_is_refused() {
    // A hostile relay passes our challenge on to a hub that dialed it; the
    // hub signs the hostile relay's origin, which is no good here.
    let relay = relay(config()).await;
    let identity = HubIdentity::generate();
    let (mut ws, challenge) = raw_challenge(&relay.url()).await;
    let auth = identity.sign_auth("https://evil.example", &challenge, pill_link_protocol::unix_ms());
    let text = serde_json::to_string(&pill_link_protocol::HubMessage::Auth(auth)).unwrap();
    ws.send(tokio_tungstenite::tungstenite::Message::Text(text.into()))
        .await
        .unwrap();
    let (code, reason) = bye_code(&mut ws).await;
    assert_eq!(code, close::AUTH_FAILED);
    assert!(reason.contains("another relay"), "{reason}");
    assert_eq!(relay.relay().hubs_online(), 0);

    // And the client library refuses a relay reached under another name
    // the same way: it signs the address it dialed.
    let mut config = config();
    config.public_url = Some("https://pill.link".into());
    let strict = pill_link_server::RunningRelay::start(config).await.unwrap();
    match HubConnection::connect(&strict.url(), Arc::new(HubIdentity::generate())).await {
        Err(ClientError::Rejected { code, .. }) => assert_eq!(code, close::AUTH_FAILED),
        other => panic!("expected a refusal, got {:?}", other.map(|_| ())),
    }
    strict.shutdown().await.unwrap();
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_raises_its_message_limit_once_a_device_proves_itself() {
    // A hub holds a stream to a small limit until the device has said who it
    // is, then takes messages up to the larger one.
    let relay = relay(config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let options = HubOptions {
        max_message: 64 * 1024,
        ..HubOptions::default()
    };
    let mut hub = HubConnection::connect_with(&relay.url(), identity.clone(), options)
        .await
        .unwrap();
    let hub_side = tokio::spawn(async move {
        // The first stream sends too much before proving anything.
        let mut early = hub.accept().await.unwrap().handshake().await.unwrap();
        assert!(early.recv().await.is_err(), "past the small limit the stream fails");
        // The second proves itself, then sends a large message.
        let mut stream = hub.accept().await.unwrap().handshake().await.unwrap();
        assert_eq!(stream.recv().await.unwrap(), Some(b"hello".to_vec()));
        stream.set_max_message(4 * 1024 * 1024);
        let big = stream.recv().await.unwrap().unwrap();
        stream.send(&(big.len() as u64).to_be_bytes()).await.unwrap();
        (hub, stream)
    });
    let mut early = connect_device(&relay.url(), &identity.hub_key()).await.unwrap();
    early.send(&vec![1; 100 * 1024]).await.unwrap();
    let mut device = connect_device(&relay.url(), &identity.hub_key()).await.unwrap();
    device.send(b"hello").await.unwrap();
    device.send(&vec![2; 3 * 1024 * 1024]).await.unwrap();
    let answer = tokio::time::timeout(Duration::from_secs(20), device.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(answer, (3 * 1024 * 1024u64).to_be_bytes().to_vec());
    let _ = tokio::time::timeout(Duration::from_secs(5), hub_side)
        .await
        .unwrap()
        .unwrap();
    relay.shutdown().await.unwrap();
}
