//! A hello that comes with the upgrade, and what a device says in it, end to
//! end through a real relay on loopback.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use futures_util::StreamExt;
use pill_link_client::{
    ClientError, DeviceOptions, EarlyGuard, HubConnection, HubIdentity, HubOptions, connect_device_url,
    connect_device_with, tunnel_url,
};
use pill_link_crypto::{Initiator, MIN_FRAGMENT};
use pill_link_protocol::upgrade::{CARRIED_PROTOCOL, CARRIES_HEADER, carry};
use pill_link_protocol::{Frame, close, unix_ms};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{Error, Message};

/// Older than the time a new guard refuses everything for.
fn guard() -> Arc<EarlyGuard> {
    Arc::new(EarlyGuard::new(unix_ms() - 600_000))
}

/// What one stream gave the hub: said early, then said on the stream.
type Heard = (Vec<Vec<u8>>, Vec<Vec<u8>>);

/// A hub that answers all it hears, what was said early first, and reports
/// each stream once it ends.
async fn hub(
    relay: &str,
    identity: &Arc<HubIdentity>,
    early: Option<Arc<EarlyGuard>>,
) -> mpsc::UnboundedReceiver<Heard> {
    let options = HubOptions {
        early,
        ..HubOptions::default()
    };
    let mut connection = HubConnection::connect_with(relay, identity.clone(), options)
        .await
        .unwrap();
    let (tell, heard) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(pending) = connection.accept().await {
            let tell = tell.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = pending.handshake().await else {
                    return;
                };
                let early = stream.take_early();
                for message in &early {
                    stream.send(message).await.unwrap();
                }
                let mut later = Vec::new();
                while let Ok(Some(message)) = stream.recv().await {
                    stream.send(&message).await.unwrap();
                    later.push(message);
                }
                let _ = tell.send((early, later));
            });
        }
    });
    heard
}

fn options(early: &[&[u8]], carry_hello: bool) -> DeviceOptions {
    DeviceOptions {
        early: early.iter().map(|m| m.to_vec()).collect(),
        carry_hello,
        ..DeviceOptions::default()
    }
}

#[tokio::test]
async fn what_is_said_early_reaches_the_hub_once_and_first() {
    let relay = relay(config()).await;
    let identity = Arc::new(HubIdentity::generate());
    for (takes, carry_hello) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut heard = hub(&relay.url(), &identity, takes.then(guard)).await;
        let options = options(&[b"hello", b"open"], carry_hello);
        let mut device = connect_device_with(&relay.url(), &identity.hub_key(), options)
            .await
            .unwrap();
        assert_eq!(device.early_taken(), takes, "{carry_hello}");
        device.send(b"after").await.unwrap();
        for expected in [&b"hello"[..], b"open", b"after"] {
            assert_eq!(device.recv().await.unwrap().unwrap(), expected, "{takes} {carry_hello}");
        }
        device.close("").await.unwrap();
        let (early, later) = heard.recv().await.unwrap();
        assert_eq!(early.len(), if takes { 2 } else { 0 }, "{carry_hello}");
        assert_eq!([early, later].concat(), [&b"hello"[..], b"open", b"after"]);
    }
}

/// The relay passes the hello on with the stream's opening, before the
/// device has said anything on its WebSocket.
#[tokio::test]
async fn a_carried_hello_follows_its_open_at_once() {
    let relay = relay(config()).await;
    let identity = HubIdentity::generate();
    let (mut hub, _) = raw_hub(&relay.url(), &identity).await;
    let hello = Initiator::new_v2(identity.hub_key(), MIN_FRAGMENT).hello();
    let mut request = tunnel_url(&relay.url(), &identity.hub_id())
        .unwrap()
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("sec-websocket-protocol", carry(&hello).unwrap().parse().unwrap());
    let (_device, response) = tokio_tungstenite::connect_async(request).await.unwrap();
    assert_eq!(response.headers()["sec-websocket-protocol"], CARRIED_PROTOCOL);
    assert_eq!(response.headers()[CARRIES_HEADER], "1");
    let wait = Duration::from_secs(5);
    let Some(Frame::Open { stream, .. }) = next_frame(&mut hub, wait).await else {
        panic!("no open")
    };
    match next_frame(&mut hub, wait).await {
        Some(Frame::Data { stream: on, payload }) => {
            assert_eq!(on, stream);
            assert_eq!(payload.as_ref(), hello);
        }
        other => panic!("expected the hello, got {other:?}"),
    }
    assert!(next_frame(&mut hub, Duration::from_millis(200)).await.is_none());
}

/// A device behind a relay with no hub reads why, as without a hello.
#[tokio::test]
async fn an_offline_hub_is_said_to_a_carried_hello_too() {
    let relay = relay(config()).await;
    let identity = HubIdentity::generate();
    match connect_device_with(&relay.url(), &identity.hub_key(), options(&[b"hello"], true)).await {
        Err(ClientError::Closed { code, .. }) => assert_eq!(code, close::HUB_OFFLINE),
        other => panic!("{:?}", other.err()),
    }
}

#[tokio::test]
async fn an_offer_that_is_no_hello_is_refused_and_anothers_ignored() {
    let relay = relay(config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let _hub = echo_hub(&relay, &identity, b"").await;
    let dial = async |offer: &str| {
        let mut request = tunnel_url(&relay.url(), &identity.hub_id())
            .unwrap()
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert("sec-websocket-protocol", offer.parse().unwrap());
        tokio_tungstenite::connect_async(request).await
    };
    for offer in [
        "pill-link",
        "pill-link, plk2.!",
        "pill-link, plk2.UExLMw",
        "pill-link, chat",
    ] {
        match dial(offer).await {
            Err(Error::Http(response)) => assert_eq!(response.status(), 400, "{offer}"),
            other => panic!("{offer}: {other:?}"),
        }
    }
    // As before carried hellos: accepted, naming none, which this strict client refuses.
    assert!(matches!(dial("chat").await, Err(Error::Protocol(_))));
}

/// An older relay names no subprotocol: the device dials it again without.
#[tokio::test]
async fn a_relay_that_carries_no_hello_is_dialed_without() {
    let relay = relay(config()).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let older = listener.local_addr().unwrap();
    let to = relay.addr();
    // Drops the offer on its way, as a relay that never read it would.
    tokio::spawn(async move {
        while let Ok((mut device, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(device.read_u8().await.unwrap());
                }
                let head = String::from_utf8(head).unwrap();
                let kept: Vec<&str> = head
                    .split("\r\n")
                    .filter(|line| !line.to_ascii_lowercase().starts_with("sec-websocket-protocol"))
                    .collect();
                let mut relay = TcpStream::connect(to).await.unwrap();
                relay.write_all(kept.join("\r\n").as_bytes()).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut device, &mut relay).await;
            });
        }
    });
    let identity = Arc::new(HubIdentity::generate());
    let mut heard = hub(&relay.url(), &identity, Some(guard())).await;
    let url = tunnel_url(&format!("http://{older}"), &identity.hub_id()).unwrap();
    let mut device = connect_device_url(&url, &identity.hub_key(), options(&[b"hello"], true))
        .await
        .unwrap();
    assert_eq!(device.recv().await.unwrap().unwrap(), b"hello");
    device.close("").await.unwrap();
    // The first dial's stream ends with no hello, and is no stream of the hub's.
    assert_eq!(heard.recv().await.unwrap(), (vec![b"hello".to_vec()], vec![]));
}

/// A recorded hello, sent again by the relay or anyone on its way: answered,
/// never read, and of no use to whoever sent it.
#[tokio::test]
async fn a_replayed_hello_is_not_read_again() {
    let relay = relay(config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let mut heard = hub(&relay.url(), &identity, Some(guard())).await;
    let init = Initiator::new_v3(identity.hub_key(), MIN_FRAGMENT, unix_ms(), &[b"hello"]).unwrap();
    let hello = init.hello();
    let mut request = tunnel_url(&relay.url(), &identity.hub_id())
        .unwrap()
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("sec-websocket-protocol", carry(&hello).unwrap().parse().unwrap());
    let mut taken = Vec::new();
    for _ in 0..3 {
        let (mut device, _) = tokio_tungstenite::connect_async(request.clone()).await.unwrap();
        let Some(Ok(Message::Binary(reply))) = device.next().await else {
            panic!("no reply")
        };
        taken.push(reply[41]);
        drop(device);
        taken.push(heard.recv().await.unwrap().0.len() as u8);
    }
    assert_eq!(taken, [1, 1, 0, 0, 0, 0]);
}

/// Over HTTP, for a browser, which reads no header of an upgrade.
#[tokio::test]
async fn the_status_says_a_hello_may_be_carried() {
    let relay = relay(config()).await;
    let id = HubIdentity::generate().hub_id();
    let (status, head, _) = get(relay.addr(), &format!("/v1/hub/{id}/status"), &[]).await;
    assert_eq!(status, 200);
    assert!(head.contains(&format!("{CARRIES_HEADER}: 1")), "{head}");
    assert!(
        head.contains(&format!("access-control-expose-headers: {CARRIES_HEADER}")),
        "{head}"
    );
}

/// A proxy to `to` that holds every byte for `each_way`, however many follow
/// it. Dialing it takes no time: only what is said after counts.
async fn far(to: SocketAddr, each_way: Duration) -> SocketAddr {
    async fn carry_late(mut from: OwnedReadHalf, mut to: OwnedWriteHalf, each_way: Duration) {
        let (tx, mut rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
        tokio::spawn(async move {
            while let Some((due, bytes)) = rx.recv().await {
                tokio::time::sleep_until(due).await;
                if to.write_all(&bytes).await.is_err() {
                    return;
                }
            }
        });
        let mut buf = vec![0; 16 * 1024];
        while let Ok(n @ 1..) = from.read(&mut buf).await {
            if tx.send((Instant::now() + each_way, buf[..n].to_vec())).is_err() {
                return;
            }
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((device, _)) = listener.accept().await {
            let relay = TcpStream::connect(to).await.unwrap();
            let ((from_device, to_device), (from_relay, to_relay)) = (device.into_split(), relay.into_split());
            tokio::spawn(carry_late(from_device, to_relay, each_way));
            tokio::spawn(carry_late(from_relay, to_device, each_way));
        }
    });
    at
}

/// From dialing the relay to the hub's answer to the device's first message:
/// three round trips, two with the message in the hello, and one with that
/// hello in the upgrade too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_step_saves_a_round_trip() {
    let relay = relay(config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let _heard = hub(&relay.url(), &identity, Some(guard())).await;
    let trip = Duration::from_millis(300);
    let url = tunnel_url(
        &format!("http://{}", far(relay.addr(), trip / 2).await),
        &identity.hub_id(),
    )
    .unwrap();
    let mut trips = Vec::new();
    for (early, carry_hello) in [(false, false), (true, false), (true, true)] {
        let said: &[&[u8]] = if early { &[b"hello"] } else { &[] };
        let started = Instant::now();
        let mut device = connect_device_url(&url, &identity.hub_key(), options(said, carry_hello))
            .await
            .unwrap();
        if !early {
            device.send(b"hello").await.unwrap();
        }
        assert_eq!(device.recv().await.unwrap().unwrap(), b"hello");
        trips.push(started.elapsed().as_secs_f64() / trip.as_secs_f64());
    }
    println!("round trips to the first answer: {trips:.2?}");
    let whole: Vec<u32> = trips.iter().map(|t| t.floor() as u32).collect();
    assert_eq!(whole, [3, 2, 1], "{trips:?}");
}
