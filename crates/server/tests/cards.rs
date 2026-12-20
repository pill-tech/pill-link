//! Cards end to end: plain HTTP for `/c/{hub_id}/{token}`, passed to a hub
//! that dialed with `?cards=1` and streamed back (`docs/protocol.md`,
//! "Cards"), in parity with the Cloudflare relay (cf/test/card*.test.ts):
//! routing, Range passthrough, the offline page, the card security headers
//! and cards origin, header filtering (`x-pill-card-auth` stripped), and
//! brute-force protection on unlocks.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use pill_link_client::{CardRequest, CardResponseHead, HubConnection, HubIdentity, HubOptions};
use pill_link_server::{Config, Rate, RunningRelay};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const TOKEN: &str = "Q2FyZHNBcmVQdWJsaWNMaW5r";
const CSP: &str = "content-security-policy: sandbox allow-scripts allow-forms; default-src 'self' 'unsafe-inline' data: blob:; frame-ancestors 'self' https://app.pill.link; base-uri 'none'";
const BIG: usize = 300 * 1024;

fn card_config() -> Config {
    Config {
        app_url: Some("https://app.pill.link".into()),
        rate_card: Rate::UNLIMITED,
        ..config()
    }
}

/// One HTTP/1.1 exchange: the status, the head (lower case) and the body,
/// de-chunked.
async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("host")) {
        request.push_str(&format!("Host: {addr}\r\n"));
    }
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut raw))
        .await
        .unwrap()
        .unwrap();
    let at = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("a head");
    let head = String::from_utf8_lossy(&raw[..at]).to_ascii_lowercase();
    let mut rest = raw[at + 4..].to_vec();
    if head.contains("transfer-encoding: chunked") {
        let mut out = Vec::new();
        loop {
            let line = rest.windows(2).position(|w| w == b"\r\n").unwrap();
            let size = usize::from_str_radix(std::str::from_utf8(&rest[..line]).unwrap().trim(), 16).unwrap();
            if size == 0 {
                break;
            }
            out.extend_from_slice(&rest[line + 2..line + 2 + size]);
            rest = rest[line + 2 + size + 2..].to_vec();
        }
        rest = out;
    }
    let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    (status, head, rest)
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| line.strip_prefix(&format!("{name}: ")))
}

fn assert_card_headers(head: &str) {
    assert!(head.contains(CSP), "{head}");
    assert!(head.contains("referrer-policy: no-referrer"), "{head}");
    assert!(head.contains("x-robots-tag: noindex, nofollow"), "{head}");
    assert!(head.contains("x-content-type-options: nosniff"), "{head}");
    // frame-ancestors decides who may frame a card, not X-Frame-Options.
    assert!(!head.contains("x-frame-options"), "{head}");
    assert_eq!(head.matches("content-security-policy:").count(), 1, "{head}");
    assert!(!head.contains("x-pill-"), "{head}");
}

/// What the test hub saw.
#[derive(Default)]
struct Seen {
    requests: AtomicUsize,
    unlocks: AtomicUsize,
}

fn answer_head(pairs: &[(&str, &str)]) -> CardResponseHead {
    CardResponseHead {
        headers: pairs.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned())).collect(),
    }
}

/// The test hub's cards.
async fn answer(request: CardRequest, seen: Arc<Seen>) {
    seen.requests.fetch_add(1, Ordering::SeqCst);
    let CardRequest { head, body, reply } = request;
    let html = [("content-type", "text/html; charset=utf-8")];
    match (head.method.as_str(), head.path.as_str()) {
        ("POST", "/unlock") => {
            seen.unlocks.fetch_add(1, Ordering::SeqCst);
            if body.as_ref() == b"password=open" {
                let head = answer_head(&[
                    ("content-type", "text/html; charset=utf-8"),
                    ("x-pill-card-auth", "ok"),
                    ("set-cookie", "pill_card=signed; HttpOnly; Secure; SameSite=Lax"),
                ]);
                let _ = reply.respond(200, &head, b"unlocked").await;
            } else if body.as_ref() == b"password=unknown" {
                // An answer that says nothing about the password.
                let _ = reply.respond(404, &answer_head(&html), b"no such card").await;
            } else {
                let head = answer_head(&[
                    ("content-type", "text/html; charset=utf-8"),
                    ("x-pill-card-auth", "fail"),
                ]);
                let _ = reply.respond(401, &head, b"wrong password").await;
            }
        }
        ("POST", "/action") => reply.abort("the action failed"),
        (_, "/og.png") => {
            let head = answer_head(&[
                ("content-type", "image/png"),
                ("cache-control", "public, max-age=60"),
                ("x-frame-options", "SAMEORIGIN"),
                ("content-security-policy", "default-src *"),
                ("access-control-allow-origin", "*"),
                ("x-pill-internal", "secret"),
                ("connection", "keep-alive"),
            ]);
            let _ = reply.respond(200, &head, b"\x89PNG").await;
        }
        (_, "/assets/big.bin") => {
            let body: Vec<u8> = (0..BIG).map(|i| (i % 251) as u8).collect();
            let length = BIG.to_string();
            let head = answer_head(&[
                ("content-type", "application/octet-stream"),
                ("content-length", &length),
            ]);
            let _ = reply.respond(200, &head, &body).await;
        }
        (_, "/assets/cut.bin") => {
            let mut reply = reply;
            if reply
                .head(200, &answer_head(&[("content-type", "text/plain")]))
                .await
                .is_ok()
            {
                let _ = reply.body(b"partial").await;
            }
            // Dropped unfinished: the caller must see it cut off.
        }
        _ => {
            let range = head
                .headers
                .iter()
                .find(|(n, _)| n == "range")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let leaked = head
                .headers
                .iter()
                .any(|(n, _)| n == "x-forwarded-for" || n == "authorization");
            let page = format!(
                "token={} path={} query={} origin={} range={range} leaked={leaked}",
                head.token, head.path, head.query, head.origin
            );
            let _ = reply.respond(200, &answer_head(&html), page.as_bytes()).await;
        }
    }
}

/// A hub that takes cards, answering with [`answer`].
async fn card_hub(relay: &RunningRelay, identity: &Arc<HubIdentity>) -> (Arc<Seen>, tokio::task::JoinHandle<()>) {
    let options = HubOptions {
        cards: true,
        ..HubOptions::default()
    };
    let mut connection = HubConnection::connect_with(&relay.url(), identity.clone(), options)
        .await
        .expect("hub connects");
    let seen = Arc::new(Seen::default());
    let counted = seen.clone();
    let task = tokio::spawn(async move {
        while let Some(request) = connection.accept_card().await {
            tokio::spawn(answer(request, counted.clone()));
        }
    });
    (seen, task)
}

fn card_url(identity: &HubIdentity, sub: &str) -> String {
    format!("/c/{}/{TOKEN}{sub}", identity.hub_id())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offline_hub_gets_the_static_503() {
    let relay = relay(card_config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let (status, head, body) = http(relay.addr(), "GET", &card_url(&identity, ""), &[], b"").await;
    assert_eq!(status, 503);
    assert!(String::from_utf8_lossy(&body).contains("This Pill Hub is offline — try again shortly"));
    assert_eq!(header(&head, "retry-after"), Some("30"));
    assert_eq!(header(&head, "cache-control"), Some("no-store"));
    assert_card_headers(&head);

    // A hub online without ?cards=1 is offline to cards: it never sees a frame kind it does not know.
    let _hub = echo_hub(&relay, &identity, b"").await;
    eventually("hub online", || relay.relay().hubs_online() == 1).await;
    let (status, _, _) = http(relay.addr(), "GET", &card_url(&identity, ""), &[], b"").await;
    assert_eq!(status, 503);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cards_are_served_with_their_headers_range_and_query() {
    let relay = relay(card_config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = card_hub(&relay, &identity).await;

    let path = card_url(&identity, "?v=3");
    let headers = [
        ("Range", "bytes=0-1023"),
        ("X-Forwarded-For", "203.0.113.9"),
        ("Authorization", "Bearer nope"),
    ];
    let (status, head, body) = http(relay.addr(), "GET", &path, &headers, b"").await;
    assert_eq!(status, 200, "{head}");
    let body = String::from_utf8(body).unwrap();
    assert_eq!(
        body,
        format!(
            "token={TOKEN} path=/ query=v=3 origin={} range=bytes=0-1023 leaked=false",
            relay.url()
        )
    );
    assert_card_headers(&head);
    // A public card's answer may be cached as the hub says (it said nothing here).
    assert_eq!(header(&head, "cache-control"), None);

    // Its preview image: the hub's caching passes on; the headers the relay
    // owns, CORS, x-pill-* and hop-by-hop ones never do.
    let (status, head, body) = http(relay.addr(), "GET", &card_url(&identity, "/og.png"), &[], b"").await;
    assert_eq!((status, body.as_slice()), (200, &b"\x89PNG"[..]));
    assert_card_headers(&head);
    assert_eq!(header(&head, "cache-control"), Some("public, max-age=60"));
    assert!(!head.contains("access-control-allow-origin"), "{head}");
    assert!(!head.contains("default-src *"), "{head}");

    // A body far past one window: credit comes back as it is written.
    let (status, head, body) = http(relay.addr(), "GET", &card_url(&identity, "/assets/big.bin"), &[], b"").await;
    assert_eq!(status, 200, "{head}");
    assert_eq!(header(&head, "content-length"), Some(BIG.to_string().as_str()));
    assert_eq!(body.len(), BIG);
    assert!(body.iter().enumerate().all(|(i, b)| *b == (i % 251) as u8));

    // HEAD: the head alone.
    let (status, _, body) = http(relay.addr(), "HEAD", &card_url(&identity, "/og.png"), &[], b"").await;
    assert_eq!((status, body.len()), (200, 0));

    // A cookie makes any answer private.
    let (_, head, _) = http(
        relay.addr(),
        "GET",
        &card_url(&identity, "/og.png"),
        &[("Cookie", "pill_card=x")],
        b"",
    )
    .await;
    assert_eq!(header(&head, "cache-control"), Some("no-store"));
    assert!(seen.requests.load(Ordering::SeqCst) >= 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_requests_never_reach_the_hub() {
    let relay = relay(card_config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = card_hub(&relay, &identity).await;
    let hub = identity.hub_id();
    for (method, path, want) in [
        ("GET", format!("/c/{hub}/short"), 404),
        ("GET", format!("/c/{hub}/{TOKEN}/elsewhere"), 404),
        ("GET", format!("/c/{hub}/{TOKEN}/assets/../x"), 404),
        ("GET", format!("/c/NOTAHUB/{TOKEN}"), 404),
        ("PUT", card_url(&identity, ""), 405),
        ("POST", card_url(&identity, "/og.png"), 405),
        ("GET", card_url(&identity, &format!("?{}", "q".repeat(2049))), 414),
    ] {
        let (status, head, _) = http(relay.addr(), method, &path, &[], b"").await;
        assert_eq!(status, want, "{method} {path}");
        assert_eq!(header(&head, "cache-control"), Some("no-store"), "{path}");
    }
    let (_, head, _) = http(relay.addr(), "PUT", &card_url(&identity, "/unlock"), &[], b"").await;
    assert_eq!(header(&head, "allow"), Some("get, head, post"));
    let (status, _, _) = http(
        relay.addr(),
        "POST",
        &card_url(&identity, "/action"),
        &[],
        &vec![b'x'; 65_537],
    )
    .await;
    assert_eq!(status, 413);
    assert_eq!(seen.requests.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_that_gives_up_is_a_502_or_a_cut_body() {
    let relay = relay(card_config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let (_seen, _hub) = card_hub(&relay, &identity).await;
    let (status, _, _) = http(relay.addr(), "POST", &card_url(&identity, "/action"), &[], b"{}").await;
    assert_eq!(status, 502);
    // A body the hub abandons is cut off: never a complete chunked body.
    let mut stream = TcpStream::connect(relay.addr()).await.unwrap();
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        card_url(&identity, "/assets/cut.bin"),
        relay.addr()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut raw)).await;
    let raw = String::from_utf8_lossy(&raw);
    // Whatever was sent before the cut (the head, some body, or nothing:
    // hyper drops a connection whose body errors without flushing it) may
    // or may not arrive; what matters is that it never reads as whole.
    assert!(raw.is_empty() || raw.starts_with("HTTP/1.1 200"), "{raw}");
    assert!(
        !raw.ends_with("0\r\n\r\n"),
        "a cut-off body must not end like a whole one: {raw:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_passwords_lock_the_caller_out_progressively() {
    let relay = relay(card_config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = card_hub(&relay, &identity).await;
    let unlock = card_url(&identity, "/unlock");
    for _ in 0..5 {
        let (status, head, _) = http(relay.addr(), "POST", &unlock, &[], b"password=guess").await;
        assert_eq!(status, 401);
        // The hub's verdict is the relay's to read, never the caller's.
        assert!(!head.contains("x-pill-card-auth"), "{head}");
        assert_eq!(header(&head, "cache-control"), Some("no-store"));
        assert_card_headers(&head);
    }
    // The sixth is held back at the relay: 429, never passed to the hub.
    let (status, head, _) = http(relay.addr(), "POST", &unlock, &[], b"password=open").await;
    assert_eq!(status, 429);
    assert_eq!(header(&head, "retry-after"), Some("60"));
    assert_eq!(header(&head, "cache-control"), Some("no-store"));
    assert_eq!(seen.unlocks.load(Ordering::SeqCst), 5);
    // Viewing the card is not an unlock: still served.
    let (status, _, _) = http(relay.addr(), "GET", &card_url(&identity, ""), &[], b"").await;
    assert_eq!(status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_right_password_clears_the_count_and_unknown_answers_count_nothing() {
    let relay = relay(card_config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = card_hub(&relay, &identity).await;
    let unlock = card_url(&identity, "/unlock");
    for _ in 0..4 {
        assert_eq!(http(relay.addr(), "POST", &unlock, &[], b"password=guess").await.0, 401);
    }
    let (status, head, body) = http(relay.addr(), "POST", &unlock, &[], b"password=open").await;
    assert_eq!((status, body.as_slice()), (200, &b"unlocked"[..]));
    assert!(head.contains("set-cookie: pill_card=signed"), "{head}");
    assert_eq!(header(&head, "cache-control"), Some("no-store"));
    for _ in 0..4 {
        assert_eq!(http(relay.addr(), "POST", &unlock, &[], b"password=guess").await.0, 401);
    }
    // Answers that say nothing about the password never count.
    for _ in 0..10 {
        assert_eq!(
            http(relay.addr(), "POST", &unlock, &[], b"password=unknown").await.0,
            404
        );
    }
    assert_eq!(http(relay.addr(), "POST", &unlock, &[], b"password=guess").await.0, 401);
    assert_eq!(seen.unlocks.load(Ordering::SeqCst), 4 + 1 + 4 + 10 + 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_from_many_addresses_cools_the_card_down() {
    let mut config = card_config();
    config.client_ip_header = Some("x-forwarded-for".parse().unwrap());
    let relay = relay(config).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = card_hub(&relay, &identity).await;
    let unlock = card_url(&identity, "/unlock");
    for n in 0..30 {
        let ip = format!("198.51.100.{n}");
        let (status, _, _) = http(
            relay.addr(),
            "POST",
            &unlock,
            &[("X-Forwarded-For", &ip)],
            b"password=guess",
        )
        .await;
        assert_eq!(status, 401, "{n}");
    }
    // Thirty failures in fifteen minutes from thirty addresses: the whole card cools down, for everyone.
    let (status, head, _) = http(
        relay.addr(),
        "POST",
        &unlock,
        &[("X-Forwarded-For", "203.0.113.1")],
        b"password=open",
    )
    .await;
    assert_eq!(status, 429);
    assert_eq!(header(&head, "retry-after"), Some("900"));
    assert_eq!(seen.unlocks.load(Ordering::SeqCst), 30);
    // Another card of the same hub is untouched.
    let other = format!("/c/{}/{}/unlock", identity.hub_id(), "B".repeat(22));
    let (status, _, _) = http(
        relay.addr(),
        "POST",
        &other,
        &[("X-Forwarded-For", "203.0.113.1")],
        b"password=open",
    )
    .await;
    assert_eq!(status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cards_origin_isolates_cards() {
    let mut config = card_config();
    config.cards_origin = Some("https://cards.pill.link".into());
    let relay = relay(config).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = card_hub(&relay, &identity).await;

    // Asked for on the relay's own host: 308 to the cards origin, the hub never woken.
    let path = card_url(&identity, "/og.png?v=2");
    let (status, head, _) = http(relay.addr(), "GET", &path, &[], b"").await;
    assert_eq!(status, 308);
    assert_eq!(
        header(&head, "location"),
        Some(format!("https://cards.pill.link{}", path.to_ascii_lowercase()).as_str())
    );
    assert_eq!(seen.requests.load(Ordering::SeqCst), 0);

    // On the cards origin: served, with that origin for absolute URLs.
    let host = [("Host", "cards.pill.link")];
    let (status, _, body) = http(relay.addr(), "GET", &card_url(&identity, ""), &host, b"").await;
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&body).contains("origin=https://cards.pill.link"));
    // And nothing else but /healthz there.
    assert_eq!(http(relay.addr(), "GET", "/healthz", &host, b"").await.0, 200);
    let (status, _, _) = http(relay.addr(), "GET", &format!("/pair/{}", identity.hub_id()), &host, b"").await;
    assert_eq!(status, 404);
    assert_eq!(http(relay.addr(), "GET", "/", &host, b"").await.0, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn card_requests_are_rate_limited_before_the_hub_id_is_read() {
    let mut config = card_config();
    config.rate_card = Rate::new(1, 2);
    let relay = relay(config).await;
    for _ in 0..2 {
        assert_eq!(http(relay.addr(), "GET", "/c/garbage/x", &[], b"").await.0, 404);
    }
    let (status, head, _) = http(relay.addr(), "GET", "/c/garbage/x", &[], b"").await;
    assert_eq!(status, 429);
    assert_card_headers(&head);
}
