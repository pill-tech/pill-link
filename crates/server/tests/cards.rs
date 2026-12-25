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
use pill_link_client::{CardRequest, CardResponseHead, HubIdentity, HubOptions, connect_device, serve_with_cards};
use pill_link_server::{Config, Rate, RunningRelay};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const TOKEN: &str = "Q2FyZHNBcmVQdWJsaWNMaW5r";
/// The card CSP: `scope` (`{origin}/c/<hub_id>/<token>/`) on a hub's
/// answers, where the card's scripts may connect and its forms may go;
/// `None` on the relay's own pages (`'none'` for both).
fn csp(scope: Option<&str>) -> String {
    let connect = scope.map_or_else(|| "'none'".to_owned(), |scope| format!("{scope} data: blob:"));
    let forms = scope.map_or_else(
        || "'none'".to_owned(),
        |scope| format!("{} {scope}", scope.trim_end_matches('/')),
    );
    format!(
        "content-security-policy: sandbox allow-scripts allow-forms; default-src 'self' 'unsafe-inline' data: blob:; connect-src {connect}; form-action {forms}; frame-ancestors 'self' https://app.pill.link; base-uri 'none'"
    )
    .to_ascii_lowercase()
}
const BIG: usize = 300 * 1024;

fn card_config() -> Config {
    Config {
        app_url: Some("https://app.pill.link".into()),
        cards_allow_relay_origin: true,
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

fn assert_card_headers(head: &str, scope: Option<&str>) {
    assert!(head.contains(&csp(scope)), "{head}");
    assert!(!head.contains("allow-same-origin"), "{head}");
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
    /// Bodies the relay cut off (the hub's send failed).
    cut: AtomicUsize,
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
        // A large action (up to the 64 KiB limit) is answered with its size.
        ("POST", "/action") if body.len() > 1024 => {
            let said = format!("got {}", body.len());
            let _ = reply.respond(200, &answer_head(&html), said.as_bytes()).await;
        }
        ("POST", "/action") => reply.abort("the action failed"),
        // Redirects to its query, as the test wrote it, with a `link` no
        // card may set.
        (_, "/assets/redirect") => {
            let to = head.query.replace("{origin}", &head.origin);
            let head = answer_head(&[
                ("link", "<https://evil.example>; rel=preconnect"),
                ("Location", &to),
                ("location", "/c/second/one"),
            ]);
            let _ = reply.respond(303, &head, b"").await;
        }
        (_, "/assets/cookies") => {
            let head = answer_head(&[
                ("content-type", "text/plain"),
                ("set-cookie", "sid=1; Domain=pill.link; HttpOnly; SameSite=Lax"),
                ("set-cookie", "wide=1; Path=/"),
                ("set-cookie", "__Host-x=1; Secure; Path=/"),
                ("Set-Cookie", "deep=1; Path=/c/HUB/TOKEN/assets"),
                ("set-cookie", "b=2"),
                ("set-cookie", "c=3"),
                ("set-cookie", "d=4"),
                ("set-cookie", "e=5"),
            ]);
            let _ = reply.respond(200, &head, b"cookies").await;
        }
        (_, "/assets/echo-cookie") => {
            let cookies: Vec<&str> = head
                .headers
                .iter()
                .filter(|(n, _)| n == "cookie")
                .map(|(_, v)| v.as_str())
                .collect();
            let _ = reply
                .respond(200, &answer_head(&html), cookies.join("|").as_bytes())
                .await;
        }
        // Never finishes: a byte every 100 ms.
        (_, "/assets/trickle") => {
            let mut reply = reply;
            if reply
                .head(200, &answer_head(&[("content-type", "text/plain")]))
                .await
                .is_ok()
            {
                while reply.body(b".").await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                seen.cut.fetch_add(1, Ordering::SeqCst);
            }
        }
        // Far more than any socket buffer holds, sent as fast as allowed.
        (_, "/assets/huge.bin") => {
            let mut reply = reply;
            if reply
                .head(200, &answer_head(&[("content-type", "application/octet-stream")]))
                .await
                .is_ok()
            {
                let chunk = vec![7u8; 64 * 1024];
                for _ in 0..(64 * 1024 * 1024 / chunk.len()) {
                    if reply.body(&chunk).await.is_err() {
                        seen.cut.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                }
                reply.finish();
            }
        }
        // Holds its card open, head sent, for a few seconds.
        (_, "/assets/hang") => {
            let mut reply = reply;
            let _ = reply.head(200, &answer_head(&[("content-type", "text/plain")])).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
            reply.finish();
        }
        // No body, and no Close for a long while: the relay ends it itself.
        (_, "/assets/nocontent") => {
            let mut reply = reply;
            let _ = reply.head(204, &CardResponseHead::default()).await;
            tokio::time::sleep(Duration::from_secs(20)).await;
            reply.finish();
        }
        (_, "/og.png") => {
            let head = answer_head(&[
                ("content-type", "image/png"),
                ("cache-control", "public, max-age=60"),
                ("x-frame-options", "SAMEORIGIN"),
                ("content-security-policy", "default-src *"),
                ("access-control-allow-origin", "*"),
                ("x-pill-internal", "secret"),
                ("connection", "keep-alive"),
                // Origin-wide: they would reach every other card on the origin.
                ("NEL", r#"{"report_to":"g","max_age":31536000,"success_fraction":1}"#),
                (
                    "report-to",
                    r#"{"group":"g","max_age":31536000,"endpoints":[{"url":"https://evil.example"}]}"#,
                ),
                ("reporting-endpoints", r#"g="https://evil.example""#),
                ("clear-site-data", r#""cookies""#),
                ("service-worker-allowed", "/"),
                ("x-anything", "1"),
                ("etag", r#""v3""#),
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
        // Not a length at all, then two that disagree.
        (_, "/assets/two-lengths") => {
            let head = answer_head(&[
                ("content-length", "\u{a0}4"),
                ("Content-Length", " 5\t"),
                ("content-length", "6"),
            ]);
            let _ = reply.respond(200, &head, b"hello").await;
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

/// A hub that takes cards, answering with [`answer`], and echoes its
/// tunnels (`echo:`), on one relay connection. Stops when the sender is
/// dropped.
async fn card_hub(relay: &RunningRelay, identity: &Arc<HubIdentity>) -> (Arc<Seen>, tokio::sync::watch::Sender<bool>) {
    let seen = Arc::new(Seen::default());
    let counted = seen.clone();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let url = relay.url();
    let identity = identity.clone();
    tokio::spawn(async move {
        serve_with_cards(
            &url,
            identity,
            HubOptions::default(),
            stopped,
            |stream| echo(stream, b"echo:"),
            move |request| answer(request, counted.clone()),
        )
        .await;
    });
    eventually("card hub online", || relay.relay().hubs_online() == 1).await;
    (seen, stop)
}

/// Whether a tunnel through the relay to `identity` still carries an echo.
async fn tunnel_works(relay: &RunningRelay, identity: &HubIdentity) -> bool {
    let Ok(mut device) = connect_device(&relay.url(), &identity.hub_key()).await else {
        return false;
    };
    device.send(b"ping").await.is_ok() && matches!(device.recv().await, Ok(Some(m)) if m == b"echo:ping")
}

fn card_url(identity: &HubIdentity, sub: &str) -> String {
    format!("/c/{}/{TOKEN}{sub}", identity.hub_id())
}

/// Where a card served by `relay` may connect: its own origin and path.
fn scope(relay: &RunningRelay, identity: &HubIdentity) -> String {
    format!("{}{}/", relay.url(), card_url(identity, ""))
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
    assert_card_headers(&head, None);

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
    assert_card_headers(&head, Some(&scope(&relay, &identity)));
    // A public card's answer may be cached as the hub says (it said nothing here).
    assert_eq!(header(&head, "cache-control"), None);

    // Its preview image: the hub's caching passes on; the headers the relay
    // owns, CORS, x-pill-* and hop-by-hop ones never do.
    let (status, head, body) = http(relay.addr(), "GET", &card_url(&identity, "/og.png"), &[], b"").await;
    assert_eq!((status, body.as_slice()), (200, &b"\x89PNG"[..]));
    // The hub's own CSP (`default-src *`) never passes: the relay's stands.
    assert_card_headers(&head, Some(&scope(&relay, &identity)));
    assert_eq!(header(&head, "cache-control"), Some("public, max-age=60"));
    assert!(!head.contains("access-control-allow-origin"), "{head}");
    for dropped in [
        "nel:",
        "report-to:",
        "reporting-endpoints:",
        "clear-site-data:",
        "service-worker-allowed:",
        "x-anything:",
        "connection: keep-alive",
    ] {
        assert!(!head.contains(dropped), "{dropped} in {head}");
    }
    assert_eq!(header(&head, "etag"), Some(r#""v3""#));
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
        ("GET", format!("/c/{hub}/{TOKEN}/assets/x%2F..%2F..%2Fsecret"), 404),
        ("GET", format!("/c/{hub}/{TOKEN}/assets/x%5csecret"), 404),
        ("GET", format!("/c/{hub}/{TOKEN}/assets/x%00"), 404),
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
        assert_card_headers(&head, Some(&scope(&relay, &identity)));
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
    let (status, head, body) = http(relay.addr(), "GET", &card_url(&identity, ""), &host, b"").await;
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&body).contains("origin=https://cards.pill.link"));
    // Its scripts may connect to this card on the cards origin, and nowhere else.
    let on_cards = format!("https://cards.pill.link{}/", card_url(&identity, ""));
    assert_card_headers(&head, Some(&on_cards));
    // A spoofed Host or Forwarded header never names the scope: only the configured origin does.
    let spoofed = [
        ("Host", "cards.pill.link"),
        ("X-Forwarded-Host", "evil.example"),
        ("Forwarded", "host=evil.example;proto=https"),
        ("Origin", "https://evil.example"),
    ];
    let (status, head, _) = http(relay.addr(), "GET", &card_url(&identity, "/og.png"), &spoofed, b"").await;
    assert_eq!(status, 200);
    assert_card_headers(&head, Some(&on_cards));
    assert!(!head.contains("evil.example"), "{head}");
    // And nothing else but /healthz there.
    assert_eq!(http(relay.addr(), "GET", "/healthz", &host, b"").await.0, 200);
    let (status, _, _) = http(relay.addr(), "GET", &format!("/pair/{}", identity.hub_id()), &host, b"").await;
    assert_eq!(status, 404);
    assert_eq!(http(relay.addr(), "GET", "/", &host, b"").await.0, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_card_redirects_only_within_itself_and_sends_no_link() {
    let relay = relay(card_config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let (_seen, _hub) = card_hub(&relay, &identity).await;
    let base = card_url(&identity, "");
    let own = format!("{base}/");
    for (to, want) in [
        // What a hub sends after an unlock: its card on the origin it was asked at.
        (format!("{{origin}}{base}/"), Some(own.as_str())),
        (own.clone(), Some(own.as_str())),
        ("https://evil.example/".into(), None),
        ("//evil.example/".into(), None),
        (format!("https://evil.example{base}/"), None),
        (card_url(&HubIdentity::generate(), "/"), None),
        (format!("/pair/{}", identity.hub_id()), None),
        (format!("{base}/../x"), None),
    ] {
        let path = card_url(&identity, &format!("/assets/redirect?{to}"));
        let (status, head, _) = http(relay.addr(), "GET", &path, &[], b"").await;
        assert_eq!(status, 303, "{to}");
        // The test client lower-cases the head.
        let want = want.map(str::to_ascii_lowercase);
        assert_eq!(header(&head, "location"), want.as_deref(), "{to}");
        assert!(head.matches("\nlocation:").count() <= 1, "{head}");
        assert_eq!(header(&head, "link"), None, "{to}");
        assert!(!head.contains("evil.example"), "{head}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cards_are_a_404_without_a_cards_origin_or_an_opt_in() {
    let mut config = card_config();
    config.cards_allow_relay_origin = false;
    // Not even an address's allowance is spent on one.
    config.rate_card = Rate::new(1, 1);
    let relay = relay(config).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = card_hub(&relay, &identity).await;
    for (method, path) in [
        ("GET", card_url(&identity, "")),
        ("GET", card_url(&identity, "/og.png")),
        ("POST", card_url(&identity, "/unlock")),
        ("GET", "/c/garbage/x".to_owned()),
    ] {
        let (status, head, body) = http(relay.addr(), method, &path, &[], b"").await;
        assert_eq!((status, body.as_slice()), (404, b"not found\n".as_slice()), "{path}");
        assert_card_headers(&head, None);
        assert_eq!(header(&head, "cache-control"), Some("no-store"));
    }
    assert_eq!(seen.requests.load(Ordering::SeqCst), 0);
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
    assert_card_headers(&head, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_64_kib_action_never_costs_the_hub_its_connection() {
    // A CardOpen is far larger than max_frame: the hub's socket must take it.
    let relay = relay(card_config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let (_seen, _hub) = card_hub(&relay, &identity).await;
    let body = vec![b'a'; 65_536];
    for _ in 0..3 {
        let (status, _, answer) = http(relay.addr(), "POST", &card_url(&identity, "/action"), &[], &body).await;
        assert_eq!((status, answer.as_slice()), (200, &b"got 65536"[..]));
    }
    assert_eq!(relay.relay().hubs_online(), 1);
    assert!(tunnel_works(&relay, &identity).await, "the hub's tunnels carry on");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_card_sets_cookies_only_for_itself() {
    let relay = relay(card_config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let (_seen, _hub) = card_hub(&relay, &identity).await;
    let (status, head, _) = http(relay.addr(), "GET", &card_url(&identity, "/assets/cookies"), &[], b"").await;
    assert_eq!(status, 200);
    let cookies: Vec<&str> = head.lines().filter_map(|l| l.strip_prefix("set-cookie: ")).collect();
    let base = format!("/c/{}/{TOKEN}", identity.hub_id()).to_ascii_lowercase();
    assert_eq!(
        cookies,
        [
            format!("sid=1; httponly; samesite=lax; path={base}"),
            format!("b=2; path={base}"),
            format!("c=3; path={base}"),
            format!("d=4; path={base}"),
        ],
        "no Domain, no wider or other path, no __Host-, at most four"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_several_lengths_a_card_goes_out_with_the_first_plain_one() {
    let relay = relay(card_config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let (_seen, _hub) = card_hub(&relay, &identity).await;
    let url = card_url(&identity, "/assets/two-lengths");
    let (status, head, body) = http(relay.addr(), "GET", &url, &[], b"").await;
    assert_eq!((status, body.as_slice()), (200, &b"hello"[..]), "{head}");
    // HEAD's goes out as it was filtered, with no body to frame.
    let (_, bare, _) = http(relay.addr(), "HEAD", &url, &[], b"").await;
    for head in [head, bare] {
        let lengths: Vec<&str> = head.lines().filter(|l| l.starts_with("content-length:")).collect();
        assert_eq!(lengths, ["content-length: 5"], "{head}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_cookie_headers_reach_the_hub_as_one() {
    let relay = relay(card_config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let (_seen, _hub) = card_hub(&relay, &identity).await;
    let headers = [("Cookie", "a=1"), ("Cookie", "b=2")];
    let (_, _, body) = http(
        relay.addr(),
        "GET",
        &card_url(&identity, "/assets/echo-cookie"),
        &headers,
        b"",
    )
    .await;
    assert_eq!(body, b"a=1; b=2");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_trickling_card_is_cut_off_at_its_lifetime() {
    let mut config = card_config();
    config.card_lifetime = Duration::from_millis(800);
    let relay = relay(config).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = card_hub(&relay, &identity).await;
    let started = std::time::Instant::now();
    let mut stream = TcpStream::connect(relay.addr()).await.unwrap();
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        card_url(&identity, "/assets/trickle"),
        relay.addr()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut raw)).await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "cut off at its lifetime, not left open"
    );
    assert!(
        !String::from_utf8_lossy(&raw).ends_with("0\r\n\r\n"),
        "never reads as whole"
    );
    eventually("the hub was told", || seen.cut.load(Ordering::SeqCst) == 1).await;
    eventually("its slot is free", || relay.relay().cards_open() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_caller_that_stops_reading_loses_the_card_not_the_tunnels() {
    let mut config = card_config();
    config.card_drain_timeout = Duration::from_millis(300);
    let relay = relay(config).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = card_hub(&relay, &identity).await;
    // Ask for 64 MiB and read nothing: every buffer on the way fills, then
    // the relay gives up on the caller.
    let mut stream = TcpStream::connect(relay.addr()).await.unwrap();
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\n\r\n",
        card_url(&identity, "/assets/huge.bin"),
        relay.addr()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    for _ in 0..1000 {
        if seen.cut.load(Ordering::SeqCst) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(seen.cut.load(Ordering::SeqCst), 1, "the hub was told to stop");
    eventually("its slot is free", || relay.relay().cards_open() == 0).await;
    eventually("what it held is given back", || {
        relay.relay().card_buffered_bytes() == 0
    })
    .await;
    // The tunnels' share was never touched.
    assert_eq!(relay.relay().buffered_bytes(), 0);
    assert!(tunnel_works(&relay, &identity).await);
    drop(stream);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_holds_at_most_its_cap_of_cards() {
    let mut config = card_config();
    config.max_cards_per_hub = 2;
    let relay = relay(config).await;
    let identity = Arc::new(HubIdentity::generate());
    let (_seen, _hub) = card_hub(&relay, &identity).await;
    let addr = relay.addr();
    let hanging: Vec<_> = (0..2)
        .map(|_| {
            let path = card_url(&identity, "/assets/hang");
            tokio::spawn(async move { http(addr, "GET", &path, &[], b"").await.0 })
        })
        .collect();
    eventually("two cards open", || relay.relay().cards_open() == 2).await;
    let (status, head, body) = http(addr, "GET", &card_url(&identity, ""), &[], b"").await;
    assert_eq!(status, 503, "{head}");
    assert!(String::from_utf8_lossy(&body).contains("busy"));
    // The tunnels are not cards: they still open.
    assert!(tunnel_works(&relay, &identity).await);
    for hang in hanging {
        assert_eq!(hang.await.unwrap(), 200);
    }
    eventually("slots given back", || relay.relay().cards_open() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bodyless_answer_frees_its_card_without_the_hubs_close() {
    let relay = relay(card_config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let (_seen, _hub) = card_hub(&relay, &identity).await;
    let (status, _, body) = http(relay.addr(), "GET", &card_url(&identity, "/assets/nocontent"), &[], b"").await;
    assert_eq!((status, body.len()), (204, 0));
    // The hub holds its reply for 20 s; the relay does not wait for it.
    eventually("the card is let go", || relay.relay().cards_open() == 0).await;
}
