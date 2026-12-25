//! MCP requests end to end: `/mcp/{hub_id}`, its OAuth and discovery routes,
//! passed to a hub that dialed with `?mcp=1` over a card stream
//! (`docs/protocol.md`, "MCP"), in parity with the Cloudflare relay
//! (cf/test/mcp_relay.test.ts), and the static agent skill.

mod common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use pill_link_client::{
    CardRequest, CardRequestHead, CardResponseHead, HubConnection, HubIdentity, HubOptions, serve_with_cards,
};
use pill_link_server::{Config, Rate, RunningRelay};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const KIB64: usize = 64 * 1024;
const MIB: usize = 1024 * 1024;
const STRICT: &str = "sandbox; default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Callers name their address in `X-Client`: a test is many of them.
fn mcp_config() -> Config {
    Config {
        rate_card: Rate::UNLIMITED,
        rate_mcp: Rate::UNLIMITED,
        rate_mcp_address: Rate::UNLIMITED,
        client_ip_header: Some("x-client".parse().unwrap()),
        ..config()
    }
}

/// An answer: its status, its head (lower case) and its body, de-chunked
/// (`None` when it was cut off).
struct Answer {
    status: u16,
    head: String,
    body: Option<Vec<u8>>,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        let prefix = format!("{name}: ");
        self.head.lines().find_map(|line| line.strip_prefix(&prefix))
    }

    /// One of the relay's own refusals.
    fn assert_refused(&self, status: u16, cors: bool) {
        assert_eq!(self.status, status, "{}", self.head);
        assert_eq!(self.header("content-type"), Some("application/json"), "{}", self.head);
        assert_eq!(self.header("content-security-policy"), Some(STRICT), "{}", self.head);
        let body = String::from_utf8(self.body.clone().unwrap()).unwrap();
        assert!(body.starts_with("{\"error\":\""), "{body}");
        self.assert_own_headers(cors);
    }

    fn assert_own_headers(&self, cors: bool) {
        for (name, value) in [
            ("cache-control", "no-store"),
            ("referrer-policy", "no-referrer"),
            ("x-content-type-options", "nosniff"),
            ("x-robots-tag", "noindex, nofollow"),
            ("x-frame-options", "deny"),
        ] {
            assert_eq!(self.header(name), Some(value), "{}", self.head);
            assert_eq!(self.head.matches(&format!("\n{name}: ")).count(), 1, "{}", self.head);
        }
        assert_eq!(self.header("access-control-allow-origin"), cors.then_some("*"));
        assert!(!self.head.contains("access-control-allow-credentials"), "{}", self.head);
    }
}

fn dechunk(mut rest: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line = rest.windows(2).position(|w| w == b"\r\n")?;
        let size = usize::from_str_radix(std::str::from_utf8(&rest[..line]).ok()?.trim(), 16).ok()?;
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(rest.get(line + 2..line + 2 + size)?);
        rest = rest.get(line + 2 + size + 2..)?;
    }
}

async fn connect(addr: SocketAddr, method: &str, path: &str, headers: &[(&str, &str)]) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut request = format!("{method} {path} HTTP/1.1\r\nConnection: close\r\n");
    if !headers.iter().any(|(n, _)| *n == "Host") {
        request.push_str(&format!("Host: {addr}\r\n"));
    }
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    stream
}

async fn read(mut stream: TcpStream) -> Answer {
    let mut raw = Vec::new();
    // A refused or cut-off exchange may end in a reset: what came first is the answer.
    let _ = tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut raw))
        .await
        .expect("an answer in time");
    parse(&raw)
}

fn parse(raw: &[u8]) -> Answer {
    let at = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("a head");
    let head = String::from_utf8_lossy(&raw[..at]).to_ascii_lowercase();
    let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let rest = &raw[at + 4..];
    let body = if head.contains("transfer-encoding: chunked") {
        dechunk(rest)
    } else {
        Some(rest.to_vec())
    };
    Answer { status, head, body }
}

async fn ask(addr: SocketAddr, method: &str, path: &str, headers: &[(&str, &str)]) -> Answer {
    read(connect(addr, method, path, headers).await).await
}

async fn post(addr: SocketAddr, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Answer {
    let length = body.len().to_string();
    let headers: Vec<_> = headers
        .iter()
        .copied()
        .chain([("Content-Length", length.as_str())])
        .collect();
    let mut stream = connect(addr, "POST", path, &headers).await;
    stream.write_all(body).await.unwrap();
    read(stream).await
}

fn head(pairs: &[(&str, &str)]) -> CardResponseHead {
    CardResponseHead {
        headers: pairs.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned())).collect(),
    }
}

#[derive(Default)]
struct Seen {
    asked: Mutex<Vec<(CardRequestHead, usize)>>,
    cut: AtomicUsize,
}

/// The test hub's MCP server, by path.
async fn answer(request: CardRequest, seen: Arc<Seen>) {
    let CardRequest {
        head: asked,
        body,
        mut reply,
    } = request;
    assert!(asked.is_mcp() && !asked.is_download());
    seen.asked.lock().unwrap().push((asked.clone(), body.len()));
    let _ = match asked.path.as_str() {
        "/mcp/echo" => {
            let head = head(&[("content-type", "application/octet-stream")]);
            reply.respond(200, &head, &body).await
        }
        "/mcp/oauth/authorize" if asked.query == "done" => {
            let head = head(&[("location", "https://claude.ai/cb?code=1")]);
            reply.respond(302, &head, b"").await
        }
        "/mcp/oauth/authorize" => {
            reply
                .respond(200, &head(&[("content-type", "text/html")]), b"<p>hi")
                .await
        }
        "/mcp/events" => {
            let _ = reply.head(200, &head(&[("content-type", "text/event-stream")])).await;
            while reply.body(b": ping\n\n").await.is_ok() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            seen.cut.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        "/mcp/declared" => {
            let head = head(&[("content-length", &(16 * MIB + 1).to_string())]);
            reply.head(200, &head).await
        }
        "/mcp/huge" => {
            let _ = reply.head(200, &head(&[])).await;
            let piece = vec![7u8; MIB];
            for _ in 0..17 {
                if reply.body(&piece).await.is_err() {
                    seen.cut.fetch_add(1, Ordering::SeqCst);
                    return;
                }
            }
            reply.finish();
            Ok(())
        }
        "/mcp/silent" => {
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok(())
        }
        _ => {
            let head = head(&[
                ("content-type", "application/json"),
                ("www-authenticate", "Bearer resource_metadata=\"https://x\""),
                ("mcp-session-id", "s1"),
                ("set-cookie", "a=b"),
                ("cache-control", "public"),
                ("access-control-allow-origin", "https://evil.example"),
                ("access-control-allow-credentials", "true"),
                ("location", "https://evil.example"),
            ]);
            reply.respond(401, &head, b"{}").await
        }
    };
}

struct Hub {
    seen: Arc<Seen>,
    id: String,
    _stop: tokio::sync::watch::Sender<bool>,
}

impl Hub {
    fn path(&self, below: &str) -> String {
        format!("/mcp/{}{below}", self.id)
    }

    fn asked(&self) -> usize {
        self.seen.asked.lock().unwrap().len()
    }
}

async fn hub(relay: &RunningRelay, options: HubOptions) -> Hub {
    let identity = Arc::new(HubIdentity::generate());
    let id = identity.hub_id().to_string();
    let seen = Arc::new(Seen::default());
    let (counted, url) = (seen.clone(), relay.url());
    let (stop, stopped) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let on_request = move |request| answer(request, counted.clone());
        serve_with_cards(&url, identity, options, stopped, |s| echo(s, b""), on_request).await;
    });
    eventually("hub online", || relay.relay().hubs_online() == 1).await;
    Hub { seen, id, _stop: stop }
}

fn takes_mcp() -> HubOptions {
    HubOptions {
        mcp: true,
        ..HubOptions::default()
    }
}

async fn nothing_held(relay: &RunningRelay) {
    let relay = relay.relay();
    eventually("nothing held", || {
        relay.cards_open() == 0 && relay.card_buffered_bytes() == 0 && relay.buffered_bytes() == 0
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_reaches_the_hub_and_its_answer_is_filtered() {
    let relay = relay(mcp_config()).await;
    let hub = hub(&relay, takes_mcp()).await;
    let headers = [
        ("Authorization", "Bearer pea_secret"),
        ("Content-Type", "application/json"),
        ("Cookie", "sid=1"),
        ("Origin", "https://claude.ai"),
        ("X-Forwarded-For", "203.0.113.9"),
    ];
    let answer = post(relay.addr(), &format!("{}?x=1", hub.path("")), &headers, b"{\"id\":1}").await;
    assert_eq!(answer.status, 401);
    answer.assert_own_headers(true);
    assert_eq!(answer.header("content-security-policy"), Some(STRICT));
    assert_eq!(answer.header("mcp-session-id"), Some("s1"));
    assert_eq!(
        answer.header("www-authenticate"),
        Some("bearer resource_metadata=\"https://x\"")
    );
    for stripped in ["set-cookie:", "location:"] {
        assert!(!answer.head.contains(stripped), "{}", answer.head);
    }
    let (head, length) = hub.seen.asked.lock().unwrap()[0].clone();
    assert_eq!((head.method.as_str(), head.path.as_str()), ("POST", "/mcp"));
    assert_eq!((head.query.as_str(), head.token.as_str(), length), ("x=1", "", 8));
    assert_eq!(head.origin, relay.url());
    let sent: Vec<(&str, &str)> = head.headers.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
    assert_eq!(
        sent,
        [
            ("authorization", "Bearer pea_secret"),
            ("content-type", "application/json"),
            ("origin", "https://claude.ai"),
            ("content-length", "8"),
        ]
    );

    // The discovery and OAuth paths, as the hub serves them itself.
    for (method, path, asked) in [
        (
            "GET",
            format!("/.well-known/oauth-authorization-server{}", hub.path("")),
            "/.well-known/oauth-authorization-server/mcp",
        ),
        (
            "HEAD",
            format!("/.well-known/oauth-protected-resource{}", hub.path("")),
            "/.well-known/oauth-protected-resource/mcp",
        ),
        ("DELETE", hub.path("/"), "/mcp"),
        ("GET", hub.path("/oauth/register"), "/mcp/oauth/register"),
    ] {
        assert_eq!(ask(relay.addr(), method, &path, &[]).await.status, 401, "{path}");
        assert_eq!(hub.seen.asked.lock().unwrap().last().unwrap().0.path, asked);
    }
    nothing_held(&relay).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bodies_up_to_4_mib_arrive_whole() {
    let relay = relay(mcp_config()).await;
    let hub = hub(&relay, takes_mcp()).await;
    for size in [0, KIB64, KIB64 + 1, 4 * MIB] {
        let body: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let answer = post(relay.addr(), &hub.path("/echo"), &[], &body).await;
        assert_eq!(answer.status, 200, "{size}");
        assert!(answer.body.as_deref() == Some(&body[..]), "{size} bytes, unchanged");
    }
    // Eight at once, each past what one hub's card share could hold whole.
    let body: Arc<Vec<u8>> = Arc::new((0..4 * MIB).map(|i| (i % 249) as u8).collect());
    let calls: Vec<_> = (0..8)
        .map(|n| {
            let (addr, path, body) = (relay.addr(), hub.path("/echo"), body.clone());
            tokio::spawn(async move {
                let from = format!("198.51.100.{n}");
                post(addr, &path, &[("X-Client", &from)], &body).await.body == Some(body.to_vec())
            })
        })
        .collect();
    for call in calls {
        assert!(call.await.unwrap());
    }
    nothing_held(&relay).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_without_asking_the_hub() {
    let relay = relay(mcp_config()).await;
    let hub = hub(&relay, takes_mcp()).await;
    let addr = relay.addr();
    for path in [
        "/mcp".to_owned(),
        "/mcp/".to_owned(),
        "/mcp/nope".to_owned(),
        hub.path("/%2e%2e/x"),
        hub.path("/%ff%2f"),
        "/.well-known/oauth-protected-resource/mcp/x".to_owned(),
    ] {
        ask(addr, "GET", &path, &[]).await.assert_refused(404, true);
    }
    let put = ask(addr, "PUT", &hub.path(""), &[]).await;
    put.assert_refused(405, true);
    assert_eq!(put.header("allow"), Some("get, post, delete, options"));
    // Off, with no origin of its own and no opt-in.
    let page = hub.path("/oauth/authorize");
    for method in ["GET", "POST", "PUT", "OPTIONS"] {
        ask(addr, method, &page, &[]).await.assert_refused(404, false);
    }
    let query = format!("{}?{}", hub.path(""), "q".repeat(8193));
    ask(addr, "GET", &query, &[]).await.assert_refused(414, true);
    let long = format!("Bearer {}", "x".repeat(4096));
    let refused = ask(addr, "GET", &hub.path(""), &[("Authorization", &long)]).await;
    refused.assert_refused(431, true);
    let refused = ask(addr, "GET", &hub.path(""), &[("Authorization", "Bearer \u{e9}")]).await;
    refused.assert_refused(400, true);
    let refused = post(addr, &hub.path(""), &[("Content-Encoding", "gzip")], b"x").await;
    refused.assert_refused(415, true);
    let over = (4 * MIB + 1).to_string();
    let refused = ask(addr, "POST", &hub.path(""), &[("Content-Length", &over)]).await;
    refused.assert_refused(413, true);
    let mut chunked = connect(addr, "POST", &hub.path(""), &[("Transfer-Encoding", "chunked")]).await;
    let mut body = format!("{:x}\r\n", KIB64 + 1).into_bytes();
    body.resize(body.len() + KIB64 + 1, b'x');
    chunked.write_all(&body).await.unwrap();
    read(chunked).await.assert_refused(411, true);

    let preflight = ask(addr, "OPTIONS", &hub.path(""), &[("Origin", "https://claude.ai")]).await;
    assert_eq!(preflight.status, 204);
    preflight.assert_own_headers(true);
    assert_eq!(
        preflight.header("access-control-allow-methods"),
        Some("get, post, delete, options")
    );
    assert!(
        preflight
            .header("access-control-allow-headers")
            .is_some_and(|h| h.contains("authorization") && h.contains("mcp-session-id"))
    );
    assert_eq!(hub.asked(), 0);
    nothing_held(&relay).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_that_did_not_opt_in_is_offline_to_mcp() {
    let relay = relay(mcp_config()).await;
    let options = HubOptions {
        cards: true,
        downloads: true,
        ..HubOptions::default()
    };
    let hub = hub(&relay, options).await;
    let nobody = format!("/mcp/{}", HubIdentity::generate().hub_id());
    for path in [hub.path(""), nobody] {
        let answer = ask(relay.addr(), "GET", &path, &[]).await;
        answer.assert_refused(503, true);
        assert_eq!(answer.header("retry-after"), Some("30"));
    }
    assert_eq!(hub.asked(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mcp_is_limited_per_address_and_then_per_address_and_hub() {
    let mut config = mcp_config();
    config.rate_mcp_address = Rate::new(1, 5);
    config.rate_mcp = Rate::new(1, 2);
    let relay = relay(config).await;
    let [one, other] = [(); 2].map(|()| format!("/mcp/{}", HubIdentity::generate().hub_id()));
    let ask = |path: &str, from: &str| {
        let (path, from, addr) = (path.to_owned(), from.to_owned(), relay.addr());
        async move { ask(addr, "GET", &path, &[("X-Client", &from)]).await }
    };
    for expected in [503, 503, 429] {
        assert_eq!(ask(&one, "2001:db8::1").await.status, expected);
    }
    // Another hub has an allowance of its own, and so has another address.
    assert_eq!(ask(&other, "2001:db8::2").await.status, 503, "the same /64");
    assert_eq!(ask(&one, "203.0.113.9").await.status, 503);
    // The fifth from this /64 is its last, whatever it asks for.
    assert_eq!(ask("/mcp/nope", "2001:db8::1").await.status, 404);
    let limited = ask("/mcp/nope", "2001:db8::1").await;
    limited.assert_refused(429, true);
    assert_eq!(limited.header("retry-after"), Some("60"));
    assert_eq!(ask(&other, "2001:db8::1").await.status, 429);
    assert_ne!(
        ask("/d/x", "2001:db8::1").await.status,
        429,
        "downloads and cards keep their own"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_authorization_page_is_sandboxed_and_may_send_the_browser_back() {
    let mut config = mcp_config();
    config.mcp_authorize_allow_relay_origin = true;
    let relay = relay(config).await;
    let hub = hub(&relay, takes_mcp()).await;
    let page = ask(relay.addr(), "GET", &hub.path("/oauth/authorize?a=1"), &[]).await;
    assert_eq!(page.status, 200);
    page.assert_own_headers(false);
    assert_eq!(page.header("content-type"), Some("text/html; charset=utf-8"));
    let csp = page.header("content-security-policy").unwrap();
    let forms = format!("form-action {}{}/oauth/authorize;", relay.url(), hub.path(""));
    assert!(csp.contains("default-src 'none'") && csp.contains(&forms), "{csp}");
    assert!(
        !csp.contains("script-src") && !csp.contains("allow-same-origin"),
        "{csp}"
    );
    let done = ask(relay.addr(), "GET", &hub.path("/oauth/authorize?done"), &[]).await;
    assert_eq!(
        (done.status, done.header("location")),
        (302, Some("https://claude.ai/cb?code=1"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_authorize_origins_host_answers_the_page_and_nothing_else() {
    let mut config = mcp_config();
    config.mcp_authorize_origin = Some("https://auth.example.net".into());
    // With an origin set, the opt-in for the relay's own does nothing.
    config.mcp_authorize_allow_relay_origin = true;
    let relay = relay(config).await;
    let hub = hub(&relay, takes_mcp()).await;
    let addr = relay.addr();
    let page = hub.path("/oauth/authorize");
    let discovery = format!("/.well-known/oauth-authorization-server{}", hub.path(""));
    for host in ["auth.example.net", "auth.example.net:8443"] {
        assert_eq!(ask(addr, "GET", "/healthz", &[("Host", host)]).await.status, 200);
        for path in [
            "/",
            "/agent/SKILL.md",
            &hub.path(""),
            &hub.path("/oauth/token"),
            &hub.path("/oauth/authorize/"),
            &hub.path("/oauth/%61uthorize"),
            &discovery,
        ] {
            let answer = ask(addr, "GET", path, &[("Host", host)]).await;
            assert_eq!(answer.status, 404, "{host}{path}");
            assert_eq!(answer.header("access-control-allow-origin"), None);
        }
        for method in ["OPTIONS", "DELETE", "HEAD"] {
            let answer = ask(addr, method, &page, &[("Host", host)]).await;
            assert_eq!(
                (answer.status, answer.header("allow")),
                (405, Some("get, post")),
                "{method}"
            );
        }
    }
    let elsewhere = ask(addr, "GET", &page, &[]).await;
    elsewhere.assert_refused(404, false);
    assert_eq!(elsewhere.header("location"), None, "never sent on either");
    assert_eq!(hub.asked(), 0);

    let shown = ask(addr, "GET", &page, &[("Host", "auth.example.net")]).await;
    assert_eq!(shown.status, 200);
    shown.assert_own_headers(false);
    let forms = format!("form-action https://auth.example.net{page};");
    let csp = shown.header("content-security-policy").unwrap();
    assert!(csp.contains(&forms), "{csp}");
    // The rest stays on the relay, never a page.
    let echoed = post(addr, &hub.path("/echo"), &[], b"x").await;
    assert_eq!(echoed.status, 200);
    let origins: Vec<String> = hub
        .seen
        .asked
        .lock()
        .unwrap()
        .iter()
        .map(|(head, _)| head.origin.clone())
        .collect();
    assert_eq!(origins, ["https://auth.example.net".to_owned(), relay.url()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answers_end_when_they_are_too_large_or_nobody_reads() {
    let mut config = mcp_config();
    config.mcp_head_timeout = Duration::from_millis(400);
    let relay = relay(config).await;
    let hub = hub(&relay, takes_mcp()).await;
    let addr = relay.addr();
    ask(addr, "GET", &hub.path("/declared"), &[])
        .await
        .assert_refused(502, true);
    let huge = ask(addr, "GET", &hub.path("/huge"), &[]).await;
    assert_eq!((huge.status, huge.body.is_none()), (200, true), "cut off, never whole");
    eventually("the hub was told", || hub.seen.cut.load(Ordering::SeqCst) == 1).await;
    ask(addr, "GET", &hub.path("/silent"), &[])
        .await
        .assert_refused(504, true);

    let mut events = connect(addr, "GET", &hub.path("/events"), &[]).await;
    let mut some = [0u8; 2048];
    let n = events.read(&mut some).await.unwrap();
    assert!(
        String::from_utf8_lossy(&some[..n])
            .to_ascii_lowercase()
            .contains("text/event-stream")
    );
    drop(events);
    eventually("the caller's leaving reached the hub", || {
        hub.seen.cut.load(Ordering::SeqCst) == 2
    })
    .await;
    nothing_held(&relay).await;
}

/// A long body that sends its first 64 KiB and a little more, from `from`.
async fn stalled(addr: SocketAddr, hub: &Hub, from: &str) -> TcpStream {
    let length = MIB.to_string();
    let headers = [("Content-Length", length.as_str()), ("X-Client", from)];
    let mut stream = connect(addr, "POST", &hub.path("/echo"), &headers).await;
    stream.write_all(&vec![1u8; KIB64 + 10]).await.unwrap();
    stream
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unfinished_bodies_are_bounded_and_let_go() {
    let mut config = mcp_config();
    config.card_idle_timeout = Duration::from_secs(3);
    let relay = relay(config).await;
    let hub = hub(&relay, takes_mcp()).await;
    let addr = relay.addr();
    let echo = hub.path("/echo");
    let long = vec![1u8; KIB64 + 10];
    // Two from one address (an IPv6 one's /64), and no third.
    let mut waiting = Vec::new();
    for from in ["2001:db8::1", "2001:db8::2"] {
        waiting.push(stalled(addr, &hub, from).await);
    }
    eventually("two uploads", || relay.relay().cards_open() == 2).await;
    let third = post(addr, &echo, &[("X-Client", "2001:db8::3")], &long).await;
    third.assert_refused(429, true);
    assert_eq!(third.header("retry-after"), Some("30"));
    let short = post(addr, &echo, &[("X-Client", "2001:db8::3")], b"short").await;
    assert_eq!(short.status, 200, "a short one still goes through");
    // Everyone else has the other six, and the ninth finds the hub busy.
    for n in 0..6 {
        waiting.push(stalled(addr, &hub, &format!("198.51.100.{n}")).await);
    }
    eventually("eight uploads", || relay.relay().cards_open() == 8).await;
    let ninth = post(addr, &echo, &[("X-Client", "198.51.100.9")], &long).await;
    ninth.assert_refused(503, true);
    // One leaves; the others stop sending.
    drop(waiting.pop());
    for stream in waiting {
        read(stream).await.assert_refused(408, true);
    }
    nothing_held(&relay).await;
    assert_eq!(hub.asked(), 1, "the hub is never handed part of a body");
    for from in ["2001:db8::1", "2001:db8::1", "2001:db8::1"] {
        let again = post(addr, &echo, &[("X-Client", from)], &long).await;
        assert_eq!(again.status, 200, "its places came back");
    }
}

/// Sends a byte of a `length`-byte body every 50 ms, after `first` at once,
/// until the relay answers: the answer, and how long it took.
async fn trickle(addr: SocketAddr, path: &str, length: usize, first: usize) -> (Answer, Duration) {
    let started = std::time::Instant::now();
    let length = length.to_string();
    let stream = connect(addr, "POST", path, &[("Content-Length", &length)]).await;
    let (mut from, mut to) = stream.into_split();
    to.write_all(&vec![1u8; first]).await.unwrap();
    let drip = tokio::spawn(async move {
        while to.write_all(b"x").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(20), from.read_to_end(&mut raw))
        .await
        .expect("an answer in time");
    drip.abort();
    (parse(&raw), started.elapsed())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_trickled_body_never_outlasts_its_deadline() {
    // Its beginning: the idle timeout in all, not per byte.
    let mut config = mcp_config();
    config.card_idle_timeout = Duration::from_millis(600);
    let opening = relay(config).await;
    let first = hub(&opening, takes_mcp()).await;
    let (refused, _) = trickle(opening.addr(), &first.path("/echo"), 1000, 1).await;
    refused.assert_refused(408, true);
    assert_eq!(first.asked(), 0);

    // What follows: neither the idle timeout per byte...
    let (refused, _) = trickle(opening.addr(), &first.path("/echo"), MIB, KIB64).await;
    refused.assert_refused(408, true);
    nothing_held(&opening).await;

    // ...nor, whole frames in time, more than the upload's own.
    let mut config = mcp_config();
    config.max_frame = 17 * 1024;
    config.mcp_upload_timeout = Duration::from_millis(900);
    let whole = relay(config).await;
    let second = hub(&whole, takes_mcp()).await;
    let (refused, took) = trickle(whole.addr(), &second.path("/echo"), MIB, KIB64 + 40 * 1024).await;
    refused.assert_refused(408, true);
    assert!(took >= Duration::from_millis(900), "{took:?}");
    nothing_held(&whole).await;
    assert_eq!((first.asked(), second.asked()), (0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_body_cut_small_costs_the_hub_whole_frames() {
    let mut config = mcp_config();
    config.metrics_token = Some("a-token-for-the-metrics".into());
    let relay = relay(config).await;
    let hub = hub(&relay, takes_mcp()).await;
    let frames = async || {
        let auth = [("Authorization", "Bearer a-token-for-the-metrics")];
        let (_, _, body) = get(relay.addr(), "/metrics", &auth).await;
        let line = body
            .lines()
            .find_map(|l| l.strip_prefix("pill_link_frames_relayed_total "));
        line.and_then(|n| n.parse::<u64>().ok()).expect("the counter")
    };
    let before = frames().await;
    let rest = 8000;
    let length = (KIB64 + rest).to_string();
    let mut stream = connect(relay.addr(), "POST", &hub.path(""), &[("Content-Length", &length)]).await;
    stream.set_nodelay(true).unwrap();
    stream.write_all(&vec![1u8; KIB64]).await.unwrap();
    for _ in 0..rest / 80 {
        stream.write_all(&[2u8; 80]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(read(stream).await.status, 401);
    assert_eq!(hub.seen.asked.lock().unwrap()[0].1, KIB64 + rest);
    assert_eq!(frames().await - before, 2, "one with the body, one with the answer");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_wait_for_a_head_ends_with_the_streams_lifetime() {
    let mut config = mcp_config();
    config.card_lifetime = Duration::from_secs(3);
    let relay = relay(config).await;
    let hub = hub(&relay, takes_mcp()).await;
    let length = (KIB64 + 1).to_string();
    let mut stream = connect(
        relay.addr(),
        "POST",
        &hub.path("/silent"),
        &[("Content-Length", &length)],
    )
    .await;
    stream.write_all(&vec![1u8; KIB64]).await.unwrap();
    eventually("the stream is open", || relay.relay().cards_open() == 1).await;
    let opened = std::time::Instant::now();
    tokio::time::sleep(Duration::from_secs(2)).await;
    stream.write_all(b"x").await.unwrap();
    read(stream).await.assert_refused(504, true);
    let took = opened.elapsed();
    assert!(took < Duration::from_millis(4500), "3 s in all, not 3 more: {took:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_that_takes_nothing_holds_32_mib_of_bodies_at_most() {
    let relay = relay(mcp_config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let path = format!("/mcp/{}", identity.hub_id());
    let mut hub = HubConnection::connect_with(&relay.url(), identity, takes_mcp())
        .await
        .unwrap();
    let send = |n: usize, size: usize| {
        let (addr, path) = (relay.addr(), path.clone());
        tokio::spawn(async move {
            let from = format!("198.51.100.{n}");
            post(addr, &path, &[("X-Client", &from)], &vec![3u8; size]).await.status
        })
    };
    // One at a time, each whole at the hub (nothing left at the relay) before the next.
    let mut waiting = Vec::new();
    for n in 0..8 {
        waiting.push(send(n, 4 * MIB));
        eventually("whole at the hub", || {
            relay.relay().cards_open() == n + 1 && relay.relay().card_buffered_bytes() == 0
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert_eq!(send(8, KIB64 + 1).await.unwrap(), 502, "a ninth is turned away");
    // Taking one off the queue makes room, though its answer is still to come.
    let taken = hub.accept_card().await.unwrap();
    assert_eq!(taken.body.len(), 4 * MIB);
    waiting.push(send(9, 4 * MIB));
    for _ in 1..9 {
        let request = tokio::time::timeout(Duration::from_secs(10), hub.accept_card())
            .await
            .expect("the ninth is taken now")
            .unwrap();
        request.reply.respond(200, &head(&[]), b"").await.unwrap();
    }
    taken.reply.respond(200, &head(&[]), b"").await.unwrap();
    for status in waiting {
        assert_eq!(status.await.unwrap(), 200);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_skill_is_static_and_user_content_hosts_serve_neither() {
    let mut config = mcp_config();
    config.cards_origin = Some("https://cards.example.org".into());
    config.downloads_origin = Some("https://dl.example.net".into());
    let relay = relay(config).await;
    let hub = hub(&relay, takes_mcp()).await;
    for (path, kind, text) in [
        (
            "/agent/SKILL.md",
            "text/markdown; charset=utf-8",
            include_str!("../agent-skill/SKILL.md"),
        ),
        (
            "/agent/pill-agent.mjs",
            "text/javascript; charset=utf-8",
            include_str!("../agent-skill/pill-agent.mjs"),
        ),
    ] {
        let answer = ask(relay.addr(), "GET", path, &[]).await;
        assert_eq!((answer.status, answer.header("content-type")), (200, Some(kind)));
        assert_eq!(answer.header("access-control-allow-origin"), Some("*"));
        assert_eq!(answer.header("cache-control"), Some("public, max-age=300"));
        assert_eq!(answer.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(answer.body.as_deref(), Some(text.as_bytes()));
        assert_eq!(ask(relay.addr(), "HEAD", path, &[]).await.status, 200);
        assert_eq!(ask(relay.addr(), "POST", path, &[]).await.status, 405);
    }
    let discovery = format!("/.well-known/oauth-protected-resource{}", hub.path(""));
    for host in ["cards.example.org", "dl.example.net"] {
        for path in [
            "/agent/SKILL.md",
            &hub.path(""),
            &hub.path("/oauth/authorize"),
            &discovery,
        ] {
            let answer = ask(relay.addr(), "GET", path, &[("Host", host)]).await;
            assert_eq!(answer.status, 404, "{host}{path}");
            assert_eq!(answer.header("access-control-allow-origin"), None);
        }
    }
    assert_eq!(hub.asked(), 0);
}
