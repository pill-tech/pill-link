//! Downloads end to end: plain HTTP for `/d/{hub_id}/{token}[/{filename}]`,
//! passed to a hub that dialed with `?downloads=1` over a card stream and
//! streamed back (`docs/protocol.md`, "Downloads"), in parity with the
//! Cloudflare relay (cf/test/download*.test.ts): routing and refusals that
//! never wake the hub, the opt-in apart from cards, where they are served
//! (the downloads origin, else the relay's own), the non-executable attachment headers, a body
//! past a card's 64 MiB cap streamed under the window, the download cap on
//! declared and streamed bytes, a body held to exactly its declared length,
//! HEAD, the lifetime, and cleanup.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use pill_link_client::{CardRequest, CardResponseHead, HubIdentity, HubOptions, serve_with_cards};
use pill_link_protocol::card::MAX_CARD_RESPONSE;
use pill_link_server::{Config, Rate, RunningRelay};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const TOKEN: &str = "RG93bmxvYWRMaW5rVG9rZW4";
const CSP: &str =
    "content-security-policy: sandbox; default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
/// Past a card's cap: a download is not held to it.
const HUGE: u64 = MAX_CARD_RESPONSE + 1024 * 1024 + 7;
const MIB: u64 = 1024 * 1024;

fn download_config() -> Config {
    Config {
        cards_allow_relay_origin: true,
        rate_card: Rate::UNLIMITED,
        ..config()
    }
}

/// Sends one HTTP/1.1 request; the open socket, to read the answer from.
async fn send(addr: SocketAddr, method: &str, path: &str, headers: &[(&str, &str)]) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut request = format!("{method} {path} HTTP/1.1\r\nConnection: close\r\n");
    if !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("host")) {
        request.push_str(&format!("Host: {addr}\r\n"));
    }
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    stream
}

/// One exchange read whole: the status, the head (lower case) and the raw
/// body (still chunked, if it was).
async fn http(addr: SocketAddr, method: &str, path: &str, headers: &[(&str, &str)]) -> (u16, String, Vec<u8>) {
    split(&raw_http(addr, method, path, headers).await)
}

/// As [`http`], but what came as it came: a body cut off at once may take the
/// head, not yet written out, with it.
async fn raw_http(addr: SocketAddr, method: &str, path: &str, headers: &[(&str, &str)]) -> Vec<u8> {
    let mut stream = send(addr, method, path, headers).await;
    let mut raw = Vec::new();
    // A body cut off may end in a reset: what came before it is the answer.
    let _ = tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut raw))
        .await
        .expect("an answer in time");
    raw
}

fn split(raw: &[u8]) -> (u16, String, Vec<u8>) {
    let at = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("a head");
    let head = String::from_utf8_lossy(&raw[..at]).to_ascii_lowercase();
    let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    (status, head, raw[at + 4..].to_vec())
}

/// A whole chunked body, de-chunked; `None` when it never ended (cut off).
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

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| line.strip_prefix(&format!("{name}: ")))
}

fn assert_download_headers(head: &str) {
    assert!(head.contains(CSP), "{head}");
    assert_eq!(head.matches("content-security-policy:").count(), 1, "{head}");
    assert_eq!(header(head, "x-content-type-options"), Some("nosniff"), "{head}");
    assert_eq!(header(head, "referrer-policy"), Some("no-referrer"), "{head}");
    assert_eq!(header(head, "x-robots-tag"), Some("noindex, nofollow"), "{head}");
    assert_eq!(
        header(head, "cache-control"),
        Some("private, no-store, no-transform"),
        "{head}"
    );
    assert_eq!(head.matches("cache-control:").count(), 1, "{head}");
    assert_eq!(header(head, "x-frame-options"), Some("deny"), "{head}");
    for stripped in [
        "set-cookie:",
        "location:",
        "link:",
        "content-encoding:",
        "x-pill-",
        "nel:",
        "report-to:",
    ] {
        assert!(!head.contains(stripped), "{stripped} in {head}");
    }
}

/// What the test hub saw.
#[derive(Default)]
struct Seen {
    requests: AtomicUsize,
    cards: AtomicUsize,
    /// Bodies the relay cut off (the hub's send failed).
    cut: AtomicUsize,
    /// Body bytes the hub got out before it was cut off, or in all.
    sent: AtomicU64,
}

fn answer_head(pairs: &[(&str, &str)]) -> CardResponseHead {
    CardResponseHead {
        headers: pairs.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned())).collect(),
    }
}

/// Streams `total` bytes (`i % 251`) in 64 KiB pieces; counts a cut.
async fn stream_bytes(mut reply: pill_link_client::CardReply, head: CardResponseHead, total: u64, seen: &Seen) {
    if reply.head(200, &head).await.is_err() {
        seen.cut.fetch_add(1, Ordering::SeqCst);
        return;
    }
    let piece: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
    let mut sent = 0u64;
    while sent < total {
        let n = (total - sent).min(piece.len() as u64) as usize;
        if reply.body(&piece[..n]).await.is_err() {
            seen.cut.fetch_add(1, Ordering::SeqCst);
            return;
        }
        sent += n as u64;
        seen.sent.store(sent, Ordering::SeqCst);
    }
    reply.finish();
}

/// The test hub: cards answer `card`, downloads by filename.
async fn answer(request: CardRequest, seen: Arc<Seen>) {
    seen.requests.fetch_add(1, Ordering::SeqCst);
    let CardRequest { head, body, reply } = request;
    let Some(filename) = head.download_filename() else {
        seen.cards.fetch_add(1, Ordering::SeqCst);
        let _ = reply
            .respond(200, &answer_head(&[("content-type", "text/plain")]), b"card")
            .await;
        return;
    };
    assert!(head.is_download() && body.is_empty());
    match filename {
        Some("page.html") => {
            let head = answer_head(&[
                ("content-type", "text/html; charset=utf-8"),
                ("content-disposition", "inline"),
                ("set-cookie", "sid=1; Path=/"),
                ("location", "https://evil.example"),
                ("link", "<https://evil.example>; rel=preload"),
                ("cache-control", "public, max-age=31536000"),
                ("content-encoding", "identity"),
                ("content-security-policy", "default-src *"),
                ("x-pill-card-private", "1"),
                ("nel", "{}"),
                ("etag", "\"v3\""),
                ("accept-ranges", "bytes"),
            ]);
            let _ = reply.respond(200, &head, b"<script>alert(1)</script>").await;
        }
        // A bodyless answer that still claims a length.
        Some(name @ ("s204.bin" | "s205.bin" | "s304.bin")) => {
            let status: u16 = name[1..4].parse().unwrap();
            let head = answer_head(&[("content-length", "123"), ("etag", "\"v3\"")]);
            let _ = reply.respond(status, &head, b"").await;
        }
        Some("image.svg") => {
            let head = answer_head(&[("content-type", "image/svg+xml"), ("content-length", "6")]);
            let _ = reply.respond(200, &head, b"<svg/>").await;
        }
        Some("huge.bin") => {
            let length = HUGE.to_string();
            let head = answer_head(&[
                ("content-type", "application/octet-stream"),
                ("content-length", &length),
            ]);
            stream_bytes(reply, head, HUGE, &seen).await;
        }
        Some("declared.bin") => {
            let length = (MIB + 1).to_string();
            let head = answer_head(&[("content-length", &length)]);
            stream_bytes(reply, head, MIB + 1, &seen).await;
        }
        Some("over.bin") => {
            // Declares nothing, then sends past the cap.
            stream_bytes(reply, CardResponseHead::default(), 2 * MIB, &seen).await;
        }
        // `{declared}-{sent}.len`: declares one length, sends another, and
        // ends normally.
        Some(name) if name.ends_with(".len") => {
            let (declared, sent) = name.trim_end_matches(".len").split_once('-').unwrap();
            let head = answer_head(&[("content-length", declared)]);
            stream_bytes(reply, head, sent.parse().unwrap(), &seen).await;
        }
        Some("aborted.bin") => {
            let mut reply = reply;
            let _ = reply.head(200, &answer_head(&[("content-length", "1000")])).await;
            let _ = reply.body(&[7; 400]).await;
            reply.abort("the file went away");
        }
        Some("trickle.bin") => {
            let mut reply = reply;
            if reply.head(200, &CardResponseHead::default()).await.is_ok() {
                while reply.body(b".").await.is_ok() {
                    seen.sent.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                seen.cut.fetch_add(1, Ordering::SeqCst);
            }
        }
        _ => {
            let range = head.headers.iter().find(|(n, _)| n == "range").map(|(_, v)| v.as_str());
            let names: Vec<&str> = head.headers.iter().map(|(n, _)| n.as_str()).collect();
            let page = format!(
                "method={} path={} query={:?} origin={} range={} headers={}",
                head.method,
                head.path,
                head.query,
                head.origin,
                range.unwrap_or("-"),
                names.join(",")
            );
            let head = answer_head(&[
                ("content-type", "application/zip"),
                ("content-length", &page.len().to_string()),
            ]);
            let _ = reply.respond(200, &head, page.as_bytes()).await;
        }
    }
}

/// A hub that takes what `cards` and `downloads` say, answering with
/// [`answer`]. Stops when the sender is dropped.
async fn hub(
    relay: &RunningRelay,
    identity: &Arc<HubIdentity>,
    cards: bool,
    downloads: bool,
) -> (Arc<Seen>, tokio::sync::watch::Sender<bool>) {
    let seen = Arc::new(Seen::default());
    let counted = seen.clone();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let url = relay.url();
    let identity = identity.clone();
    let options = HubOptions {
        cards,
        downloads,
        ..HubOptions::default()
    };
    tokio::spawn(async move {
        serve_with_cards(
            &url,
            identity,
            options,
            stopped,
            |stream| echo(stream, b"echo:"),
            move |request| answer(request, counted.clone()),
        )
        .await;
    });
    eventually("hub online", || relay.relay().hubs_online() == 1).await;
    (seen, stop)
}

fn link(identity: &HubIdentity, rest: &str) -> String {
    format!("/d/{}/{TOKEN}{rest}", identity.hub_id())
}

fn card(identity: &HubIdentity) -> String {
    format!("/c/{}/{TOKEN}", identity.hub_id())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_downloads_only_hub_serves_downloads_and_no_cards() {
    let relay = relay(download_config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = hub(&relay, &identity, false, true).await;

    let headers = [
        ("Range", "bytes=0-99"),
        ("If-Range", "\"v3\""),
        ("Cookie", "sid=1"),
        ("Authorization", "Bearer nope"),
        ("Referer", "https://evil.example/"),
        ("Origin", "https://evil.example"),
        ("User-Agent", "curl/8"),
    ];
    let (status, head, body) = http(relay.addr(), "GET", &link(&identity, "/app.zip?cb=1&t=x"), &headers).await;
    assert_eq!(status, 200, "{head}");
    assert_eq!(
        String::from_utf8(body).unwrap(),
        format!(
            "method=GET path=/d/app.zip query=\"\" origin={} range=bytes=0-99 headers=range,if-range",
            relay.url()
        )
    );
    assert_eq!(header(&head, "content-type"), Some("application/zip"));
    assert_eq!(
        header(&head, "content-disposition"),
        Some("attachment; filename=\"app.zip\"")
    );
    assert_download_headers(&head);

    // A bare link: /d, a bare attachment.
    let (status, head, body) = http(relay.addr(), "GET", &link(&identity, ""), &[]).await;
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&body).contains("path=/d "), "{head}");
    assert_eq!(header(&head, "content-disposition"), Some("attachment"));

    // Cards are opted in to apart: this hub is offline to them.
    let (status, _, body) = http(relay.addr(), "GET", &card(&identity), &[]).await;
    assert_eq!(status, 503);
    assert!(String::from_utf8_lossy(&body).contains("offline"));
    assert_eq!(seen.cards.load(Ordering::SeqCst), 0);
    assert_eq!(seen.requests.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_without_downloads_is_offline_to_them() {
    let relay = relay(download_config()).await;
    let identity = Arc::new(HubIdentity::generate());
    // Not connected at all.
    let (status, head, body) = http(relay.addr(), "GET", &link(&identity, "/app.zip"), &[]).await;
    assert_eq!(status, 503);
    assert_eq!(header(&head, "retry-after"), Some("5"));
    assert_eq!(header(&head, "content-type"), Some("text/plain; charset=utf-8"));
    assert!(String::from_utf8_lossy(&body).contains("offline"));
    assert_download_headers(&head);

    // Connected, taking cards only.
    let (seen, _hub) = hub(&relay, &identity, true, false).await;
    let (status, head, _) = http(relay.addr(), "GET", &link(&identity, "/app.zip"), &[]).await;
    assert_eq!(status, 503);
    assert_download_headers(&head);
    assert_eq!(seen.requests.load(Ordering::SeqCst), 0);
    // Its cards still work.
    let (status, _, raw) = http(relay.addr(), "GET", &card(&identity), &[]).await;
    assert_eq!((status, dechunk(&raw).as_deref()), (200, Some(&b"card"[..])));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_download_requests_never_reach_the_hub() {
    let relay = relay(download_config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = hub(&relay, &identity, true, true).await;
    let hub = identity.hub_id();
    for path in [
        "/d".to_owned(),
        "/d/".to_owned(),
        format!("/d/{hub}"),
        format!("/d/{hub}/"),
        format!("/d/{hub}/{TOKEN}/"),
        format!("/d/{hub}/{TOKEN}/a/b"),
        format!("/d/{hub}/short"),
        format!("/d/NOTAHUB/{TOKEN}"),
        format!("/d/{hub}/{TOKEN}/..%2fsecret"),
        format!("/d/{hub}/{TOKEN}/%2e%2e"),
        format!("/d/{hub}/{TOKEN}/a%5cb"),
        format!("/d/{hub}/{TOKEN}/a%00"),
    ] {
        let (status, head, _) = http(relay.addr(), "GET", &path, &[]).await;
        assert_eq!(status, 404, "{path}");
        assert_eq!(
            header(&head, "content-type"),
            Some("text/plain; charset=utf-8"),
            "{path}"
        );
        assert_download_headers(&head);
    }
    for method in ["POST", "PUT", "DELETE", "OPTIONS", "PATCH"] {
        for path in [link(&identity, ""), "/d/x".to_owned(), "/d".to_owned()] {
            let (status, head, _) = http(relay.addr(), method, &path, &[("Content-Length", "0")]).await;
            assert_eq!(status, 405, "{method} {path}");
            assert_eq!(header(&head, "allow"), Some("get, head"), "{method} {path}");
            assert_download_headers(&head);
        }
    }
    let (status, _, _) = http(
        relay.addr(),
        "GET",
        &link(&identity, &format!("?{}", "q".repeat(2049))),
        &[],
    )
    .await;
    assert_eq!(status, 414);
    assert_eq!(seen.requests.load(Ordering::SeqCst), 0);
    let (status, _, _) = http(
        relay.addr(),
        "GET",
        &link(&identity, &format!("?{}", "q".repeat(2048))),
        &[],
    )
    .await;
    assert_eq!(status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn downloads_stay_on_the_relays_own_origin_with_a_cards_origin_set() {
    let mut config = download_config();
    config.cards_origin = Some("https://cards.pill.link".into());
    let relay = relay(config).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = hub(&relay, &identity, true, true).await;

    // Never a 308 to the cards origin: served where it was asked, with the relay's origin.
    let (status, head, body) = http(relay.addr(), "GET", &link(&identity, "/app.zip"), &[]).await;
    assert_eq!(status, 200, "{head}");
    assert_eq!(header(&head, "location"), None);
    assert!(String::from_utf8_lossy(&body).contains(&format!("origin={}", relay.url())));

    // The cards host answers no downloads.
    let host = [("Host", "cards.pill.link")];
    for path in [
        link(&identity, "/app.zip"),
        link(&identity, ""),
        link(&identity, "/"),
        "/d".to_owned(),
        "/d/".to_owned(),
    ] {
        let (status, head, _) = http(relay.addr(), "GET", &path, &host).await;
        assert_eq!(status, 404, "{path}");
        assert_eq!(header(&head, "location"), None, "{path}");
        assert_eq!(
            header(&head, "content-type"),
            Some("text/plain; charset=utf-8"),
            "{path}"
        );
        assert_download_headers(&head);
    }
    // Its other refusals stay as they were.
    let (status, head, _) = http(relay.addr(), "GET", "/", &host).await;
    assert_eq!(status, 404);
    assert!(!head.contains("form-action 'none'"), "{head}");
    assert_eq!(seen.requests.load(Ordering::SeqCst), 1);
}

const DL: (&str, &str) = ("Host", "dl.example.net");

/// What only the relay's own host answers.
fn relay_paths(identity: &HubIdentity) -> Vec<String> {
    let hub = identity.hub_id();
    vec![
        "/".to_owned(),
        "/metrics".to_owned(),
        format!("/pair/{hub}"),
        format!("/secret/{hub}"),
        format!("/v1/hub/{hub}/status"),
        "/v1/hub/connect".to_owned(),
        format!("/v1/hub/connect/{hub}"),
        format!("/v1/tunnel/{hub}"),
        "/v1/push/send".to_owned(),
        "/dx".to_owned(),
    ]
}

/// The download headers on a 307, which alone may carry a `location`.
fn assert_redirect(status: u16, head: &str, body: &[u8], to: &str) {
    assert_eq!(status, 307, "{head}");
    // `head` is lower case.
    let to = to.to_ascii_lowercase();
    assert_eq!(header(head, "location"), Some(to.as_str()), "{head}");
    assert_download_headers(&head.replacen("location:", "to:", 1));
    assert!(body.is_empty(), "not one byte");
}

/// A well-formed download asked at `host` is a bare 404.
async fn assert_no_downloads(relay: &RunningRelay, identity: &HubIdentity, host: &[(&str, &str)]) {
    for method in ["GET", "HEAD"] {
        for rest in ["", "/Pill%20Setup.dmg", "/app.zip?cb=1"] {
            let (status, head, _) = http(relay.addr(), method, &link(identity, rest), host).await;
            assert_eq!(status, 404, "{method} {rest} {host:?}");
            // No `location:` among them.
            assert_download_headers(&head);
            assert_eq!(header(&head, "content-type"), Some("text/plain; charset=utf-8"));
        }
    }
}

/// A download asked at `host` is served, with its range, and names `origin`
/// to the hub.
async fn assert_served(relay: &RunningRelay, identity: &HubIdentity, host: &[(&str, &str)], origin: &str) {
    let mut headers = host.to_vec();
    headers.extend([("Range", "bytes=5-"), ("If-Range", "\"v3\"")]);
    let (status, head, body) = http(relay.addr(), "GET", &link(identity, "/app.zip"), &headers).await;
    assert_eq!(status, 200, "{host:?} {head}");
    assert_download_headers(&head);
    assert_eq!(
        String::from_utf8(body).unwrap(),
        format!("method=GET path=/d/app.zip query=\"\" origin={origin} range=bytes=5- headers=range,if-range"),
        "{host:?}"
    );
}

const METRICS_TOKEN: &str = "0123456789abcdef0123";

/// One of the relay's counters, as `/metrics` tells it.
async fn count(relay: &RunningRelay, name: &str) -> u64 {
    let auth = format!("Bearer {METRICS_TOKEN}");
    let (status, _, body) = http(relay.addr(), "GET", "/metrics", &[("Authorization", &auth)]).await;
    assert_eq!(status, 200);
    let text = String::from_utf8(body).unwrap();
    let line = format!("pill_link_{name} ");
    let value = text.lines().find_map(|l| l.strip_prefix(&line)).expect("the counter");
    value.trim().parse().unwrap()
}

fn isolated_config(redirect: bool) -> Config {
    Config {
        downloads_origin: Some("https://dl.example.net".into()),
        downloads_redirect_relay_origin: redirect,
        metrics_token: Some(METRICS_TOKEN.into()),
        ..download_config()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_no_downloads_origin_the_redirect_setting_does_nothing() {
    let mut config = download_config();
    config.downloads_redirect_relay_origin = true;
    let relay = relay(config).await;
    let identity = Arc::new(HubIdentity::generate());
    let (_seen, _hub) = hub(&relay, &identity, false, true).await;
    assert_served(&relay, &identity, &[], &relay.url()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_downloads_origin_takes_downloads_off_the_relays_own_host() {
    let relay = relay(isolated_config(false)).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = hub(&relay, &identity, true, true).await;

    assert_no_downloads(&relay, &identity, &[]).await;
    assert_no_downloads(&relay, &identity, &[("Host", "other.example.com")]).await;
    // Only the Host decides: no forwarded header names another.
    let spoofed = [
        ("X-Forwarded-Host", "dl.example.net"),
        ("Origin", "https://dl.example.net"),
    ];
    assert_no_downloads(&relay, &identity, &spoofed).await;
    assert_eq!(seen.requests.load(Ordering::SeqCst), 0, "the hub is never asked");
    assert_served(&relay, &identity, &[DL], "https://dl.example.net").await;
    assert_eq!(count(&relay, "downloads_redirected_total").await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_relays_own_host_redirects_downloads_when_told_to() {
    let relay = relay(isolated_config(true)).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = hub(&relay, &identity, true, true).await;

    let long = format!("?{}", "q".repeat(2048));
    let headers = [
        ("X-Forwarded-Host", "evil.example"),
        ("Forwarded", "host=evil.example"),
        ("Origin", "https://evil.example"),
        ("Range", "bytes=0-"),
    ];
    let mut redirected = 0;
    for method in ["GET", "HEAD"] {
        for (asked, to) in [
            ("", ""),
            ("/Pill%20Setup@2x%2B1.dmg", "/Pill%20Setup@2x%2B1.dmg"),
            ("/app.zip?token=leak&next=https://evil.example", "/app.zip"),
            ("/a%0D%0AX-Evil%3A1", "/a%0D%0AX-Evil%3A1"),
            (long.as_str(), ""),
        ] {
            let (status, head, body) = http(relay.addr(), method, &link(&identity, asked), &headers).await;
            let to = format!("https://dl.example.net{}", link(&identity, to));
            assert_redirect(status, &head, &body, &to);
            redirected += 1;
        }
    }
    // Byte for byte (`http` lowers the case of the head).
    let path = link(&identity, "/Pill%20Setup@2x%2B1.DMG");
    let mut raw = Vec::new();
    let mut stream = send(relay.addr(), "GET", &path, &[]).await;
    stream.read_to_end(&mut raw).await.unwrap();
    let raw = String::from_utf8(raw).unwrap();
    assert!(raw.contains(&format!(": https://dl.example.net{path}\r\n")), "{raw}");
    redirected += 1;
    // Another name for the relay never names the target.
    let (status, head, body) = http(relay.addr(), "GET", &link(&identity, ""), &[("Host", "evil.example")]).await;
    let to = format!("https://dl.example.net{}", link(&identity, ""));
    assert_redirect(status, &head, &body, &to);
    redirected += 1;
    assert_eq!(count(&relay, "downloads_redirected_total").await, redirected);
    assert_eq!(
        count(&relay, "downloads_refused_total").await,
        0,
        "a redirect is no refusal"
    );

    // The rate, the method, the path and the query come first.
    for method in ["POST", "PUT", "DELETE", "OPTIONS"] {
        let (status, head, _) = http(relay.addr(), method, &link(&identity, ""), &[("Content-Length", "0")]).await;
        assert_eq!((status, header(&head, "allow")), (405, Some("get, head")), "{method}");
        assert_download_headers(&head);
    }
    let hub_id = identity.hub_id();
    for path in [
        "/d".to_owned(),
        "/d/".to_owned(),
        "/d//evil.example".to_owned(),
        "/d//evil.example/x".to_owned(),
        format!("/d/{hub_id}"),
        format!("/d/NOTAHUB/{TOKEN}"),
        link(&identity, "/"),
        link(&identity, "/a/b"),
        link(&identity, "/%2e%2e"),
        link(&identity, "/a%2fb"),
        link(&identity, "/@evil.example/x"),
    ] {
        let (status, head, _) = http(relay.addr(), "GET", &path, &[]).await;
        assert_eq!(status, 404, "{path}");
        assert_download_headers(&head);
    }
    let too_long = link(&identity, &format!("?{}", "q".repeat(2049)));
    let (status, head, _) = http(relay.addr(), "GET", &too_long, &[]).await;
    assert_eq!(status, 414);
    assert_download_headers(&head);
    assert_eq!(count(&relay, "downloads_redirected_total").await, redirected);
    assert_eq!(count(&relay, "downloads_refused_total").await, 4 + 11 + 1);

    // The hub was never asked, so a one-shot link is not spent on the way;
    // the hop it leads to serves it.
    assert_eq!(seen.requests.load(Ordering::SeqCst), 0);
    assert_eq!(count(&relay, "downloads_total").await, 0);
    assert_served(&relay, &identity, &[DL], "https://dl.example.net").await;
    assert_eq!(seen.requests.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_redirect_is_rate_limited_first() {
    let mut config = isolated_config(true);
    config.rate_card = Rate::new(1, 1);
    let relay = relay(config).await;
    let identity = HubIdentity::generate();
    assert_eq!(http(relay.addr(), "GET", &link(&identity, ""), &[]).await.0, 307);
    let (status, head, _) = http(relay.addr(), "GET", &link(&identity, ""), &[]).await;
    assert_eq!(status, 429);
    assert_download_headers(&head);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_downloads_host_answers_downloads_and_health_only() {
    let relay = relay(isolated_config(true)).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = hub(&relay, &identity, true, true).await;

    for name in [
        "dl.example.net",
        "DL.example.net:443",
        "dl.example.net.",
        "dl.example.net:8443",
        "dl.example.net.:2053",
    ] {
        let host = [("Host", name), ("Authorization", "Bearer 0123456789abcdef0123")];
        let mut paths = relay_paths(&identity);
        // No cards there either, though this relay serves them on its own host.
        paths.extend(["/c/".to_owned(), card(&identity)]);
        for path in paths {
            let (status, head, _) = http(relay.addr(), "GET", &path, &host).await;
            assert_eq!(status, 404, "{path} {host:?}");
            assert_eq!(header(&head, "location"), None, "{path}");
        }
        assert_eq!(seen.requests.swap(0, Ordering::SeqCst), 0);
        assert_eq!(http(relay.addr(), "GET", "/healthz", &host).await.0, 200);
        assert_served(&relay, &identity, &[("Host", name)], "https://dl.example.net").await;
        assert_eq!(seen.requests.swap(0, Ordering::SeqCst), 1);
    }
    // The relay's own host on another port is still the relay's own: a 307.
    let (status, head, body) = http(relay.addr(), "GET", &link(&identity, ""), &[("Host", "pill.link:8443")]).await;
    let to = format!("https://dl.example.net{}", link(&identity, ""));
    assert_redirect(status, &head, &body, &to);
    let (status, head, _) = http(
        relay.addr(),
        "POST",
        &link(&identity, ""),
        &[DL, ("Content-Length", "0")],
    )
    .await;
    assert_eq!((status, header(&head, "allow")), (405, Some("get, head")));

    // The relay's own host keeps the rest, cards included.
    assert_eq!(http(relay.addr(), "GET", "/", &[]).await.0, 200);
    assert_eq!(http(relay.addr(), "GET", &card(&identity), &[]).await.0, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cards_and_downloads_origins_answer_their_own_kind() {
    let mut config = isolated_config(true);
    config.cards_origin = Some("https://cards.example.org".into());
    let relay = relay(config).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = hub(&relay, &identity, true, true).await;
    let cards = [("Host", "cards.example.org")];
    // The redirect is the relay's own host's alone.
    assert_no_downloads(&relay, &identity, &cards).await;
    // On any port.
    let cards_8443 = [("Host", "cards.example.org:8443")];
    assert_no_downloads(&relay, &identity, &cards_8443).await;
    for path in relay_paths(&identity) {
        assert_eq!(http(relay.addr(), "GET", &path, &cards_8443).await.0, 404, "{path}");
    }
    let (status, head, _) = http(relay.addr(), "GET", &card(&identity), &[DL]).await;
    assert_eq!((status, header(&head, "location")), (404, None));
    assert_eq!(seen.requests.load(Ordering::SeqCst), 0);
    assert_eq!(http(relay.addr(), "GET", &card(&identity), &cards).await.0, 200);
    assert_eq!(http(relay.addr(), "GET", &card(&identity), &[]).await.0, 308);
    assert_served(&relay, &identity, &[DL], "https://dl.example.net").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_refuses_to_start_on_a_conflicting_downloads_origin() {
    type Set = fn(&mut Config, String);
    let settings: [(&str, Set); 4] = [
        ("public_url", |c, url| c.public_url = Some(url)),
        ("app_url", |c, url| c.app_url = Some(url)),
        ("cards_origin", |c, url| c.cards_origin = Some(url)),
        ("secrets_url", |c, url| c.secrets_url = Some(url)),
    ];
    for (name, set) in settings {
        for url in [
            "https://dl.example.net",
            "http://dl.example.net",
            "https://dl.example.net:8443",
        ] {
            let mut config = isolated_config(false);
            set(&mut config, url.into());
            assert!(RunningRelay::start(config).await.is_err(), "{name}={url}");
        }
    }
    for bad in ["https://dl.example.net.", "wss://dl.example.net"] {
        let mut config = isolated_config(false);
        config.downloads_origin = Some(bad.into());
        assert!(RunningRelay::start(config).await.is_err(), "{bad}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hubs_headers_become_an_attachment_nothing_can_run() {
    let relay = relay(download_config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let (_seen, _hub) = hub(&relay, &identity, false, true).await;

    let (status, head, raw) = http(relay.addr(), "GET", &link(&identity, "/page.html"), &[]).await;
    assert_eq!(status, 200, "{head}");
    assert_eq!(header(&head, "content-type"), Some("application/octet-stream"));
    assert_eq!(
        header(&head, "content-disposition"),
        Some("attachment; filename=\"page.html\"")
    );
    assert_eq!(header(&head, "etag"), Some("\"v3\""));
    assert_eq!(header(&head, "accept-ranges"), Some("bytes"));
    assert!(!head.contains("default-src *"), "{head}");
    assert!(!head.contains("max-age=31536000"), "{head}");
    assert_download_headers(&head);
    assert_eq!(dechunk(&raw).unwrap(), b"<script>alert(1)</script>");

    let (status, head, body) = http(relay.addr(), "GET", &link(&identity, "/image.svg"), &[]).await;
    assert_eq!((status, body.as_slice()), (200, &b"<svg/>"[..]));
    assert_eq!(header(&head, "content-type"), Some("application/octet-stream"));
    assert_eq!(header(&head, "content-length"), Some("6"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_body_past_a_cards_cap_streams_through_one_window_at_a_time() {
    let relay = relay(download_config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = hub(&relay, &identity, false, true).await;
    let mut stream = send(relay.addr(), "GET", &link(&identity, "/huge.bin"), &[]).await;
    let mut raw = Vec::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut head_end = None;
    let mut body = 0u64;
    let mut peak = 0usize;
    let mut mismatch = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(240);
    loop {
        let n = tokio::time::timeout_at(deadline, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        if n == 0 {
            break;
        }
        peak = peak.max(relay.relay().card_buffered_bytes());
        if head_end.is_some() {
            for (i, b) in buf[..n].iter().enumerate() {
                if mismatch.is_none() && *b != ((body + i as u64) % (64 * 1024) % 251) as u8 {
                    mismatch = Some(body + i as u64);
                }
            }
            body += n as u64;
        } else {
            raw.extend_from_slice(&buf[..n]);
            if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                head_end = Some(at + 4);
                let rest = &raw[at + 4..];
                for (i, b) in rest.iter().enumerate() {
                    if mismatch.is_none() && *b != ((i as u64) % (64 * 1024) % 251) as u8 {
                        mismatch = Some(i as u64);
                    }
                }
                body = rest.len() as u64;
                raw.truncate(at + 4);
            }
        }
    }
    let (status, head, _) = split(&raw);
    assert_eq!(status, 200, "{head}");
    assert_eq!(header(&head, "content-length"), Some(HUGE.to_string().as_str()));
    assert_eq!(body, HUGE, "every byte, past a card's {MAX_CARD_RESPONSE}-byte cap");
    assert_eq!(mismatch, None, "in order");
    assert_eq!(seen.cut.load(Ordering::SeqCst), 0);
    assert_eq!(seen.sent.load(Ordering::SeqCst), HUGE);
    // Never more held at the relay than one hub's card share.
    assert!(peak <= download_config().card_buffer_per_hub, "{peak}");
    eventually("its slot is free", || relay.relay().cards_open() == 0).await;
    eventually("nothing held", || relay.relay().card_buffered_bytes() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_declared_length_past_the_cap_is_a_502_before_any_byte() {
    let mut config = download_config();
    config.max_download_bytes = MIB;
    let relay = relay(config).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = hub(&relay, &identity, false, true).await;
    let (status, head, body) = http(relay.addr(), "GET", &link(&identity, "/declared.bin"), &[]).await;
    assert_eq!(status, 502, "{head}");
    assert!(String::from_utf8_lossy(&body).contains("too large"));
    assert_download_headers(&head);
    eventually("the hub was told", || seen.cut.load(Ordering::SeqCst) == 1).await;
    assert!(seen.sent.load(Ordering::SeqCst) <= MIB);
    eventually("its slot is free", || relay.relay().cards_open() == 0).await;
    eventually("nothing held", || relay.relay().card_buffered_bytes() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streamed_bytes_past_the_cap_are_cut_off() {
    let mut config = download_config();
    config.max_download_bytes = MIB;
    let relay = relay(config).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = hub(&relay, &identity, false, true).await;
    let (status, head, raw) = http(relay.addr(), "GET", &link(&identity, "/over.bin"), &[]).await;
    assert_eq!(status, 200, "{head}");
    assert!(dechunk(&raw).is_none(), "never reads as whole");
    assert!(raw.len() as u64 <= MIB + 64 * 1024, "{} bytes", raw.len());
    eventually("the hub was told", || seen.cut.load(Ordering::SeqCst) == 1).await;
    eventually("its slot is free", || relay.relay().cards_open() == 0).await;
    eventually("nothing held", || relay.relay().card_buffered_bytes() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_body_is_exactly_its_declared_length_or_fails() {
    let mut config = download_config();
    config.metrics_token = Some(METRICS_TOKEN.into());
    let relay = relay(config).await;
    let identity = Arc::new(HubIdentity::generate());
    let (_seen, _hub) = hub(&relay, &identity, false, true).await;
    let get = |name: &str| {
        let path = link(&identity, &format!("/{name}"));
        let addr = relay.addr();
        async move { http(addr, "GET", &path, &[]).await }
    };

    // Exactly it, over one frame, several, or none at all.
    for length in ["1000", "200000", "0"] {
        let (status, head, body) = get(&format!("{length}-{length}.len")).await;
        assert_eq!(status, 200, "{head}");
        assert_eq!(header(&head, "content-length"), Some(length), "{head}");
        assert_eq!(body.len().to_string(), length);
    }
    assert_eq!(count(&relay, "protocol_errors_total").await, 0);

    // Short of it though the hub ended normally, past it, or cut off by the
    // hub: never an answer that reads as whole. Past it, the frame that
    // crosses is not passed on even in the part that would fit.
    let mut errors = 0;
    for (name, declared, most, breaks) in [
        ("200000-100000.len", 200_000, 100_000, true),
        ("1000-0.len", 1000, 0, true),
        ("100000-1000000.len", 100_000, 99_999, true),
        ("aborted.bin", 1000, 400, false),
    ] {
        let raw = raw_http(relay.addr(), "GET", &link(&identity, &format!("/{name}")), &[]).await;
        if !raw.is_empty() {
            let (status, head, body) = split(&raw);
            assert_eq!(status, 200, "{name}: {head}");
            let length = declared.to_string();
            assert_eq!(header(&head, "content-length"), Some(length.as_str()), "{name}");
            assert!(body.len() <= most, "{name}: {} bytes", body.len());
        }
        errors += u64::from(breaks);
        assert_eq!(count(&relay, "protocol_errors_total").await, errors, "{name}");
    }

    // HEAD declares a length and carries nothing.
    let path = link(&identity, "/1000-0.len");
    let (status, head, body) = http(relay.addr(), "HEAD", &path, &[]).await;
    assert_eq!((status, body.len()), (200, 0));
    assert_eq!(header(&head, "content-length"), Some("1000"), "{head}");
    assert_eq!(count(&relay, "protocol_errors_total").await, errors);

    eventually("their slots are free", || relay.relay().cards_open() == 0).await;
    eventually("nothing held", || relay.relay().card_buffered_bytes() == 0).await;
    assert_eq!(relay.relay().hubs_online(), 1, "the hub's connection is untouched");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_get_answered_without_a_body_claims_no_length() {
    let relay = relay(download_config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let (_seen, _hub) = hub(&relay, &identity, false, true).await;
    for status in [204u16, 205, 304] {
        let path = link(&identity, &format!("/s{status}.bin"));
        let (got, head, body) = http(relay.addr(), "GET", &path, &[]).await;
        assert_eq!((got, body.len()), (status, 0), "{head}");
        // hyper may add its own `content-length: 0` to a 205: never the hub's.
        assert_ne!(header(&head, "content-length"), Some("123"), "{head}");
        if status != 205 {
            assert_eq!(header(&head, "content-length"), None, "{head}");
        }
        assert_eq!(header(&head, "etag"), Some("\"v3\""), "{head}");
        assert_download_headers(&head);
    }
    eventually("slots given back", || relay.relay().cards_open() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn head_answers_the_head_alone() {
    let relay = relay(download_config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = hub(&relay, &identity, false, true).await;
    let (status, head, body) = http(relay.addr(), "HEAD", &link(&identity, "/image.svg"), &[]).await;
    assert_eq!((status, body.len()), (200, 0), "{head}");
    assert_eq!(header(&head, "content-length"), Some("6"));
    assert_download_headers(&head);
    assert_eq!(seen.requests.load(Ordering::SeqCst), 1);
    eventually("its slot is free", || relay.relay().cards_open() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_caller_that_goes_away_frees_everything() {
    let relay = relay(download_config()).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = hub(&relay, &identity, false, true).await;
    let mut stream = send(relay.addr(), "GET", &link(&identity, "/trickle.bin"), &[]).await;
    let mut buf = [0u8; 1024];
    let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
    eventually("streaming", || seen.sent.load(Ordering::SeqCst) >= 3).await;
    drop(stream);
    eventually("the hub was told", || seen.cut.load(Ordering::SeqCst) == 1).await;
    eventually("its slot is free", || relay.relay().cards_open() == 0).await;
    eventually("nothing held", || relay.relay().card_buffered_bytes() == 0).await;
    assert_eq!(
        relay.relay().buffered_bytes(),
        0,
        "the tunnels' share was never touched"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_download_outlives_a_cards_lifetime_and_ends_at_its_own() {
    let mut config = download_config();
    config.card_lifetime = Duration::from_millis(300);
    config.download_lifetime = Duration::from_millis(1500);
    let relay = relay(config).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = hub(&relay, &identity, false, true).await;
    let started = std::time::Instant::now();
    let (status, head, raw) = http(relay.addr(), "GET", &link(&identity, "/trickle.bin"), &[]).await;
    let took = started.elapsed();
    assert_eq!(status, 200, "{head}");
    assert!(
        took >= Duration::from_millis(1200),
        "lived past a card's lifetime: {took:?}"
    );
    assert!(took < Duration::from_secs(10), "cut off at its own: {took:?}");
    assert!(dechunk(&raw).is_none(), "never reads as whole");
    eventually("the hub was told", || seen.cut.load(Ordering::SeqCst) == 1).await;
    eventually("its slot is free", || relay.relay().cards_open() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn downloads_are_rate_limited_with_cards_before_the_hub_id_is_read() {
    let mut config = download_config();
    config.rate_card = Rate::new(1, 2);
    let relay = relay(config).await;
    assert_eq!(http(relay.addr(), "GET", "/d/garbage/x", &[]).await.0, 404);
    assert_eq!(http(relay.addr(), "GET", "/c/garbage/x", &[]).await.0, 404);
    let (status, head, _) = http(relay.addr(), "GET", "/d/garbage/x", &[]).await;
    assert_eq!(status, 429);
    assert_eq!(header(&head, "retry-after"), Some("60"));
    assert_download_headers(&head);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_downloads_never_crowd_out_the_hubs_other_cards() {
    // Three callers that read nothing each hold a full download window at
    // the relay; sharing the hub's card share they never cut
    // each other off (4029), and a card on the same hub is still served.
    let mut config = download_config();
    config.card_drain_timeout = Duration::from_secs(120);
    let relay = relay(config).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = hub(&relay, &identity, true, true).await;
    let mut slow = Vec::new();
    for _ in 0..3 {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        // A small receive buffer: the relay's side fills sooner.
        socket.set_recv_buffer_size(4096).unwrap();
        let mut stream = socket.connect(relay.addr()).await.unwrap();
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            link(&identity, "/huge.bin"),
            relay.addr()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        slow.push(stream);
    }
    let share = download_config().card_buffer_per_hub;
    // 512, 384 and 288 KiB of the default 2 MiB.
    let windows = share / 4 + share * 3 / 16 + share * 9 / 64;
    // Each caller's socket buffers fill, then its window waits at the relay.
    let mut held = 0;
    for _ in 0..600 {
        held = relay.relay().card_buffered_bytes();
        if held >= windows * 3 / 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(held >= windows * 3 / 4, "three windows held: {held}");
    assert!(held <= share, "within the hub's card share: {held}");
    assert_eq!(relay.relay().cards_open(), 3);
    assert_eq!(seen.cut.load(Ordering::SeqCst), 0, "no download cut off another");
    // The hub's other cards still go through.
    let (status, head, raw) = http(relay.addr(), "GET", &card(&identity), &[]).await;
    assert_eq!((status, dechunk(&raw).as_deref()), (200, Some(&b"card"[..])), "{head}");
    assert_eq!(seen.cut.load(Ordering::SeqCst), 0);
    drop(slow);
    eventually("the hub was told", || seen.cut.load(Ordering::SeqCst) == 3).await;
    eventually("slots given back", || relay.relay().cards_open() == 0).await;
    eventually("nothing held", || relay.relay().card_buffered_bytes() == 0).await;
    assert_eq!(
        relay.relay().buffered_bytes(),
        0,
        "the tunnels' share was never touched"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn eight_slow_downloads_and_a_fast_one_all_arrive_whole() {
    // Eight callers that read nothing at first, their windows full at the
    // relay, then a fast one while they read on: 1,907 KiB of windows in the
    // default 2 MiB share. At a quarter of it apiece five would not fit.
    const LENGTH: u64 = 12 * MIB;
    let mut config = download_config();
    config.card_drain_timeout = Duration::from_secs(120);
    let relay = relay(config).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = hub(&relay, &identity, true, true).await;
    let mut slow = Vec::new();
    for _ in 0..8 {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        let mut stream = socket.connect(relay.addr()).await.unwrap();
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            link(&identity, &format!("/{LENGTH}-{LENGTH}.len")),
            relay.addr()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        slow.push(stream);
    }
    let share = download_config().card_buffer_per_hub;
    let mut held = 0;
    for _ in 0..600 {
        held = relay.relay().card_buffered_bytes();
        if held >= share * 3 / 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(held >= share * 3 / 4, "their windows are full: {held}");
    assert!(held <= share, "within it: {held}");
    assert_eq!(seen.cut.load(Ordering::SeqCst), 0, "none cut off another");
    let readers: Vec<_> = slow
        .into_iter()
        .map(|mut stream| {
            tokio::spawn(async move {
                let mut raw = Vec::new();
                tokio::time::timeout(Duration::from_secs(120), stream.read_to_end(&mut raw))
                    .await
                    .unwrap()
                    .unwrap();
                raw
            })
        })
        .collect();
    let fast = link(&identity, &format!("/{LENGTH}-{LENGTH}.len"));
    let (status, head, body) = http(relay.addr(), "GET", &fast, &[]).await;
    assert_eq!((status, body.len() as u64), (200, LENGTH), "{head}");
    for reader in readers {
        let raw = reader.await.unwrap();
        let (status, head, body) = split(&raw);
        assert_eq!((status, body.len() as u64), (200, LENGTH), "{head}");
    }
    assert_eq!(seen.cut.load(Ordering::SeqCst), 0);
    eventually("slots given back", || relay.relay().cards_open() == 0).await;
    eventually("nothing held", || relay.relay().card_buffered_bytes() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_caller_is_never_taken_for_an_idle_hub() {
    // The hub is out of credit while its caller reads nothing: the caller's
    // (drain) clock runs then, never the hub's (idle) one.
    let mut config = download_config();
    config.card_idle_timeout = Duration::from_millis(400);
    config.card_drain_timeout = Duration::from_secs(60);
    let relay = relay(config).await;
    let identity = Arc::new(HubIdentity::generate());
    let (seen, _hub) = hub(&relay, &identity, false, true).await;
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    let mut stream = socket.connect(relay.addr()).await.unwrap();
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        link(&identity, "/huge.bin"),
        relay.addr()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let window = download_config().card_buffer_per_hub / 4;
    eventually("the hub is out of credit", || {
        relay.relay().card_buffered_bytes() >= window * 3 / 4
    })
    .await;
    // Several idle timeouts with nothing from the hub.
    tokio::time::sleep(Duration::from_millis(2000)).await;
    assert_eq!(seen.cut.load(Ordering::SeqCst), 0);
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(120), stream.read_to_end(&mut raw))
        .await
        .unwrap()
        .unwrap();
    let (status, head, body) = split(&raw);
    assert_eq!(status, 200, "{head}");
    assert_eq!(body.len() as u64, HUGE, "whole");
    assert_eq!(seen.cut.load(Ordering::SeqCst), 0);
    eventually("nothing held", || relay.relay().card_buffered_bytes() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn downloads_count_against_the_hubs_card_cap() {
    let mut config = download_config();
    config.max_cards_per_hub = 1;
    let relay = relay(config).await;
    let identity = Arc::new(HubIdentity::generate());
    let (_seen, _hub) = hub(&relay, &identity, true, true).await;
    let mut held = send(relay.addr(), "GET", &link(&identity, "/trickle.bin"), &[]).await;
    let mut buf = [0u8; 256];
    let _ = tokio::time::timeout(Duration::from_secs(10), held.read(&mut buf))
        .await
        .unwrap();
    eventually("one open", || relay.relay().cards_open() == 1).await;
    let (status, head, body) = http(relay.addr(), "GET", &link(&identity, "/app.zip"), &[]).await;
    assert_eq!(status, 503, "{head}");
    assert!(String::from_utf8_lossy(&body).contains("busy"));
    assert_eq!(header(&head, "retry-after"), Some("5"));
    let (status, _, _) = http(relay.addr(), "GET", &card(&identity), &[]).await;
    assert_eq!(status, 503, "cards share the cap");
    drop(held);
    eventually("slot given back", || relay.relay().cards_open() == 0).await;
}
