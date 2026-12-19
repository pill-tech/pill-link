//! `GET /secret/{hub_id}`: the relay's half of a zero-knowledge
//! secret-intake link (`<relay>/secret/<hub_id>#k=<hub_key>&t=<token>`),
//! in parity with the Cloudflare Worker (cf/test/secret.test.ts). The
//! fragment never reaches the relay; a 303 with no fragment of its own lets
//! the browser carry it to the form. `PILL_LINK_SECRETS_URL` first, then
//! `PILL_LINK_APP_URL/secret`, then a script-free page. Limited per
//! address before the id is read; no-store, no-referrer, a strict CSP; and
//! never claimed by the mobile apps.

mod common;

use common::*;
use pill_link_client::HubIdentity;
use pill_link_server::Rate;

const CSP: &str =
    "content-security-policy: default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

fn assert_secret_headers(head: &str) {
    assert!(head.contains("cache-control: no-store"), "{head}");
    assert!(head.contains("referrer-policy: no-referrer"), "{head}");
    assert!(head.contains(CSP), "{head}");
    assert!(head.contains("x-robots-tag: noindex, nofollow"), "{head}");
    assert!(head.contains("x-content-type-options: nosniff"), "{head}");
    assert!(head.contains("x-frame-options: deny"), "{head}");
    // One of each: the route's own headers are not doubled by the
    // relay-wide ones.
    assert_eq!(head.matches("referrer-policy:").count(), 1, "{head}");
    assert_eq!(head.matches("content-security-policy:").count(), 1, "{head}");
}

fn location(head: &str) -> &str {
    head.lines()
        .find_map(|line| line.strip_prefix("location: "))
        .unwrap_or("")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secret_links_303_to_the_app_without_a_fragment() {
    let identity = HubIdentity::generate();
    let hub = identity.hub_id();
    let mut config = config();
    config.app_url = Some("https://app.pill.link".into());
    config.public_url = Some("https://pill.link".into());
    let relay = relay(config).await;

    let (status, head, body) = get(relay.addr(), &format!("/secret/{hub}"), &[]).await;
    assert_eq!(status, 303);
    // The test client lower-cases the head.
    let to = location(&head);
    assert_eq!(
        to,
        format!("https://app.pill.link/secret?relay=https%3a%2f%2fpill.link&hub={hub}")
    );
    assert!(
        !to.contains('#'),
        "a Location fragment would replace the link's #k=…&t=…"
    );
    assert!(body.is_empty());
    assert_secret_headers(&head);
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secret_links_prefer_the_secrets_url() {
    let identity = HubIdentity::generate();
    let hub = identity.hub_id();
    let mut config = config();
    config.app_url = Some("https://app.pill.link".into());
    config.secrets_url = Some("https://secrets.pill.link".into());
    config.public_url = Some("https://pill.link".into());
    let relay = relay(config).await;

    let (status, head, _) = get(relay.addr(), &format!("/secret/{hub}"), &[]).await;
    assert_eq!(status, 303);
    assert_eq!(
        location(&head),
        format!("https://secrets.pill.link/{hub}?relay=https%3a%2f%2fpill.link")
    );
    assert_secret_headers(&head);

    // /pair is untouched by it: still the app's root.
    let (status, head, _) = get(relay.addr(), &format!("/pair/{hub}"), &[]).await;
    assert_eq!(status, 303);
    assert_eq!(
        location(&head),
        format!("https://app.pill.link?relay=https%3a%2f%2fpill.link&hub={hub}")
    );
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_hub_id_is_400_with_no_redirect() {
    let mut config = config();
    config.app_url = Some("https://app.pill.link".into());
    let relay = relay(config).await;
    for id in [
        "NOPE",
        "x",
        &"A".repeat(32),
        &"a".repeat(31),
        &"a".repeat(33),
        "%3Cscript%3E",
    ] {
        let (status, head, body) = get(relay.addr(), &format!("/secret/{id}"), &[]).await;
        assert_eq!(status, 400, "{id}");
        assert_eq!(body, "bad hub id");
        assert_eq!(location(&head), "");
        assert_secret_headers(&head);
    }
    // A deeper path is no secret link.
    let hub = HubIdentity::generate().hub_id();
    assert_eq!(get(relay.addr(), &format!("/secret/{hub}/x"), &[]).await.0, 404);
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secret_links_are_rate_limited_per_address_before_the_id_is_read() {
    let mut config = config();
    config.app_url = Some("https://app.pill.link".into());
    config.rate_secret = Rate::new(1, 2);
    let relay = relay(config).await;
    let hub = HubIdentity::generate().hub_id();
    let path = format!("/secret/{hub}");
    assert_eq!(get(relay.addr(), &path, &[]).await.0, 303);
    assert_eq!(get(relay.addr(), "/secret/NOPE", &[]).await.0, 400);
    for path in [path.as_str(), "/secret/NOPE"] {
        let (status, head, body) = get(relay.addr(), path, &[]).await;
        assert_eq!(status, 429, "{path}");
        assert_eq!(body, "too many requests");
        assert_eq!(location(&head), "");
        assert_secret_headers(&head);
    }
    // Its own allowance: status lookups and pairing links still answer.
    assert_eq!(get(relay.addr(), &format!("/v1/hub/{hub}/status"), &[]).await.0, 200);
    assert_eq!(get(relay.addr(), &format!("/pair/{hub}"), &[]).await.0, 303);
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_path_that_is_not_utf8_is_this_routes_400_and_spends_a_token() {
    // `%FF` decodes to a byte that is no UTF-8: the path extractor rejects
    // it, yet the route still limits first and answers with its own 400
    // and headers, not axum's bare rejection.
    let mut config = config();
    config.app_url = Some("https://app.pill.link".into());
    config.rate_secret = Rate::new(1, 2);
    let relay = relay(config).await;
    for _ in 0..2 {
        let (status, head, body) = get(relay.addr(), "/secret/%FF", &[]).await;
        assert_eq!(status, 400, "{head}");
        assert_eq!(body, "bad hub id");
        assert_eq!(location(&head), "");
        assert_secret_headers(&head);
    }
    // Both tokens are gone: a good id is now refused too.
    let hub = HubIdentity::generate().hub_id();
    let (status, head, body) = get(relay.addr(), &format!("/secret/{hub}"), &[]).await;
    assert_eq!(status, 429);
    assert_eq!(body, "too many requests");
    assert_secret_headers(&head);
    let (status, head, _) = get(relay.addr(), "/secret/%FF", &[]).await;
    assert_eq!(status, 429);
    assert_secret_headers(&head);
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_an_app_url_a_script_free_page() {
    let mut config = config();
    config.public_url = Some("https://relay.example.com".into());
    let relay = relay(config).await;
    let hub = HubIdentity::generate().hub_id();
    let (status, head, body) = get(relay.addr(), &format!("/secret/{hub}"), &[]).await;
    assert_eq!(status, 200);
    assert!(head.contains("content-type: text/html; charset=utf-8"), "{head}");
    assert_eq!(location(&head), "");
    assert_secret_headers(&head);
    assert!(body.contains(hub.as_str()));
    assert!(body.contains("<code>https://relay.example.com</code>"));
    let lower = body.to_ascii_lowercase();
    for banned in [
        "<script",
        "<style",
        "<form",
        "<input",
        "<iframe",
        "<link",
        "<img",
        "javascript:",
        "style=",
    ] {
        assert!(!lower.contains(banned), "page holds {banned}");
    }
    assert!(
        !lower.split_whitespace().any(|w| w.starts_with("on") && w.contains('=')),
        "no inline event handler"
    );
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secret_links_are_never_claimed_by_the_mobile_apps() {
    // This relay serves no association file at all, so nothing can claim
    // /secret/* (the Worker's claim /pair/* only: cf/test/secret.test.ts).
    let mut config = config();
    config.app_url = Some("https://app.pill.link".into());
    let relay = relay(config).await;
    for path in [
        "/.well-known/apple-app-site-association",
        "/.well-known/assetlinks.json",
    ] {
        let (status, _, body) = get(relay.addr(), path, &[]).await;
        assert_eq!(status, 404, "{path}");
        assert!(!body.contains("secret"));
    }
    relay.shutdown().await.unwrap();
}
