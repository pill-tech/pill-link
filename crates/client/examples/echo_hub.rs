//! A hub that answers every message with `echo:` and the message.
//!
//! ```sh
//! cargo run -p pill-link-client --example echo_hub -- http://127.0.0.1:8080
//! ```
//!
//! Prints `hub_key=<key>` and `link=<pairing link>` once connected, then
//! serves until interrupted. Used by `scripts/interop.sh` to test the
//! TypeScript client against a real relay.
//!
//! It also answers cards (`/c/<hub_id>/<token>`): `POST …/unlock` with the
//! body `password=open` is `200` and `x-pill-card-auth: ok`, any other
//! password `401` and `fail`; anything else is a short page echoing the
//! request (path, query, `range`). Requests for its MCP server
//! (`/mcp/<hub_id>`) are answered with their own body.

use std::sync::Arc;

use pill_link_client::{
    CardRequest, CardResponseHead, HubConnection, HubIdentity, HubOptions, PairingLink, SecureStream, serve_with_cards,
};

async fn echo(mut stream: SecureStream) {
    while let Ok(Some(message)) = stream.recv().await {
        let mut answer = b"echo:".to_vec();
        answer.extend_from_slice(&message);
        if stream.send(&answer).await.is_err() {
            return;
        }
    }
}

fn head(pairs: &[(&str, &str)]) -> CardResponseHead {
    CardResponseHead {
        headers: pairs.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned())).collect(),
    }
}

async fn card(request: CardRequest) {
    let CardRequest {
        head: asked,
        body,
        reply,
    } = request;
    if asked.is_mcp() {
        let _ = reply
            .respond(200, &head(&[("content-type", "application/json")]), &body)
            .await;
        return;
    }
    let html = "text/html; charset=utf-8";
    let _ = if asked.method == "POST" && asked.path == "/unlock" {
        if body.as_ref() == b"password=open" {
            reply
                .respond(
                    200,
                    &head(&[("content-type", html), ("x-pill-card-auth", "ok")]),
                    b"unlocked",
                )
                .await
        } else {
            reply
                .respond(
                    401,
                    &head(&[("content-type", html), ("x-pill-card-auth", "fail")]),
                    b"wrong password",
                )
                .await
        }
    } else {
        let range = asked
            .headers
            .iter()
            .find(|(n, _)| n == "range")
            .map_or("", |(_, v)| v.as_str());
        let page = format!(
            "card path={} query={} range={range} origin={}",
            asked.path, asked.query, asked.origin
        );
        reply
            .respond(200, &head(&[("content-type", html)]), page.as_bytes())
            .await
    };
}

#[tokio::main]
async fn main() {
    let relay = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "http://127.0.0.1:8080".into());
    let identity = Arc::new(HubIdentity::generate());
    // Prove the relay takes us before saying the key.
    HubConnection::connect(&relay, identity.clone())
        .await
        .expect("relay reachable")
        .close()
        .await;
    println!("hub_key={}", identity.hub_key());
    println!("link={}", PairingLink::new(&relay, identity.hub_key(), None).to_url());
    let (_stop, stopped) = tokio::sync::watch::channel(false);
    let options = HubOptions {
        cards: true,
        mcp: true,
        ..HubOptions::default()
    };
    let end = serve_with_cards(&relay, identity, options, stopped, echo, card).await;
    eprintln!("echo hub stopped: {end:?}");
}
