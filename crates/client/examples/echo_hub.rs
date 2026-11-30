//! A hub that answers every message with `echo:` and the message.
//!
//! ```sh
//! cargo run -p pill-link-client --example echo_hub -- http://127.0.0.1:8080
//! ```
//!
//! Prints `hub_key=<key>` and `link=<pairing link>` once connected, then
//! serves until interrupted. Used by `scripts/interop.sh` to test the
//! TypeScript client against a real relay.

use std::sync::Arc;

use pill_link_client::{HubConnection, HubIdentity, HubOptions, PairingLink, SecureStream, serve};

async fn echo(mut stream: SecureStream) {
    while let Ok(Some(message)) = stream.recv().await {
        let mut answer = b"echo:".to_vec();
        answer.extend_from_slice(&message);
        if stream.send(&answer).await.is_err() {
            return;
        }
    }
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
    let end = serve(&relay, identity, HubOptions::default(), stopped, echo).await;
    eprintln!("echo hub stopped: {end:?}");
}
