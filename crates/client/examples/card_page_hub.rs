//! A hub whose cards are a real page, for browser checks of the card CSP
//! (`scripts/card-csp-browser.sh`).
//!
//! ```sh
//! cargo run -p pill-link-client --example card_page_hub -- http://127.0.0.1:8080
//! ```
//!
//! Prints `hub_key=<key>` and `hub_id=<id>` once connected. Every card
//! (`/c/<hub_id>/<token>/`) is a page with an inline script, external
//! scripts, stylesheets and images under `assets/` (relative, and absolute
//! on the origin the relay says it serves the card at), and a
//! `window.__run()` that `POST`s to the card's `/action` the way a card's
//! `window.pillCard.action(…)` does. Its forms (`#unlock`, `#own`, `#other`,
//! `#away`) go to the card's `/unlock` (answered as Pill's hub answers a right
//! password: a 303 to the card's full URL), to the page's own URL, to another
//! card and to another site. `GET …/assets/stats.json` says how many actions
//! reached the hub, per token, and unlocks, per `unlock:<token>`.
//!
//! Its MCP authorization page (`/mcp/<hub_id>/oauth/authorize?cb=<url>`,
//! `scripts/mcp-authorize-browser.mjs`) has a form that leads, through a page
//! that refreshes itself, back to the client at `cb`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use pill_link_client::{
    CardRequest, CardResponseHead, HubConnection, HubIdentity, HubOptions, SecureStream, serve_with_cards,
};

/// Another card's token on the same hub: the page tries to `POST` there,
/// which its CSP must refuse.
const OTHER_TOKEN: &str = "AnotherCardsTokenNotThisOne";

async fn echo(mut stream: SecureStream) {
    while let Ok(Some(message)) = stream.recv().await {
        if stream.send(&message).await.is_err() {
            return;
        }
    }
}

fn head(content_type: &str) -> CardResponseHead {
    CardResponseHead {
        headers: vec![
            ("content-type".to_owned(), content_type.to_owned()),
            ("cache-control".to_owned(), "no-store".to_owned()),
        ],
    }
}

/// The card page. `abs` is the card's absolute base on the origin the relay
/// serves it at; `other` another card's action on the same origin.
fn page(abs: &str, other: &str) -> String {
    let other_unlock = other.replace("/action", "/unlock");
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><title>card csp</title>
<script>
window.__v = [];
document.addEventListener("securitypolicyviolation", (e) => window.__v.push({{ directive: e.effectiveDirective || e.violatedDirective, uri: e.blockedURI }}));
window.__inline = true;
</script>
<link rel="stylesheet" href="assets/card.css?t=cap">
<link rel="stylesheet" href="{abs}/assets/abs.css?t=cap">
<script src="assets/card.js?t=cap"></script>
<script src="{abs}/assets/abs.js?t=cap"></script>
</head><body>
<form id="unlock" method="post" action="{abs}/unlock"><input name="password" value="open"></form>
<form id="own"><input name="q" value="1"></form>
<form id="other" method="post" action="{other_unlock}"><input name="password" value="stolen"></form>
<form id="away" method="post" action="http://127.0.0.1:9/away"><input name="password" value="stolen"></form>
<img id="rel" alt="" src="assets/dot.svg?t=cap"><img id="abs" alt="" src="{abs}/assets/dot.svg?t=abs">
<script>
window.__run = async () => {{
  const post = (url) =>
    fetch(url, {{ mode: "no-cors", method: "POST", headers: {{ "Content-Type": "text/plain;charset=UTF-8" }}, body: '{{"ok":true}}' }})
      .then(() => "ok", (e) => "blocked: " + e);
  const read = (url) => fetch(url).then((r) => r.text()).then((t) => (t === "ok" ? "ok" : "wrong body: " + t), (e) => "blocked: " + e);
  const img = (id) => {{ const el = document.getElementById(id); return el.complete && el.naturalWidth > 0; }};
  const css = (el, name) => getComputedStyle(el).getPropertyValue(name).trim();
  return {{
    origin: String(window.origin),
    inline: window.__inline === true,
    relJs: window.__relJs === true,
    absJs: window.__absJs === true,
    relCss: css(document.body, "--rel-css") === "1",
    absCss: css(document.documentElement, "--abs-css") === "1",
    relImg: img("rel"),
    absImg: img("abs"),
    action: await post("{abs}/action"),
    actionQuery: await post("{abs}/action?t=cap"),
    relAction: await post("action?t=rel"),
    otherCard: await post("{other}"),
    dataFetch: await read("data:text/plain,ok"),
    blobFetch: await read(URL.createObjectURL(new Blob(["ok"], {{ type: "text/plain" }}))),
    violations: window.__v,
  }};
}};
</script></body></html>"#
    )
}

const DOT: &str =
    r##"<svg xmlns="http://www.w3.org/2000/svg" width="4" height="4"><rect width="4" height="4" fill="#0a0"/></svg>"##;

/// The authorization page, by its query: `cb=…`, then `wait&cb=…` (after its
/// form is posted), then `done&cb=…`.
async fn authorize(request: CardRequest, hub_id: &str) {
    let CardRequest { head: asked, reply, .. } = request;
    let own = format!("{}/mcp/{hub_id}/oauth/authorize", asked.origin);
    let sibling = own.replace("/authorize", "/token");
    let (step, callback) = asked.query.split_once("cb=").unwrap_or(("", ""));
    let to = |status: u16, url: String| {
        let mut head = head("text/plain");
        head.headers.push(("location".to_owned(), url));
        (status, head, String::new())
    };
    let html = |body: String| {
        (
            200,
            head("text/html"),
            format!("<!doctype html><title>authorize</title>{body}"),
        )
    };
    let (status, head, body) = match (asked.method.as_str(), step) {
        ("POST", _) => to(303, format!("{own}?wait&cb={callback}")),
        (_, "wait&") => html(format!(
            r#"<meta http-equiv="refresh" content="1;url={own}?done&cb={callback}"><p>Waiting"#
        )),
        (_, "done&") => to(302, format!("{callback}?code=1")),
        _ => html(format!(
            r#"<style>h1 {{ color: rgb(1, 2, 3) }}</style><script>document.title = "script ran"</script><h1>Approve</h1>
<form id="approve" method="post" action="{own}?cb={callback}"><button>Approve</button></form>
<form id="away" method="post" action="{callback}"><button>Away</button></form>
<form id="sibling" method="post" action="{sibling}"><button>Sibling</button></form>"#
        )),
    };
    let _ = reply.respond(status, &head, body.as_bytes()).await;
}

async fn card(request: CardRequest, hub_id: Arc<String>, actions: Arc<Mutex<BTreeMap<String, u32>>>) {
    if request.head.is_mcp() {
        return authorize(request, &hub_id).await;
    }
    let CardRequest { head: asked, reply, .. } = request;
    let abs = format!("{}/c/{hub_id}/{}", asked.origin, asked.token);
    let other = format!("{}/c/{hub_id}/{OTHER_TOKEN}/action", asked.origin);
    let mut location = None;
    let (status, content_type, body): (u16, &str, Vec<u8>) = match (asked.method.as_str(), asked.path.as_str()) {
        ("POST", "/action") => {
            let mut actions = actions.lock().unwrap();
            *actions.entry(asked.token.clone()).or_default() += 1;
            println!("action token={} query={}", asked.token, asked.query);
            (200, "text/plain; charset=utf-8", b"ok".to_vec())
        }
        ("POST", "/unlock") => {
            let mut actions = actions.lock().unwrap();
            *actions.entry(format!("unlock:{}", asked.token)).or_default() += 1;
            location = Some(format!("{abs}/?unlocked=1"));
            (303, "text/plain; charset=utf-8", Vec::new())
        }
        (_, "/assets/stats.json") => {
            let json = serde_json::to_vec(&*actions.lock().unwrap()).unwrap_or_default();
            (200, "application/json", json)
        }
        (_, "/assets/card.js") => (200, "text/javascript", b"window.__relJs = true;".to_vec()),
        (_, "/assets/abs.js") => (200, "text/javascript", b"window.__absJs = true;".to_vec()),
        (_, "/assets/card.css") => (200, "text/css", b"body { --rel-css: 1; }".to_vec()),
        (_, "/assets/abs.css") => (200, "text/css", b"html { --abs-css: 1; }".to_vec()),
        (_, "/assets/dot.svg") => (200, "image/svg+xml", DOT.as_bytes().to_vec()),
        (_, "/") => (200, "text/html; charset=utf-8", page(&abs, &other).into_bytes()),
        _ => (404, "text/plain; charset=utf-8", b"not found".to_vec()),
    };
    let mut head = head(content_type);
    head.headers.extend(location.map(|to| ("location".to_owned(), to)));
    let _ = reply.respond(status, &head, &body).await;
}

#[tokio::main]
async fn main() {
    let relay = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "http://127.0.0.1:8080".into());
    let identity = Arc::new(HubIdentity::generate());
    HubConnection::connect(&relay, identity.clone())
        .await
        .expect("relay reachable")
        .close()
        .await;
    let hub_id = Arc::new(identity.hub_id().to_string());
    println!("hub_key={}", identity.hub_key());
    println!("hub_id={hub_id}");
    let actions = Arc::new(Mutex::new(BTreeMap::new()));
    let (_stop, stopped) = tokio::sync::watch::channel(false);
    let options = HubOptions {
        cards: true,
        mcp: true,
        ..HubOptions::default()
    };
    let end = serve_with_cards(&relay, identity, options, stopped, echo, move |request| {
        card(request, hub_id.clone(), actions.clone())
    })
    .await;
    eprintln!("card page hub stopped: {end:?}");
}
