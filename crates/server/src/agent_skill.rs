//! `/agent/SKILL.md` and `/agent/pill-agent.mjs`: the skill an external
//! agent with a shell of its own fetches to pair with a hub. Static files,
//! the same for everyone, bundled from `crates/server/agent-skill/`
//! (`scripts/sync-agent-skill.mjs`, which writes the Cloudflare relay's copy
//! too).

use axum::http::{HeaderName, header};
use axum::response::IntoResponse;

const SKILL: &str = include_str!("../agent-skill/SKILL.md");
const CLIENT: &str = include_str!("../agent-skill/pill-agent.mjs");

fn file(content_type: &'static str, body: &'static str) -> impl IntoResponse {
    let headers: [(HeaderName, &str); 3] = [
        (header::CONTENT_TYPE, content_type),
        (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
        (header::CACHE_CONTROL, "public, max-age=300"),
    ];
    (headers, body)
}

pub(crate) async fn skill() -> impl IntoResponse {
    file("text/markdown; charset=utf-8", SKILL)
}

pub(crate) async fn client() -> impl IntoResponse {
    file("text/javascript; charset=utf-8", CLIENT)
}
