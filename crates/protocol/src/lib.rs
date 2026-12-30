//! Wire types for the pill.link relay.
//!
//! The relay connects a self-hosted `pill-hub` with the screens and nodes
//! paired to it, without being able to read or change what they say. This
//! crate holds what both sides of the relay agree on:
//!
//! - [`ids`]: a hub is named by its Ed25519 public key ([`HubKey`]); the
//!   relay routes by a short digest of it ([`HubId`]).
//! - [`auth`]: the challenge-response a hub answers to prove it holds the
//!   private half of its key.
//! - [`control`]: the JSON text messages on the hub's connection
//!   (challenge, auth, welcome, bye).
//! - [`frame`]: the binary frames that multiplex device streams over the
//!   hub's one connection.
//! - [`close`]: close codes shared by the relay, hubs and devices.
//! - [`card`]: a card's plain HTTP request and answer, which a hub that
//!   opted in answers through its connection (`/c/{hub_id}/{token}`).
//! - [`download`]: a one-shot file link (`/d/{hub_id}/{token}[/{filename}]`),
//!   streamed from a hub that opted in over a card stream, always as an
//!   attachment nothing can run.
//! - [`origin`]: a relay's canonical origin, which a hub's proof is bound to.
//! - [`push`]: a hub's signed request to wake a device through APNs or FCM
//!   (`POST /v1/push/send`), carrying only an end-to-end encrypted envelope.
//! - [`upgrade`]: a device's hello carried in its tunnel's WebSocket upgrade.
//!
//! The end-to-end encryption that keeps the relay blind lives in
//! `pill-link-crypto`; the relay only ever moves the opaque bytes it makes.
//! The full specification is `docs/protocol.md` (and `docs/push-protocol.md`
//! for pushes).

pub mod auth;
pub mod card;
pub mod close;
pub mod control;
pub mod download;
pub mod frame;
pub mod ids;
pub mod mcp;
pub mod origin;
pub mod push;
pub mod upgrade;

pub use auth::{AuthError, AuthPolicy, Challenge, HubAuth};
pub use control::{HubMessage, Limits, RelayMessage, WelcomeExtras};
pub use frame::{Frame, FrameError};
pub use ids::{HubId, HubKey, IdError};
pub use origin::{OriginError, canonical_origin, parse_origin};
pub use push::{
    PushEnvironment, PushError, PushParams, PushPriority, PushProvider, PushSendRequest, PushSendResponse, VerifiedPush,
};

/// The protocol version this crate speaks, in `v` fields.
pub const PROTOCOL_VERSION: u8 = 1;

/// The legacy path a hub opens its rendezvous WebSocket on, without its
/// id. Self-hosted relays still take it so older hubs keep working; a relay
/// that routes by hub id before it reads anything (the Cloudflare Durable
/// Objects relay) needs [`hub_connect_path`].
pub const HUB_CONNECT_PATH: &str = "/v1/hub/connect";

/// The prefix of the path a hub opens its rendezvous WebSocket on, followed
/// by its hub id.
pub const HUB_CONNECT_PATH_PREFIX: &str = "/v1/hub/connect/";

/// The prefix of the path a device opens its tunnel on, followed by the hub id.
pub const TUNNEL_PATH_PREFIX: &str = "/v1/tunnel/";

/// The largest opaque payload the relay forwards in one frame, by default:
/// one sealed fragment, which keeps per-connection buffers small.
pub const DEFAULT_MAX_FRAME: u32 = MIN_MAX_FRAME;

/// The smallest `max_frame` a relay may announce: one sealed fragment of
/// `pill-link-crypto` (16 KiB of plaintext plus its overhead) must fit.
pub const MIN_MAX_FRAME: u32 = 17 * 1024;

/// The credit either side may have in flight on one stream before the
/// other grants more, by default. Credit counts each `Data` frame's payload
/// and a flat overhead ([`frame::data_cost`]), so a window must be at least
/// `max_frame + frame::FRAME_OVERHEAD`.
pub const DEFAULT_WINDOW: u32 = 64 * 1024;

/// The path a device opens its tunnel to `hub_id` on.
pub fn tunnel_path(hub_id: &HubId) -> String {
    format!("{TUNNEL_PATH_PREFIX}{hub_id}")
}

/// The path the hub `hub_id` opens its rendezvous WebSocket on:
/// `/v1/hub/connect/{hub_id}`. The id in the path only routes the
/// connection; the hub still proves its key, and a relay refuses a proof
/// for a key whose id is not the one in the path (4001).
pub fn hub_connect_path(hub_id: &HubId) -> String {
    format!("{HUB_CONNECT_PATH_PREFIX}{hub_id}")
}

/// Milliseconds since the Unix epoch, by this machine's clock.
pub fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_carry_the_hub_id() {
        let id = HubId::parse(&"a".repeat(32)).unwrap();
        assert_eq!(hub_connect_path(&id), format!("/v1/hub/connect/{}", "a".repeat(32)));
        assert!(hub_connect_path(&id).starts_with(HUB_CONNECT_PATH));
        assert_eq!(tunnel_path(&id), format!("/v1/tunnel/{}", "a".repeat(32)));
    }
}
