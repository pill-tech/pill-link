//! The relay's settings, from the environment.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::http::HeaderName;
use pill_link_protocol::frame::data_cost;
use pill_link_protocol::push::{DEFAULT_APNS_TOPIC, is_topic};
use pill_link_protocol::{DEFAULT_MAX_FRAME, DEFAULT_WINDOW, MIN_MAX_FRAME, parse_origin};

use crate::push::PushDispatcher;

/// The largest per-stream window a relay may announce.
pub const MAX_WINDOW: u32 = 16 * 1024 * 1024;
/// The longest any duration setting may be.
const MAX_DURATION: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// The highest rate setting.
const MAX_RATE: u32 = 1_000_000;

/// A rate: so many a minute, with bursts of up to `burst`. `per_minute: 0`
/// is no limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    /// Sustained rate.
    pub per_minute: u32,
    /// How many may come at once.
    pub burst: u32,
}

impl Rate {
    /// `per_minute` a minute, in bursts of `burst`.
    pub const fn new(per_minute: u32, burst: u32) -> Self {
        Self { per_minute, burst }
    }

    /// No limit.
    pub const UNLIMITED: Rate = Rate::new(0, 0);
}

/// The relay's settings.
#[derive(Clone)]
pub struct Config {
    /// Where to listen.
    pub listen: SocketAddr,
    /// The largest opaque payload in one frame, in bytes.
    pub max_frame: u32,
    /// Credit in flight per stream and direction before the receiver grants
    /// more. A data frame costs its payload and a flat 128 bytes
    /// ([`data_cost`]), so this is at least `max_frame + 128`.
    pub window: u32,
    /// Streams open to one hub at once.
    pub max_streams_per_hub: u32,
    /// Hubs connected at once.
    pub max_hubs: usize,
    /// Device tunnels open at once, over all hubs.
    pub max_tunnels: usize,
    /// Device tunnels open at once from one address.
    pub max_tunnels_per_ip: usize,
    /// Hubs connected at once from one address.
    pub max_hubs_per_ip: usize,
    /// Hub sockets open at once that have not yet proved their key.
    pub max_pending_auth: usize,
    /// TCP connections open at once, of every kind. The relay stops
    /// accepting while at this limit.
    pub max_connections: usize,
    /// TCP connections open at once from one peer address (IPv6 by /64,
    /// with twice that per /56 and four times per /48), checked as soon as
    /// a connection is accepted, before any request. 0 turns it off. Only
    /// applies without `client_ip_header`: behind a proxy every connection
    /// comes from the proxy, and the per-address tunnel and hub caps (which
    /// read the header) do the job instead.
    pub max_connections_per_ip: usize,
    /// Bytes the relay may hold queued for hubs and devices at once, over
    /// every connection. Flow control keeps each stream to its window; this
    /// keeps the sum of them within the machine's memory.
    pub buffer_budget: usize,
    /// Bytes one hub's streams may hold queued at once, in both directions,
    /// out of `buffer_budget`. A hub over it has its streams closed (4029)
    /// without touching the budget everyone else shares.
    pub max_buffer_per_hub: usize,
    /// How long one write to a hub or device may take before the peer is
    /// dropped as not reading.
    pub write_timeout: Duration,
    /// How long a client has to send a request's headers.
    pub header_read_timeout: Duration,
    /// A stream that carries nothing for this long is closed. A device
    /// answering the relay's pings counts as activity, so this only ends
    /// streams whose device has gone quiet altogether.
    pub idle_timeout: Duration,
    /// How often the relay pings hubs and devices; a hub silent for three
    /// of these is dropped.
    pub ping_interval: Duration,
    /// How long a hub has to answer its challenge.
    pub auth_timeout: Duration,
    /// How far a hub's clock may be from the relay's.
    pub auth_max_skew: Duration,
    /// New tunnels from one address.
    pub rate_tunnel: Rate,
    /// Hub connection attempts from one address.
    pub rate_hub_connect: Rate,
    /// Successful hub connections for one hub id (takeover churn).
    pub rate_hub_takeover: Rate,
    /// Status lookups from one address.
    pub rate_status: Rate,
    /// Pairing links (`/pair/{hub_id}`) opened from one address.
    pub rate_pair: Rate,
    /// Secret-intake links (`/secret/{hub_id}`) opened from one address.
    pub rate_secret: Rate,
    /// New streams to one hub.
    pub rate_stream_open: Rate,
    /// Card requests (`/c/{hub_id}/{token}`) from one address, counted
    /// before the hub id is read.
    pub rate_card: Rate,
    /// MCP requests (`/mcp/{hub_id}`, its OAuth and discovery routes) from
    /// one address to one hub. Per hub, because a hosted agent's many users
    /// all call from its provider's few addresses.
    pub rate_mcp: Rate,
    /// The same from one address to every hub, counted before the hub id is
    /// read. From the environment, ten times `rate_mcp` unless set.
    pub rate_mcp_address: Rate,
    /// Cards open to one hub at once (past it: 503 busy).
    pub max_cards_per_hub: usize,
    /// Bytes one hub's cards may hold at the relay (requests on their way
    /// to the hub, bodies waiting for their callers), apart from the
    /// tunnels' share: a card can never shed a tunnel.
    pub card_buffer_per_hub: usize,
    /// The same over every hub, apart from `buffer_budget`.
    pub card_buffer_budget: usize,
    /// How long the hub has to send a card's head.
    pub card_head_timeout: Duration,
    /// How long the hub has to send an MCP answer's head, once it has the
    /// whole request.
    pub mcp_head_timeout: Duration,
    /// How long the part of an MCP request's body past its first 64 KiB may
    /// take in all, however steadily it trickles.
    pub mcp_upload_timeout: Duration,
    /// How long a card's body may carry nothing from the hub.
    pub card_idle_timeout: Duration,
    /// How long a card's caller may read nothing of a waiting body.
    pub card_drain_timeout: Duration,
    /// How long a card may be open in all.
    pub card_lifetime: Duration,
    /// The most a download's body (`/d/{hub_id}/{token}`) may carry before
    /// the relay cuts it (`PILL_LINK_MAX_DOWNLOAD_BYTES`, 1 MiB to 16 GiB;
    /// 2 GiB by default). Streamed through a card's window: never held.
    pub max_download_bytes: u64,
    /// How long a download may be open in all
    /// (`PILL_LINK_DOWNLOAD_LIFETIME_SECS`, whole seconds from 60 to 14,400;
    /// 30 minutes by default). Set directly, any duration a setting takes.
    pub download_lifetime: Duration,
    /// Pushes (`POST /v1/push/send`) per address, and the same again per
    /// hub.
    pub rate_push: Rate,
    /// Pushes per address, over every hub not connected to this relay as it
    /// pushes (a hub key costs nothing to make).
    pub rate_push_unconnected: Rate,
    /// APNs topics (bundle ids) a push may name; the first is the default.
    pub push_topics: Vec<String>,
    /// Who delivers pushes to APNs and FCM. None: the relay checks each
    /// push and answers 503 `push_not_configured`
    /// (`docs/push-protocol.md`). Set by an embedder; no variable sets it.
    pub push: Option<Arc<dyn PushDispatcher>>,
    /// A header holding the client's address, set by a proxy in front
    /// (such as `fly-client-ip`). Only set it behind a proxy that
    /// overwrites it.
    pub client_ip_header: Option<HeaderName>,
    /// When set, `/metrics` answers requests with
    /// `Authorization: Bearer <token>`. When unset, `/metrics` is off.
    pub metrics_token: Option<String>,
    /// Where `/pair/{hub_id}` sends a browser (the Pill web app). When
    /// unset, the relay shows a short page instead.
    pub app_url: Option<String>,
    /// Where `/secret/{hub_id}` sends a browser first: the isolated
    /// secret-intake form's origin (`https://secrets.pill.link`), as
    /// `<url>/{hub_id}?relay=…`. When unset, `<app_url>/secret`; when both
    /// are unset, the relay shows a short page instead.
    pub secrets_url: Option<String>,
    /// The origin cards are served on (`https://cards.pill.link`). When
    /// set, a card asked for on any other host is redirected there (308),
    /// and that origin answers nothing but cards and `/healthz`. When unset,
    /// cards are off (404), unless `cards_allow_relay_origin`.
    pub cards_origin: Option<String>,
    /// With no cards origin set, serves cards on the relay's own origin
    /// (`PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN`), always sandboxed. Off by
    /// default: any hub's pages would appear on the origin every pairing
    /// link uses.
    pub cards_allow_relay_origin: bool,
    /// The origin downloads are served on (`https://dl.example.com`), on a
    /// host of its own, on any port: never the relay's, the app's, the cards
    /// origin's or the secret form's.
    /// When set, that origin answers nothing but downloads and `/healthz`,
    /// and the relay's own serves none (see
    /// `downloads_redirect_relay_origin`). When unset, downloads are served
    /// on the relay's own origin.
    pub downloads_origin: Option<String>,
    /// With a downloads origin set, answers a download asked for on any other
    /// host with a 307 there (`PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN`),
    /// for links handed out before it was set. Off by default: a 404. Either
    /// way the hub is never asked.
    pub downloads_redirect_relay_origin: bool,
    /// The origin hubs' OAuth authorization pages
    /// (`/mcp/{hub_id}/oauth/authorize`) are served on
    /// (`https://auth.example.com`), on a host of its own, as
    /// `downloads_origin`'s. When set, that origin answers nothing but those
    /// and `/healthz`, and they are a 404 on any other. When unset, they are
    /// off (404), unless `mcp_authorize_allow_relay_origin`.
    pub mcp_authorize_origin: Option<String>,
    /// With no authorize origin set, serves authorization pages on the
    /// relay's own origin (`PILL_LINK_MCP_AUTHORIZE_ALLOW_RELAY_ORIGIN`),
    /// always sandboxed. Off by default: any hub's page would appear on the
    /// origin every pairing link uses.
    pub mcp_authorize_allow_relay_origin: bool,
    /// This relay's public origin, such as `https://pill.link`. Hubs sign
    /// it into their proof of key, so a proof made for one relay is no good
    /// at another; it is also used for the links the relay hands out.
    /// Required unless the relay listens on a loopback address, where it
    /// defaults to `http://<listen address>`.
    pub public_url: Option<String>,
    /// How long open connections get to close at shutdown.
    pub shutdown_grace: Duration,
    /// Adds `includeSubDomains` to `Strict-Transport-Security`. Off by
    /// default: it binds every subdomain of the relay's host to HTTPS.
    pub hsts_include_subdomains: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([0, 0, 0, 0], 8080)),
            max_frame: DEFAULT_MAX_FRAME,
            window: DEFAULT_WINDOW,
            max_streams_per_hub: 256,
            // Sized for a 1 GB machine with no swap: see "Memory" in the
            // README.
            max_hubs: 1_000,
            max_tunnels: 4_000,
            max_tunnels_per_ip: 128,
            max_hubs_per_ip: 8,
            max_pending_auth: 256,
            max_connections: 5_500,
            max_connections_per_ip: 256,
            buffer_budget: 160 * 1024 * 1024,
            max_buffer_per_hub: 4 * 1024 * 1024,
            write_timeout: Duration::from_secs(45),
            header_read_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(300),
            ping_interval: Duration::from_secs(20),
            auth_timeout: Duration::from_secs(10),
            auth_max_skew: Duration::from_secs(120),
            rate_tunnel: Rate::new(120, 60),
            rate_hub_connect: Rate::new(30, 10),
            rate_hub_takeover: Rate::new(12, 6),
            rate_status: Rate::new(60, 20),
            rate_pair: Rate::new(60, 20),
            rate_secret: Rate::new(60, 20),
            rate_stream_open: Rate::new(600, 120),
            rate_push: Rate::new(120, 30),
            rate_push_unconnected: Rate::new(30, 30),
            rate_card: Rate::new(60, 60),
            rate_mcp: Rate::new(300, 300),
            rate_mcp_address: Rate::new(3000, 3000),
            max_cards_per_hub: 64,
            card_buffer_per_hub: 2 * 1024 * 1024,
            card_buffer_budget: 16 * 1024 * 1024,
            card_head_timeout: Duration::from_millis(pill_link_protocol::card::CARD_HEAD_TIMEOUT_MS),
            mcp_head_timeout: Duration::from_millis(pill_link_protocol::mcp::MCP_HEAD_TIMEOUT_MS),
            mcp_upload_timeout: Duration::from_millis(pill_link_protocol::mcp::MCP_UPLOAD_TIMEOUT_MS),
            card_idle_timeout: Duration::from_millis(pill_link_protocol::card::CARD_IDLE_TIMEOUT_MS),
            card_drain_timeout: Duration::from_millis(pill_link_protocol::card::CARD_DRAIN_TIMEOUT_MS),
            card_lifetime: Duration::from_millis(pill_link_protocol::card::CARD_LIFETIME_MS),
            max_download_bytes: pill_link_protocol::download::MAX_DOWNLOAD_RESPONSE,
            download_lifetime: Duration::from_millis(pill_link_protocol::download::DOWNLOAD_LIFETIME_MS),
            push_topics: vec![DEFAULT_APNS_TOPIC.to_owned()],
            push: None,
            client_ip_header: None,
            metrics_token: None,
            app_url: None,
            secrets_url: None,
            cards_origin: None,
            cards_allow_relay_origin: false,
            downloads_origin: None,
            downloads_redirect_relay_origin: false,
            mcp_authorize_origin: None,
            mcp_authorize_allow_relay_origin: false,
            public_url: None,
            shutdown_grace: Duration::from_secs(10),
            hsts_include_subdomains: false,
        }
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("listen", &self.listen)
            .field("max_frame", &self.max_frame)
            .field("window", &self.window)
            .field("max_streams_per_hub", &self.max_streams_per_hub)
            .field("max_hubs", &self.max_hubs)
            .field("max_tunnels", &self.max_tunnels)
            .field("max_tunnels_per_ip", &self.max_tunnels_per_ip)
            .field("max_hubs_per_ip", &self.max_hubs_per_ip)
            .field("max_pending_auth", &self.max_pending_auth)
            .field("max_connections", &self.max_connections)
            .field("max_connections_per_ip", &self.max_connections_per_ip)
            .field("buffer_budget", &self.buffer_budget)
            .field("max_buffer_per_hub", &self.max_buffer_per_hub)
            .field("write_timeout", &self.write_timeout)
            .field("header_read_timeout", &self.header_read_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .field("ping_interval", &self.ping_interval)
            .field("auth_timeout", &self.auth_timeout)
            .field("auth_max_skew", &self.auth_max_skew)
            .field("client_ip_header", &self.client_ip_header)
            .field("metrics", &self.metrics_token.as_ref().map(|_| "<token set>"))
            .field("app_url", &self.app_url)
            .field("secrets_url", &self.secrets_url)
            .field("cards_origin", &self.cards_origin)
            .field("cards_allow_relay_origin", &self.cards_allow_relay_origin)
            .field("downloads_origin", &self.downloads_origin)
            .field("downloads_redirect_relay_origin", &self.downloads_redirect_relay_origin)
            .field("rate_card", &self.rate_card)
            .field("rate_mcp", &self.rate_mcp)
            .field("rate_mcp_address", &self.rate_mcp_address)
            .field("mcp_authorize_origin", &self.mcp_authorize_origin)
            .field(
                "mcp_authorize_allow_relay_origin",
                &self.mcp_authorize_allow_relay_origin,
            )
            .field("max_download_bytes", &self.max_download_bytes)
            .field("public_url", &self.public_url)
            .field("hsts_include_subdomains", &self.hsts_include_subdomains)
            .field("rate_push", &self.rate_push)
            .field("rate_push_unconnected", &self.rate_push_unconnected)
            .field("push_topics", &self.push_topics)
            .field("push", &self.push.as_ref().map(|_| "<dispatcher>"))
            .finish_non_exhaustive()
    }
}

/// An authority's host (an IPv6 address in its brackets) and its port, if it
/// names one.
pub(crate) fn split_authority(authority: &str) -> (&str, Option<&str>) {
    let end = match authority.strip_prefix('[') {
        Some(_) => authority.find(']').map_or(authority.len(), |at| at + 1),
        None => authority.find(':').unwrap_or(authority.len()),
    };
    let (host, port) = authority.split_at(end);
    (host, port.strip_prefix(':').filter(|p| !p.is_empty()))
}

/// The hostname a URL names, lower case: no scheme, user info or port, and no
/// trailing dot (`host.` is `host`, fully qualified).
pub(crate) fn hostname(url: &str) -> Option<String> {
    let (_, rest) = url.trim().split_once("://")?;
    let authority = rest.split(['/', '?', '#', '\\']).next()?;
    let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    let host = split_authority(authority).0.to_ascii_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host);
    (!host.is_empty()).then(|| host.to_owned())
}

/// Whether a canonical origin's host ends in a dot. Requests are matched
/// without one, so such an origin would never be reached: each request sent
/// there would be sent there again.
fn ends_in_a_dot(origin: &str) -> bool {
    let authority = origin.split_once("://").map_or(origin, |(_, rest)| rest);
    split_authority(authority).0.ends_with('.')
}

impl Config {
    /// Reads `PILL_LINK_*` variables over the defaults.
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Reads settings through `lookup` (a variable's value by name).
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let mut c = Config::default();
        let get = |name: &str| lookup(name).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
        fn num<T: std::str::FromStr>(name: &str, value: Option<String>, into: &mut T) -> Result<(), String> {
            if let Some(value) = value {
                *into = value.parse().map_err(|_| format!("{name}: not a number: {value:?}"))?;
            }
            Ok(())
        }
        fn secs(name: &str, value: Option<String>, into: &mut Duration) -> Result<(), String> {
            if let Some(value) = value {
                let n: f64 = value
                    .parse()
                    .map_err(|_| format!("{name}: not a number of seconds: {value:?}"))?;
                if !n.is_finite() || n <= 0.0 {
                    return Err(format!("{name}: must be more than 0"));
                }
                // Checked before converting: from_secs_f64 panics on values
                // too large for a Duration.
                if n > MAX_DURATION.as_secs_f64() {
                    return Err(format!("{name}: at most {} seconds", MAX_DURATION.as_secs()));
                }
                *into = Duration::from_secs_f64(n);
            }
            Ok(())
        }
        fn rate(name: &str, value: Option<String>, into: &mut Rate) -> Result<(), String> {
            // "<per minute>" or "<per minute>/<burst>".
            if let Some(value) = value {
                let (per, burst) = value.split_once('/').unwrap_or((&value, ""));
                let per: u32 = per
                    .parse()
                    .map_err(|_| format!("{name}: expected <per minute>[/<burst>]"))?;
                let burst: u32 = if burst.is_empty() {
                    per.max(1)
                } else {
                    burst.parse().map_err(|_| format!("{name}: bad burst"))?
                };
                *into = Rate::new(per, burst);
            }
            Ok(())
        }

        fn switch(name: &str, value: Option<String>, into: &mut bool) -> Result<(), String> {
            // On for exactly what turns it on at the Worker; anything unclear
            // is refused rather than taken for off.
            if let Some(value) = value {
                *into = match value.to_ascii_lowercase().as_str() {
                    "1" | "true" => true,
                    "0" | "false" => false,
                    _ => return Err(format!("{name}: expected 1 or 0, got {value:?}")),
                };
            }
            Ok(())
        }

        if let Some(listen) = get("PILL_LINK_LISTEN") {
            c.listen = listen
                .parse()
                .map_err(|_| format!("PILL_LINK_LISTEN: not an address: {listen:?}"))?;
        } else if let Some(port) = get("PORT") {
            let port: u16 = port.parse().map_err(|_| format!("PORT: not a port: {port:?}"))?;
            c.listen = SocketAddr::from(([0, 0, 0, 0], port));
        }
        num("PILL_LINK_MAX_FRAME", get("PILL_LINK_MAX_FRAME"), &mut c.max_frame)?;
        num("PILL_LINK_WINDOW", get("PILL_LINK_WINDOW"), &mut c.window)?;
        num(
            "PILL_LINK_MAX_STREAMS_PER_HUB",
            get("PILL_LINK_MAX_STREAMS_PER_HUB"),
            &mut c.max_streams_per_hub,
        )?;
        num("PILL_LINK_MAX_HUBS", get("PILL_LINK_MAX_HUBS"), &mut c.max_hubs)?;
        num(
            "PILL_LINK_MAX_TUNNELS",
            get("PILL_LINK_MAX_TUNNELS"),
            &mut c.max_tunnels,
        )?;
        num(
            "PILL_LINK_MAX_TUNNELS_PER_IP",
            get("PILL_LINK_MAX_TUNNELS_PER_IP"),
            &mut c.max_tunnels_per_ip,
        )?;
        num(
            "PILL_LINK_MAX_HUBS_PER_IP",
            get("PILL_LINK_MAX_HUBS_PER_IP"),
            &mut c.max_hubs_per_ip,
        )?;
        num(
            "PILL_LINK_MAX_PENDING_AUTH",
            get("PILL_LINK_MAX_PENDING_AUTH"),
            &mut c.max_pending_auth,
        )?;
        num(
            "PILL_LINK_MAX_CONNECTIONS",
            get("PILL_LINK_MAX_CONNECTIONS"),
            &mut c.max_connections,
        )?;
        num(
            "PILL_LINK_MAX_CONNECTIONS_PER_IP",
            get("PILL_LINK_MAX_CONNECTIONS_PER_IP"),
            &mut c.max_connections_per_ip,
        )?;
        num(
            "PILL_LINK_BUFFER_BUDGET",
            get("PILL_LINK_BUFFER_BUDGET"),
            &mut c.buffer_budget,
        )?;
        match get("PILL_LINK_MAX_BUFFER_PER_HUB") {
            Some(value) => num("PILL_LINK_MAX_BUFFER_PER_HUB", Some(value), &mut c.max_buffer_per_hub)?,
            // Unset: the default, but never more than the whole budget.
            None => c.max_buffer_per_hub = c.max_buffer_per_hub.min(c.buffer_budget),
        }
        secs(
            "PILL_LINK_WRITE_TIMEOUT_SECS",
            get("PILL_LINK_WRITE_TIMEOUT_SECS"),
            &mut c.write_timeout,
        )?;
        secs(
            "PILL_LINK_HEADER_TIMEOUT_SECS",
            get("PILL_LINK_HEADER_TIMEOUT_SECS"),
            &mut c.header_read_timeout,
        )?;
        secs(
            "PILL_LINK_IDLE_TIMEOUT_SECS",
            get("PILL_LINK_IDLE_TIMEOUT_SECS"),
            &mut c.idle_timeout,
        )?;
        secs(
            "PILL_LINK_PING_INTERVAL_SECS",
            get("PILL_LINK_PING_INTERVAL_SECS"),
            &mut c.ping_interval,
        )?;
        secs(
            "PILL_LINK_AUTH_TIMEOUT_SECS",
            get("PILL_LINK_AUTH_TIMEOUT_SECS"),
            &mut c.auth_timeout,
        )?;
        secs(
            "PILL_LINK_AUTH_MAX_SKEW_SECS",
            get("PILL_LINK_AUTH_MAX_SKEW_SECS"),
            &mut c.auth_max_skew,
        )?;
        secs(
            "PILL_LINK_SHUTDOWN_GRACE_SECS",
            get("PILL_LINK_SHUTDOWN_GRACE_SECS"),
            &mut c.shutdown_grace,
        )?;
        rate(
            "PILL_LINK_RATE_TUNNEL",
            get("PILL_LINK_RATE_TUNNEL"),
            &mut c.rate_tunnel,
        )?;
        rate(
            "PILL_LINK_RATE_HUB_CONNECT",
            get("PILL_LINK_RATE_HUB_CONNECT"),
            &mut c.rate_hub_connect,
        )?;
        rate(
            "PILL_LINK_RATE_HUB_TAKEOVER",
            get("PILL_LINK_RATE_HUB_TAKEOVER"),
            &mut c.rate_hub_takeover,
        )?;
        rate(
            "PILL_LINK_RATE_STATUS",
            get("PILL_LINK_RATE_STATUS"),
            &mut c.rate_status,
        )?;
        rate("PILL_LINK_RATE_PAIR", get("PILL_LINK_RATE_PAIR"), &mut c.rate_pair)?;
        rate(
            "PILL_LINK_RATE_SECRET",
            get("PILL_LINK_RATE_SECRET"),
            &mut c.rate_secret,
        )?;
        rate(
            "PILL_LINK_RATE_STREAM_OPEN",
            get("PILL_LINK_RATE_STREAM_OPEN"),
            &mut c.rate_stream_open,
        )?;
        rate("PILL_LINK_RATE_PUSH", get("PILL_LINK_RATE_PUSH"), &mut c.rate_push)?;
        rate(
            "PILL_LINK_RATE_PUSH_UNCONNECTED",
            get("PILL_LINK_RATE_PUSH_UNCONNECTED"),
            &mut c.rate_push_unconnected,
        )?;
        rate("PILL_LINK_RATE_CARD", get("PILL_LINK_RATE_CARD"), &mut c.rate_card)?;
        rate("PILL_LINK_RATE_MCP", get("PILL_LINK_RATE_MCP"), &mut c.rate_mcp)?;
        let ten = |n: u32| n.saturating_mul(10).min(MAX_RATE);
        c.rate_mcp_address = Rate::new(ten(c.rate_mcp.per_minute), ten(c.rate_mcp.burst));
        rate(
            "PILL_LINK_RATE_MCP_ADDRESS",
            get("PILL_LINK_RATE_MCP_ADDRESS"),
            &mut c.rate_mcp_address,
        )?;
        num(
            "PILL_LINK_MAX_DOWNLOAD_BYTES",
            get("PILL_LINK_MAX_DOWNLOAD_BYTES"),
            &mut c.max_download_bytes,
        )?;
        if let Some(value) = get("PILL_LINK_DOWNLOAD_LIFETIME_SECS") {
            use pill_link_protocol::download::{MAX_DOWNLOAD_LIFETIME_SECS, MIN_DOWNLOAD_LIFETIME_SECS};
            let secs: u64 = value
                .parse()
                .ok()
                .filter(|n| (MIN_DOWNLOAD_LIFETIME_SECS..=MAX_DOWNLOAD_LIFETIME_SECS).contains(n))
                .ok_or_else(|| {
                    format!(
                        "PILL_LINK_DOWNLOAD_LIFETIME_SECS: whole seconds from {MIN_DOWNLOAD_LIFETIME_SECS} to {MAX_DOWNLOAD_LIFETIME_SECS}, got {value:?}"
                    )
                })?;
            c.download_lifetime = Duration::from_secs(secs);
        }
        if let Some(topics) = get("PILL_LINK_PUSH_TOPICS") {
            c.push_topics = topics
                .split(',')
                .map(|t| t.trim().to_owned())
                .filter(|t| !t.is_empty())
                .collect();
        }
        if let Some(header) = get("PILL_LINK_CLIENT_IP_HEADER") {
            c.client_ip_header = Some(
                HeaderName::try_from(header.to_ascii_lowercase())
                    .map_err(|_| format!("PILL_LINK_CLIENT_IP_HEADER: not a header name: {header:?}"))?,
            );
        }
        c.metrics_token = get("PILL_LINK_METRICS_TOKEN");
        c.app_url = get("PILL_LINK_APP_URL").map(|u| u.trim_end_matches('/').to_owned());
        c.secrets_url = get("PILL_LINK_SECRETS_URL").map(|u| u.trim_end_matches('/').to_owned());
        c.cards_origin = get("PILL_LINK_CARDS_ORIGIN").map(|u| u.trim_end_matches('/').to_owned());
        switch(
            "PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN",
            get("PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN"),
            &mut c.cards_allow_relay_origin,
        )?;
        c.downloads_origin = get("PILL_LINK_DOWNLOADS_ORIGIN").map(|u| u.trim_end_matches('/').to_owned());
        switch(
            "PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN",
            get("PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN"),
            &mut c.downloads_redirect_relay_origin,
        )?;
        c.mcp_authorize_origin = get("PILL_LINK_MCP_AUTHORIZE_ORIGIN").map(|u| u.trim_end_matches('/').to_owned());
        switch(
            "PILL_LINK_MCP_AUTHORIZE_ALLOW_RELAY_ORIGIN",
            get("PILL_LINK_MCP_AUTHORIZE_ALLOW_RELAY_ORIGIN"),
            &mut c.mcp_authorize_allow_relay_origin,
        )?;
        c.public_url = get("PILL_LINK_PUBLIC_URL").map(|u| u.trim_end_matches('/').to_owned());
        if let Some(value) = get("PILL_LINK_HSTS_INCLUDE_SUBDOMAINS") {
            c.hsts_include_subdomains = match value.to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => true,
                "0" | "false" | "no" | "off" => false,
                _ => {
                    return Err(format!(
                        "PILL_LINK_HSTS_INCLUDE_SUBDOMAINS: expected 1 or 0, got {value:?}"
                    ));
                }
            };
        }
        c.validate()?;
        Ok(c)
    }

    /// Checks the settings fit together.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_frame < MIN_MAX_FRAME || self.max_frame > 1024 * 1024 {
            return Err(format!("max_frame must be between {MIN_MAX_FRAME} and 1048576"));
        }
        // A frame costs its payload and its header: the largest one must fit
        // in an empty window, or a stream could stall for good.
        if u64::from(self.window) < data_cost(self.max_frame as usize) {
            return Err(format!(
                "window must be at least max_frame + {}",
                pill_link_protocol::frame::FRAME_OVERHEAD
            ));
        }
        if self.window > MAX_WINDOW {
            return Err(format!("window must be at most {MAX_WINDOW}"));
        }
        if self.max_streams_per_hub == 0
            || self.max_hubs == 0
            || self.max_tunnels == 0
            || self.max_tunnels_per_ip == 0
            || self.max_hubs_per_ip == 0
            || self.max_pending_auth == 0
            || self.max_connections == 0
        {
            return Err("stream, hub, tunnel and connection limits must be more than 0".into());
        }
        // One frame of the largest size must fit, with room for its queue
        // entry.
        if self.buffer_budget < 4 * self.window as usize {
            return Err("buffer_budget must be at least four windows".into());
        }
        if self.buffer_budget > usize::MAX >> 4 {
            return Err("buffer_budget is too large".into());
        }
        // A hub's share must hold a frame each way, and cannot be more
        // than there is.
        let two_frames = 2 * data_cost(self.max_frame as usize);
        if (self.max_buffer_per_hub as u64) < two_frames || self.max_buffer_per_hub > self.buffer_budget {
            return Err(format!(
                "max_buffer_per_hub must be between {two_frames} (two of the largest frames) and buffer_budget"
            ));
        }
        for (name, value) in [
            ("idle_timeout", self.idle_timeout),
            ("ping_interval", self.ping_interval),
            ("auth_timeout", self.auth_timeout),
            ("auth_max_skew", self.auth_max_skew),
            ("shutdown_grace", self.shutdown_grace),
            ("write_timeout", self.write_timeout),
            ("header_read_timeout", self.header_read_timeout),
            ("card_head_timeout", self.card_head_timeout),
            ("mcp_head_timeout", self.mcp_head_timeout),
            ("mcp_upload_timeout", self.mcp_upload_timeout),
            ("card_idle_timeout", self.card_idle_timeout),
            ("card_drain_timeout", self.card_drain_timeout),
            ("card_lifetime", self.card_lifetime),
            ("download_lifetime", self.download_lifetime),
        ] {
            if value < Duration::from_millis(10) || value > MAX_DURATION {
                return Err(format!("{name} must be between 10 ms and {} s", MAX_DURATION.as_secs()));
            }
        }
        for (name, rate) in [
            ("rate_tunnel", self.rate_tunnel),
            ("rate_hub_connect", self.rate_hub_connect),
            ("rate_hub_takeover", self.rate_hub_takeover),
            ("rate_status", self.rate_status),
            ("rate_pair", self.rate_pair),
            ("rate_secret", self.rate_secret),
            ("rate_stream_open", self.rate_stream_open),
            ("rate_push", self.rate_push),
            ("rate_push_unconnected", self.rate_push_unconnected),
            ("rate_card", self.rate_card),
            ("rate_mcp", self.rate_mcp),
            ("rate_mcp_address", self.rate_mcp_address),
        ] {
            if rate.per_minute > MAX_RATE || rate.burst > MAX_RATE {
                return Err(format!("{name} must be at most {MAX_RATE} a minute and in bursts"));
            }
        }
        if self.push_topics.is_empty() || !self.push_topics.iter().all(|t| is_topic(t)) {
            return Err("PILL_LINK_PUSH_TOPICS must be a comma-separated list of bundle ids".into());
        }
        if let Some(token) = &self.metrics_token
            && token.len() < 16
        {
            return Err("PILL_LINK_METRICS_TOKEN must be at least 16 characters".into());
        }
        for (name, url) in [
            ("PILL_LINK_APP_URL", &self.app_url),
            ("PILL_LINK_SECRETS_URL", &self.secrets_url),
        ] {
            let Some(url) = url else { continue };
            let Some(rest) = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")) else {
                return Err(format!("{name} must start with https:// or http://"));
            };
            // A host right after the scheme, as the Worker's `redirectBase`
            // asks (`^https?://[^/?#]`): never `https:///x` or `https://?a`.
            if rest.is_empty() || rest.starts_with(['/', '?', '#']) {
                return Err(format!("{name} must name a host after the scheme"));
            }
            // It becomes a Location header, and the relay adds its own
            // path and query: no fragment (it would replace the link's own
            // `#k=…&t=…`), no backslash (browsers read it as `/`, so the
            // host would not be the one it seems), no spaces or control
            // characters.
            if url.contains(['#', '\\']) || !url.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(format!("{name} must be a plain URL with no fragment (#) or backslash"));
            }
        }
        // A card's budget must take its largest request, and a frame of its
        // answer, and fit in the budget for all.
        let card_min = pill_link_protocol::card::MAX_CARD_OPEN_FRAME as u64 + data_cost(self.max_frame as usize);
        if (self.card_buffer_per_hub as u64) < card_min || self.card_buffer_per_hub > self.card_buffer_budget {
            return Err(format!(
                "card_buffer_per_hub must be between {card_min} and card_buffer_budget"
            ));
        }
        let downloads =
            pill_link_protocol::download::MIN_DOWNLOAD_LIMIT..=pill_link_protocol::download::MAX_DOWNLOAD_LIMIT;
        if !downloads.contains(&self.max_download_bytes) {
            return Err(format!(
                "PILL_LINK_MAX_DOWNLOAD_BYTES must be between {} (1 MiB) and {} (16 GiB)",
                downloads.start(),
                downloads.end()
            ));
        }
        if self.max_cards_per_hub == 0 {
            return Err("max_cards_per_hub must be more than 0".into());
        }
        if let Some(url) = &self.cards_origin {
            let origin = parse_origin(url)
                .map_err(|e| format!("PILL_LINK_CARDS_ORIGIN must be an origin like https://cards.pill.link: {e}"))?;
            // As for downloads, below.
            if !(url.starts_with("https://") || url.starts_with("http://")) {
                return Err("PILL_LINK_CARDS_ORIGIN must start with https:// or http://".into());
            }
            if ends_in_a_dot(&origin) {
                return Err("PILL_LINK_CARDS_ORIGIN must not end in a dot".into());
            }
            if self.auth_origin(self.listen) == origin {
                return Err("PILL_LINK_CARDS_ORIGIN must not be the relay's own origin".into());
            }
            if self.app_origin().as_deref() == Some(origin.as_str()) {
                return Err("PILL_LINK_CARDS_ORIGIN must not be the Pill app's origin".into());
            }
        }
        // Hosts apart: by hostname, whatever the scheme or port. That is what
        // keeps each one's routes from everyone else's.
        let relay = self.auth_origin(self.listen);
        let relay = (Some(relay.as_str()), "the relay's own");
        let app = (self.app_url.as_deref(), "the Pill app's");
        let secrets = (self.secrets_url.as_deref(), "the secret form's");
        let cards = (self.cards_origin.as_deref(), "the cards origin's");
        let downloads = (self.downloads_origin.as_deref(), "the downloads origin's");
        for (name, example, url, others) in [
            (
                "PILL_LINK_DOWNLOADS_ORIGIN",
                "https://dl.example.com",
                &self.downloads_origin,
                &[relay, app, cards, secrets][..],
            ),
            (
                "PILL_LINK_MCP_AUTHORIZE_ORIGIN",
                "https://auth.example.com",
                &self.mcp_authorize_origin,
                &[relay, app, cards, secrets, downloads][..],
            ),
        ] {
            let Some(url) = url else { continue };
            let origin = parse_origin(url).map_err(|e| format!("{name} must be an origin like {example}: {e}"))?;
            // `parse_origin` takes ws(s) for http(s); browsers, and the
            // Cloudflare relay, do not.
            if !(url.starts_with("https://") || url.starts_with("http://")) {
                return Err(format!("{name} must start with https:// or http://"));
            }
            if ends_in_a_dot(&origin) {
                return Err(format!("{name} must not end in a dot"));
            }
            let own = hostname(&origin);
            for (other, whose) in others {
                if own.is_some() && own == other.and_then(hostname) {
                    return Err(format!("{name} must not be on {whose} host"));
                }
            }
        }
        match &self.public_url {
            Some(url) => {
                parse_origin(url)
                    .map_err(|e| format!("PILL_LINK_PUBLIC_URL must be an origin like https://pill.link: {e}"))?;
            }
            None if !self.listen.ip().is_loopback() => {
                return Err("PILL_LINK_PUBLIC_URL is required when listening beyond loopback: \
                     hubs sign the relay's origin into their proof of key"
                    .into());
            }
            None => {}
        }
        Ok(())
    }

    /// The origin hubs must sign: the canonical `public_url`, or
    /// `http://<bound>` for a loopback relay without one.
    pub fn auth_origin(&self, bound: SocketAddr) -> String {
        match &self.public_url {
            Some(url) => parse_origin(url).unwrap_or_else(|_| url.clone()),
            None => pill_link_protocol::canonical_origin(&format!("http://{bound}"))
                .unwrap_or_else(|_| format!("http://{bound}")),
        }
    }

    /// Cards one hub may hold open at once: `max_cards_per_hub`, but never
    /// more than a quarter of its stream cap (at least 1), so cards can never
    /// take every tunnel's slot.
    pub fn cards_per_hub(&self) -> usize {
        let quarter = (self.max_streams_per_hub as usize / 4).max(1);
        self.max_cards_per_hub.min(quarter)
    }

    /// The canonical cards origin, if one is set.
    pub fn cards_origin(&self) -> Option<String> {
        self.cards_origin.as_deref().and_then(|u| parse_origin(u).ok())
    }

    /// Whether this relay serves cards at all: with a cards origin, or when
    /// it opted in to serving them on its own.
    pub fn cards_enabled(&self) -> bool {
        self.cards_origin().is_some() || self.cards_allow_relay_origin
    }

    /// The canonical downloads origin, if one is set.
    pub fn downloads_origin(&self) -> Option<String> {
        self.downloads_origin.as_deref().and_then(|u| parse_origin(u).ok())
    }

    /// The canonical origin of MCP authorization pages, if one is set.
    pub fn mcp_authorize_origin(&self) -> Option<String> {
        self.mcp_authorize_origin.as_deref().and_then(|u| parse_origin(u).ok())
    }

    /// The origin of the Pill app URL, which may frame cards.
    pub fn app_origin(&self) -> Option<String> {
        self.app_url
            .as_deref()
            .and_then(|u| pill_link_protocol::canonical_origin(u).ok())
    }

    /// The limits sent to hubs in `welcome`.
    pub fn limits(&self) -> pill_link_protocol::Limits {
        pill_link_protocol::Limits {
            max_frame: self.max_frame,
            window: self.window,
            max_streams: self.max_streams_per_hub,
            ping_interval_ms: u64::try_from(self.ping_interval.as_millis()).unwrap_or(u64::MAX),
            idle_timeout_ms: u64::try_from(self.idle_timeout.as_millis()).unwrap_or(u64::MAX),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn from(vars: &[(&str, &str)]) -> Result<Config, String> {
        let vars: HashMap<String, String> = vars.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        Config::from_lookup(|name| vars.get(name).cloned())
    }

    #[test]
    fn defaults_are_valid_with_a_public_url() {
        // Beyond loopback the public origin is required: hubs sign it.
        assert!(from(&[]).unwrap_err().contains("PILL_LINK_PUBLIC_URL"));
        let c = from(&[("PILL_LINK_PUBLIC_URL", "https://pill.link")]).unwrap();
        assert_eq!(c.listen.port(), 8080);
        assert!(c.metrics_token.is_none());
        assert_eq!(c.auth_origin(c.listen), "https://pill.link");
        // On loopback it defaults to the bound address.
        let c = from(&[("PILL_LINK_LISTEN", "127.0.0.1:0")]).unwrap();
        assert_eq!(
            c.auth_origin("127.0.0.1:4321".parse().unwrap()),
            "http://127.0.0.1:4321"
        );
        assert_eq!(c.auth_origin("[::1]:4321".parse().unwrap()), "http://[::1]:4321");
    }

    #[test]
    fn defaults_fit_a_one_gigabyte_machine() {
        let c = Config::default();
        assert_eq!(c.max_frame, pill_link_protocol::MIN_MAX_FRAME);
        assert_eq!(c.window, 64 * 1024);
        assert!(u64::from(c.window) >= data_cost(c.max_frame as usize));
        assert_eq!(c.buffer_budget, 160 * 1024 * 1024);
        assert_eq!(c.max_buffer_per_hub, 4 * 1024 * 1024);
        assert!(c.max_hubs + c.max_tunnels + c.max_pending_auth <= c.max_connections);
        assert!(!c.hsts_include_subdomains);
        // The worst case the README's "Memory" section works through: every
        // connection's WebSocket buffers full at once, plus the whole
        // budget, within 70% of 1 GiB before the runtime and kernel.
        let frame = c.max_frame as usize;
        // Read buffer, one message being assembled, the write buffer's cap,
        // and one frame read but not yet queued.
        let per_socket = 8 * 1024 + frame + (2 * (frame + 5) + 4096) + frame;
        let sockets = (c.max_tunnels + c.max_hubs + c.max_pending_auth) * per_socket;
        // A hub's socket may also hold one CardOpen being written.
        let card_opens = c.max_hubs * (pill_link_protocol::card::MAX_CARD_OPEN_FRAME + 14);
        let worst = sockets + card_opens + c.buffer_budget + c.card_buffer_budget;
        assert!(worst < 700 * 1024 * 1024, "{} MiB", worst >> 20);
    }

    #[test]
    fn variables_are_read() {
        let c = from(&[
            ("PILL_LINK_LISTEN", "127.0.0.1:9000"),
            ("PILL_LINK_MAX_FRAME", "32768"),
            ("PILL_LINK_PUBLIC_URL", "https://Relay.Example.com:443/"),
            ("PILL_LINK_MAX_HUBS_PER_IP", "3"),
            ("PILL_LINK_BUFFER_BUDGET", "1048576"),
            ("PILL_LINK_WRITE_TIMEOUT_SECS", "2.5"),
            ("PILL_LINK_IDLE_TIMEOUT_SECS", "1.5"),
            ("PILL_LINK_RATE_TUNNEL", "10/3"),
            ("PILL_LINK_RATE_STATUS", "5"),
            ("PILL_LINK_CLIENT_IP_HEADER", "Fly-Client-IP"),
            ("PILL_LINK_METRICS_TOKEN", "0123456789abcdef0123"),
            ("PILL_LINK_APP_URL", "https://app.example.com/"),
            ("PILL_LINK_SECRETS_URL", "https://secrets.example.com/"),
            ("PILL_LINK_RATE_SECRET", "7/3"),
            ("PILL_LINK_RATE_CARD", "9/4"),
            ("PILL_LINK_RATE_MCP", "11/5"),
            ("PILL_LINK_MCP_AUTHORIZE_ORIGIN", "https://Auth.Example.net/"),
            ("PILL_LINK_RATE_PAIR", "8/2"),
            ("PILL_LINK_RATE_PUSH_UNCONNECTED", "6/5"),
            ("PILL_LINK_CARDS_ORIGIN", "https://Cards.Example.com/"),
            ("PILL_LINK_DOWNLOADS_ORIGIN", "https://DL.Example.net:443/"),
            ("PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN", "1"),
            ("PILL_LINK_MAX_DOWNLOAD_BYTES", "1048576"),
            ("PILL_LINK_DOWNLOAD_LIFETIME_SECS", "3600"),
        ])
        .unwrap();
        assert_eq!(c.rate_card, Rate::new(9, 4));
        assert_eq!(c.rate_mcp, Rate::new(11, 5));
        assert_eq!(c.rate_mcp_address, Rate::new(110, 50), "ten times it, unless set");
        assert_eq!(c.mcp_authorize_origin().as_deref(), Some("https://auth.example.net"));
        assert_eq!(Config::default().mcp_authorize_origin(), None);
        assert!(!Config::default().mcp_authorize_allow_relay_origin);
        assert_eq!(c.rate_pair, Rate::new(8, 2));
        assert_eq!(c.rate_push_unconnected, Rate::new(6, 5));
        assert_eq!(c.max_download_bytes, 1_048_576);
        assert_eq!(c.download_lifetime, Duration::from_secs(3600));
        assert_eq!(Config::default().max_download_bytes, 2_147_483_648);
        assert_eq!(Config::default().download_lifetime, Duration::from_secs(1800));
        // At the default stream cap, 64 cards; a lower cap takes a quarter.
        assert_eq!(Config::default().cards_per_hub(), 64);
        let low = Config {
            max_streams_per_hub: 8,
            ..Config::default()
        };
        assert_eq!(low.cards_per_hub(), 2);
        let one = Config {
            max_streams_per_hub: 1,
            ..Config::default()
        };
        assert_eq!(one.cards_per_hub(), 1);
        assert_eq!(c.cards_origin().as_deref(), Some("https://cards.example.com"));
        assert_eq!(c.downloads_origin().as_deref(), Some("https://dl.example.net"));
        assert!(c.downloads_redirect_relay_origin);
        assert_eq!(Config::default().downloads_origin(), None);
        assert!(!Config::default().downloads_redirect_relay_origin);
        assert_eq!(c.app_origin().as_deref(), Some("https://app.example.com"));
        assert_eq!(c.listen, "127.0.0.1:9000".parse().unwrap());
        assert_eq!(c.max_frame, 32768);
        assert_eq!(c.idle_timeout, Duration::from_millis(1500));
        assert_eq!(c.rate_tunnel, Rate::new(10, 3));
        assert_eq!(c.rate_status, Rate::new(5, 5));
        assert_eq!(c.client_ip_header.as_ref().unwrap().as_str(), "fly-client-ip");
        assert_eq!(c.app_url.as_deref(), Some("https://app.example.com"));
        assert_eq!(c.secrets_url.as_deref(), Some("https://secrets.example.com"));
        assert_eq!(c.rate_secret, Rate::new(7, 3));
        assert_eq!(c.max_hubs_per_ip, 3);
        assert_eq!(c.buffer_budget, 1_048_576);
        assert_eq!(c.write_timeout, Duration::from_millis(2500));
        assert_eq!(c.auth_origin(c.listen), "https://relay.example.com");
        // The hub share follows a smaller budget when it is not set itself.
        assert_eq!(c.max_buffer_per_hub, 1_048_576);
        assert!(!c.hsts_include_subdomains);

        let c = from(&[
            ("PILL_LINK_LISTEN", "127.0.0.1:0"),
            ("PILL_LINK_MAX_BUFFER_PER_HUB", "2097152"),
            ("PILL_LINK_MAX_CONNECTIONS_PER_IP", "0"),
            ("PILL_LINK_HSTS_INCLUDE_SUBDOMAINS", "1"),
        ])
        .unwrap();
        assert_eq!(c.max_buffer_per_hub, 2_097_152);
        assert_eq!(c.max_connections_per_ip, 0);
        assert!(c.hsts_include_subdomains);
    }

    #[test]
    fn write_timeout_defaults_to_45_seconds_and_is_overridden() {
        let with = |extra: &[(&str, &str)]| from(&[&[("PILL_LINK_LISTEN", "127.0.0.1:0")], extra].concat());
        let name = "PILL_LINK_WRITE_TIMEOUT_SECS";
        assert_eq!(Config::default().write_timeout, Duration::from_secs(45));
        assert_eq!(with(&[]).unwrap().write_timeout, Duration::from_secs(45));
        assert_eq!(with(&[(name, "20")]).unwrap().write_timeout, Duration::from_secs(20));
        assert!(with(&[(name, "0")]).is_err());
        // A hub that takes nothing is dropped by its write, before its silence.
        assert!(Config::default().write_timeout < 3 * Config::default().ping_interval);
    }

    #[test]
    fn port_is_read_when_listen_is_not() {
        let c = from(&[("PORT", "3000"), ("PILL_LINK_PUBLIC_URL", "https://pill.link")]).unwrap();
        assert_eq!(c.listen.port(), 3000);
    }

    #[test]
    fn cards_are_off_until_an_origin_or_an_opt_in() {
        let local = |extra: &[(&str, &str)]| from(&[&[("PILL_LINK_LISTEN", "127.0.0.1:0")], extra].concat());
        let opt_in = "PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN";
        assert!(!Config::default().cards_enabled());
        assert!(!local(&[]).unwrap().cards_enabled());
        for off in ["0", "false"] {
            assert!(!local(&[(opt_in, off)]).unwrap().cards_enabled(), "{off}");
        }
        for on in ["1", "true", "TRUE"] {
            assert!(local(&[(opt_in, on)]).unwrap().cards_enabled(), "{on}");
        }
        for unclear in ["yes", "on", "2"] {
            assert!(local(&[(opt_in, unclear)]).is_err(), "{unclear}");
        }
        let origin = ("PILL_LINK_CARDS_ORIGIN", "https://cards.example.com");
        assert!(local(&[origin]).unwrap().cards_enabled());
        assert!(local(&[origin, (opt_in, "0")]).unwrap().cards_enabled());
        // An embedder's unusable cards origin is no origin.
        let unusable = Config {
            cards_origin: Some("cards".into()),
            ..Config::default()
        };
        assert!(!unusable.cards_enabled());
    }

    #[test]
    fn bad_values_are_refused() {
        let local = |extra: (&str, &str)| from(&[("PILL_LINK_LISTEN", "127.0.0.1:0"), extra]);
        // Durations that would panic or make no sense.
        for bad in ["0", "-1", "NaN", "inf", "-inf", "1e300", "604801", "x"] {
            assert!(local(("PILL_LINK_IDLE_TIMEOUT_SECS", bad)).is_err(), "{bad}");
            assert!(local(("PILL_LINK_PING_INTERVAL_SECS", bad)).is_err(), "{bad}");
        }
        assert!(local(("PILL_LINK_PING_INTERVAL_SECS", "0.001")).is_err());
        assert!(local(("PILL_LINK_RATE_TUNNEL", "99999999")).is_err());
        // A window that cannot hold a full frame with its overhead.
        assert!(local(("PILL_LINK_WINDOW", "17535")).is_err());
        assert!(local(("PILL_LINK_WINDOW", "17536")).is_ok());
        assert!(local(("PILL_LINK_WINDOW", "999999999")).is_err());
        assert!(local(("PILL_LINK_APP_URL", "https://app.example.com/#frag")).is_err());
        assert!(local(("PILL_LINK_APP_URL", "https://app.example.com/a b")).is_err());
        assert!(local(("PILL_LINK_SECRETS_URL", "https://secrets.example.com/#frag")).is_err());
        assert!(local(("PILL_LINK_SECRETS_URL", "https://secrets.example.com/a b")).is_err());
        assert!(local(("PILL_LINK_SECRETS_URL", "javascript:alert(1)")).is_err());
        // No host after the scheme (parity with the Worker's redirectBase).
        for name in ["PILL_LINK_APP_URL", "PILL_LINK_SECRETS_URL"] {
            for bad in [
                "https:///x",
                "https://?a",
                "http:///",
                "https://",
                "http://#x",
                // Browsers read a backslash as `/`.
                r"https://\evil.example",
                r"https://evil.example\.example.com",
                r"https://app.example.com/a\b",
            ] {
                assert!(local((name, bad)).is_err(), "{name}={bad}");
            }
            for good in [
                "https://a",
                "http://localhost:3000/x?y=1",
                "https://secrets.example.com",
            ] {
                assert!(local((name, good)).is_ok(), "{name}={good}");
            }
        }
        for name in [
            "PILL_LINK_RATE_PAIR",
            "PILL_LINK_RATE_SECRET",
            "PILL_LINK_RATE_PUSH_UNCONNECTED",
        ] {
            assert!(local((name, "99999999")).is_err(), "{name}");
        }
        assert!(local(("PILL_LINK_PUBLIC_URL", "https://pill.link/base")).is_err());
        assert!(local(("PILL_LINK_PUBLIC_URL", "https://user@pill.link")).is_err());
        assert!(local(("PILL_LINK_MAX_HUBS_PER_IP", "0")).is_err());
        assert!(local(("PILL_LINK_BUFFER_BUDGET", "1000")).is_err());
        // A hub's share must hold two frames and fit in the budget.
        assert!(local(("PILL_LINK_MAX_BUFFER_PER_HUB", "35071")).is_err());
        assert!(local(("PILL_LINK_MAX_BUFFER_PER_HUB", "35072")).is_ok());
        assert!(local(("PILL_LINK_MAX_BUFFER_PER_HUB", "999999999")).is_err());
        assert!(local(("PILL_LINK_HSTS_INCLUDE_SUBDOMAINS", "maybe")).is_err());
        // The cards origin is an origin, and never the relay's own.
        assert!(local(("PILL_LINK_CARDS_ORIGIN", "https://cards.example.com/x")).is_err());
        assert!(local(("PILL_LINK_CARDS_ORIGIN", "javascript:alert(1)")).is_err());
        assert!(local(("PILL_LINK_CARDS_ORIGIN", "https://cards.example.com.")).is_err());
        assert!(local(("PILL_LINK_CARDS_ORIGIN", "https://cards.example.com")).is_ok());
        for bad in ["wss://cards.example.com", "ws://cards.example.com"] {
            assert!(local(("PILL_LINK_CARDS_ORIGIN", bad)).is_err(), "{bad}");
        }
        // Nor a loopback relay's own, which has no public URL.
        let loopback = |cards: &str| {
            from(&[
                ("PILL_LINK_LISTEN", "127.0.0.1:9000"),
                ("PILL_LINK_CARDS_ORIGIN", cards),
            ])
        };
        assert!(loopback("http://127.0.0.1:9000/").is_err());
        assert!(loopback("http://127.0.0.1:9001").is_ok());
        assert!(loopback("http://localhost:9000").is_ok());
        // Nor the Pill app's, as the Worker takes one for unset.
        let app = |cards: &str| {
            from(&[
                ("PILL_LINK_LISTEN", "127.0.0.1:0"),
                ("PILL_LINK_APP_URL", "https://app.example.com/x"),
                ("PILL_LINK_CARDS_ORIGIN", cards),
            ])
        };
        assert!(app("https://APP.example.com/").is_err());
        assert!(app("https://cards.example.com").is_ok());
        assert!(
            from(&[
                ("PILL_LINK_LISTEN", "127.0.0.1:0"),
                ("PILL_LINK_PUBLIC_URL", "https://pill.link"),
                ("PILL_LINK_CARDS_ORIGIN", "https://PILL.link/"),
            ])
            .is_err()
        );
        assert!(local(("PILL_LINK_RATE_CARD", "99999999")).is_err());
        assert!(local(("PILL_LINK_RATE_MCP", "99999999")).is_err());
        assert!(local(("PILL_LINK_RATE_MCP_ADDRESS", "99999999")).is_err());
        let most = local(("PILL_LINK_RATE_MCP", "1000000")).unwrap();
        assert_eq!(most.rate_mcp_address, Rate::new(MAX_RATE, MAX_RATE));
        let own = local(("PILL_LINK_RATE_MCP_ADDRESS", "70/7")).unwrap();
        assert_eq!(
            (own.rate_mcp_address, own.rate_mcp),
            (Rate::new(70, 7), Rate::new(300, 300))
        );
        // The download cap: 1 MiB to 16 GiB.
        for bad in ["1048575", "17179869185", "0", "-1", "x", "1e9"] {
            assert!(local(("PILL_LINK_MAX_DOWNLOAD_BYTES", bad)).is_err(), "{bad}");
        }
        for good in ["1048576", "17179869184", "4294967296"] {
            assert!(local(("PILL_LINK_MAX_DOWNLOAD_BYTES", good)).is_ok(), "{good}");
        }
        // The download lifetime: whole seconds, 1 minute to 4 hours.
        for bad in ["59", "14401", "0", "-1", "1.5", "x", "1e3"] {
            assert!(local(("PILL_LINK_DOWNLOAD_LIFETIME_SECS", bad)).is_err(), "{bad}");
        }
        for (good, secs) in [("60", 60), ("1800", 1800), ("14400", 14_400)] {
            let c = local(("PILL_LINK_DOWNLOAD_LIFETIME_SECS", good)).unwrap();
            assert_eq!(c.download_lifetime, Duration::from_secs(secs), "{good}");
        }
        assert!(from(&[("PILL_LINK_MAX_FRAME", "100")]).is_err());
        assert!(from(&[("PILL_LINK_MAX_FRAME", "x")]).is_err());
        assert!(from(&[("PILL_LINK_WINDOW", "20000")]).is_err());
        assert!(from(&[("PILL_LINK_IDLE_TIMEOUT_SECS", "0")]).is_err());
        assert!(from(&[("PILL_LINK_METRICS_TOKEN", "short")]).is_err());
        assert!(from(&[("PILL_LINK_APP_URL", "javascript:alert(1)")]).is_err());
        assert!(from(&[("PILL_LINK_LISTEN", "nowhere")]).is_err());
    }

    #[test]
    fn the_downloads_origin_is_an_origin_of_its_own() {
        let with = |origin: &str, extra: &[(&str, &str)]| {
            let mut vars = vec![
                ("PILL_LINK_LISTEN", "127.0.0.1:9000"),
                ("PILL_LINK_DOWNLOADS_ORIGIN", origin),
            ];
            vars.extend_from_slice(extra);
            from(&vars)
        };
        for good in [
            "https://dl.example.net",
            "http://localhost:8788",
            "https://dl.example.net/",
        ] {
            assert!(with(good, &[]).is_ok(), "{good}");
        }
        for bad in [
            "dl.example.net",
            "javascript:alert(1)",
            "https://",
            "https://dl.example.net/files",
            "https://user@dl.example.net",
            "https://dl.example.net?x=1",
            "https://dl.example.net/#f",
            "https://dl.example.net:0",
            // Origins to `parse_origin`, not to a browser.
            "wss://dl.example.net",
            "ws://dl.example.net",
            // Never matched by a request, whose host is read without the dot.
            "https://dl.example.net.",
            "https://dl.example.net.:8443",
        ] {
            assert!(with(bad, &[]).is_err(), "{bad}");
        }
        assert!(with("https://dl.example.net:8443", &[]).is_ok());
        // Never the host of the relay, the app, the cards origin or the
        // secret form, whatever the scheme or port.
        let public = [
            ("PILL_LINK_PUBLIC_URL", "https://pill.link"),
            ("PILL_LINK_APP_URL", "https://app.pill.link/x"),
            ("PILL_LINK_CARDS_ORIGIN", "https://cards.example.org"),
            ("PILL_LINK_SECRETS_URL", "https://secrets.pill.link/form?x=1"),
        ];
        for own in [
            "https://PILL.link/",
            "http://pill.link",
            "https://app.pill.link",
            "http://app.pill.link",
            "https://Cards.example.org",
            "http://cards.example.org",
            "https://secrets.pill.link",
            "http://secrets.pill.link",
            "https://pill.link:8443",
            "https://app.pill.link:8443",
            "https://cards.example.org:8443",
            "https://secrets.pill.link:8443",
            "https://pill.link.",
        ] {
            assert!(with(own, &public).is_err(), "{own}");
        }
        assert!(with("https://dl.pill.link", &public).is_ok());
        // A loopback relay's own origin is where it listens.
        assert!(with("http://127.0.0.1:9000", &[]).is_err());
        assert!(with("http://127.0.0.1:9001", &[]).is_err());
        // However the other setting writes the host.
        for (name, other) in [
            ("PILL_LINK_PUBLIC_URL", "https://dl.example.net:8443"),
            ("PILL_LINK_PUBLIC_URL", "https://DL.example.net."),
            ("PILL_LINK_APP_URL", "https://user@dl.example.net/x"),
            ("PILL_LINK_SECRETS_URL", "http://dl.example.net:3000?y"),
        ] {
            assert!(
                with("https://dl.example.net", &[(name, other)]).is_err(),
                "{name}={other}"
            );
        }
    }

    #[test]
    fn the_authorize_origin_is_an_origin_of_its_own() {
        let with = |origin: &str, extra: &[(&str, &str)]| {
            let mut vars = vec![
                ("PILL_LINK_LISTEN", "127.0.0.1:9000"),
                ("PILL_LINK_MCP_AUTHORIZE_ORIGIN", origin),
            ];
            vars.extend_from_slice(extra);
            from(&vars)
        };
        for good in [
            "https://auth.example.net",
            "http://localhost:8788",
            "https://auth.example.net/",
        ] {
            assert!(with(good, &[]).is_ok(), "{good}");
        }
        for bad in [
            "auth.example.net",
            "https://auth.example.net/x",
            "https://user@auth.example.net",
            "wss://auth.example.net",
            "https://auth.example.net.",
            "http://127.0.0.1:9001",
        ] {
            assert!(with(bad, &[]).is_err(), "{bad}");
        }
        // Never on the host of anything else, whatever the scheme or port.
        for name in [
            "PILL_LINK_PUBLIC_URL",
            "PILL_LINK_APP_URL",
            "PILL_LINK_SECRETS_URL",
            "PILL_LINK_CARDS_ORIGIN",
            "PILL_LINK_DOWNLOADS_ORIGIN",
        ] {
            for other in ["https://auth.example.net", "http://AUTH.example.net:8443"] {
                let refused = with("https://auth.example.net", &[(name, other)]);
                assert!(refused.is_err(), "{name}={other}");
            }
            assert!(
                with("https://auth.example.net", &[(name, "https://other.example.net")]).is_ok(),
                "{name}"
            );
        }
    }

    #[test]
    fn the_downloads_redirect_is_1_or_0() {
        let read = |value: &str| {
            from(&[
                ("PILL_LINK_LISTEN", "127.0.0.1:0"),
                ("PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN", value),
            ])
            .map(|c| c.downloads_redirect_relay_origin)
        };
        for on in ["1", "true", " TRUE "] {
            assert_eq!(read(on), Ok(true), "{on}");
        }
        for off in ["", "0", "false"] {
            assert_eq!(read(off), Ok(false), "{off}");
        }
        for bad in ["yes", "on", "2"] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn debug_hides_the_metrics_token() {
        let c = from(&[
            ("PILL_LINK_METRICS_TOKEN", "supersecretmetricstoken"),
            ("PILL_LINK_LISTEN", "127.0.0.1:0"),
        ])
        .unwrap();
        let shown = format!("{c:?}");
        assert!(!shown.contains("supersecret"));
        assert!(shown.contains("<token set>"));
    }
}
