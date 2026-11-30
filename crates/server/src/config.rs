//! The relay's settings, from the environment.

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use axum::http::HeaderName;
use pill_link_protocol::{DEFAULT_MAX_FRAME, DEFAULT_WINDOW, MIN_MAX_FRAME};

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
    /// Bytes in flight per stream and direction before the receiver grants
    /// more.
    pub window: u32,
    /// Streams open to one hub at once.
    pub max_streams_per_hub: u32,
    /// Hubs connected at once.
    pub max_hubs: usize,
    /// Device tunnels open at once, over all hubs.
    pub max_tunnels: usize,
    /// Device tunnels open at once from one address.
    pub max_tunnels_per_ip: usize,
    /// A stream that carries nothing for this long is closed.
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
    /// New streams to one hub.
    pub rate_stream_open: Rate,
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
    /// This relay's public origin, such as `https://pill.link`, for links
    /// it hands out. When unset, it is taken from the request.
    pub public_url: Option<String>,
    /// How long open connections get to close at shutdown.
    pub shutdown_grace: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([0, 0, 0, 0], 8080)),
            max_frame: DEFAULT_MAX_FRAME,
            window: DEFAULT_WINDOW,
            max_streams_per_hub: 256,
            max_hubs: 10_000,
            max_tunnels: 100_000,
            max_tunnels_per_ip: 128,
            idle_timeout: Duration::from_secs(300),
            ping_interval: Duration::from_secs(20),
            auth_timeout: Duration::from_secs(10),
            auth_max_skew: Duration::from_secs(120),
            rate_tunnel: Rate::new(120, 60),
            rate_hub_connect: Rate::new(30, 10),
            rate_hub_takeover: Rate::new(12, 6),
            rate_status: Rate::new(60, 20),
            rate_stream_open: Rate::new(600, 120),
            client_ip_header: None,
            metrics_token: None,
            app_url: None,
            public_url: None,
            shutdown_grace: Duration::from_secs(10),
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
            .field("idle_timeout", &self.idle_timeout)
            .field("ping_interval", &self.ping_interval)
            .field("auth_timeout", &self.auth_timeout)
            .field("auth_max_skew", &self.auth_max_skew)
            .field("client_ip_header", &self.client_ip_header)
            .field("metrics", &self.metrics_token.as_ref().map(|_| "<token set>"))
            .field("app_url", &self.app_url)
            .field("public_url", &self.public_url)
            .finish_non_exhaustive()
    }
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
        rate(
            "PILL_LINK_RATE_STREAM_OPEN",
            get("PILL_LINK_RATE_STREAM_OPEN"),
            &mut c.rate_stream_open,
        )?;
        if let Some(header) = get("PILL_LINK_CLIENT_IP_HEADER") {
            c.client_ip_header = Some(
                HeaderName::try_from(header.to_ascii_lowercase())
                    .map_err(|_| format!("PILL_LINK_CLIENT_IP_HEADER: not a header name: {header:?}"))?,
            );
        }
        c.metrics_token = get("PILL_LINK_METRICS_TOKEN");
        c.app_url = get("PILL_LINK_APP_URL").map(|u| u.trim_end_matches('/').to_owned());
        c.public_url = get("PILL_LINK_PUBLIC_URL").map(|u| u.trim_end_matches('/').to_owned());
        c.validate()?;
        Ok(c)
    }

    /// Checks the settings fit together.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_frame < MIN_MAX_FRAME || self.max_frame > 1024 * 1024 {
            return Err(format!("max_frame must be between {MIN_MAX_FRAME} and 1048576"));
        }
        if self.window < self.max_frame {
            return Err("window must be at least max_frame".into());
        }
        if self.max_streams_per_hub == 0 || self.max_hubs == 0 || self.max_tunnels == 0 || self.max_tunnels_per_ip == 0
        {
            return Err("stream, hub and tunnel limits must be more than 0".into());
        }
        if let Some(token) = &self.metrics_token
            && token.len() < 16
        {
            return Err("PILL_LINK_METRICS_TOKEN must be at least 16 characters".into());
        }
        for (name, url) in [
            ("PILL_LINK_APP_URL", &self.app_url),
            ("PILL_LINK_PUBLIC_URL", &self.public_url),
        ] {
            if let Some(url) = url
                && !(url.starts_with("https://") || url.starts_with("http://"))
            {
                return Err(format!("{name} must start with https:// or http://"));
            }
        }
        Ok(())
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
    fn defaults_are_valid() {
        let c = from(&[]).unwrap();
        assert_eq!(c.listen.port(), 8080);
        assert!(c.metrics_token.is_none());
    }

    #[test]
    fn variables_are_read() {
        let c = from(&[
            ("PILL_LINK_LISTEN", "127.0.0.1:9000"),
            ("PILL_LINK_MAX_FRAME", "32768"),
            ("PILL_LINK_IDLE_TIMEOUT_SECS", "1.5"),
            ("PILL_LINK_RATE_TUNNEL", "10/3"),
            ("PILL_LINK_RATE_STATUS", "5"),
            ("PILL_LINK_CLIENT_IP_HEADER", "Fly-Client-IP"),
            ("PILL_LINK_METRICS_TOKEN", "0123456789abcdef0123"),
            ("PILL_LINK_APP_URL", "https://app.example.com/"),
        ])
        .unwrap();
        assert_eq!(c.listen, "127.0.0.1:9000".parse().unwrap());
        assert_eq!(c.max_frame, 32768);
        assert_eq!(c.idle_timeout, Duration::from_millis(1500));
        assert_eq!(c.rate_tunnel, Rate::new(10, 3));
        assert_eq!(c.rate_status, Rate::new(5, 5));
        assert_eq!(c.client_ip_header.unwrap().as_str(), "fly-client-ip");
        assert_eq!(c.app_url.as_deref(), Some("https://app.example.com"));
    }

    #[test]
    fn port_is_read_when_listen_is_not() {
        assert_eq!(from(&[("PORT", "3000")]).unwrap().listen.port(), 3000);
    }

    #[test]
    fn bad_values_are_refused() {
        assert!(from(&[("PILL_LINK_MAX_FRAME", "100")]).is_err());
        assert!(from(&[("PILL_LINK_MAX_FRAME", "x")]).is_err());
        assert!(from(&[("PILL_LINK_WINDOW", "20000")]).is_err());
        assert!(from(&[("PILL_LINK_IDLE_TIMEOUT_SECS", "0")]).is_err());
        assert!(from(&[("PILL_LINK_METRICS_TOKEN", "short")]).is_err());
        assert!(from(&[("PILL_LINK_APP_URL", "javascript:alert(1)")]).is_err());
        assert!(from(&[("PILL_LINK_LISTEN", "nowhere")]).is_err());
    }

    #[test]
    fn debug_hides_the_metrics_token() {
        let c = from(&[("PILL_LINK_METRICS_TOKEN", "supersecretmetricstoken")]).unwrap();
        let shown = format!("{c:?}");
        assert!(!shown.contains("supersecret"));
        assert!(shown.contains("<token set>"));
    }
}
