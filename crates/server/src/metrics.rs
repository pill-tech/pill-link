//! Counters, rendered in the Prometheus text format. Nothing here names a
//! hub, a device or an address.

use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};

macro_rules! counters {
    ($($name:ident: $help:literal),* $(,)?) => {
        /// The relay's counters.
        #[derive(Default)]
        pub struct Metrics {
            $(#[doc = $help] pub $name: AtomicU64,)*
        }

        impl Metrics {
            fn write_counters(&self, out: &mut String) {
                $(
                    let _ = writeln!(out, "# HELP pill_link_{} {}", stringify!($name), $help);
                    let _ = writeln!(out, "# TYPE pill_link_{} counter", stringify!($name));
                    let _ = writeln!(out, "pill_link_{} {}", stringify!($name), self.$name.load(Ordering::Relaxed));
                )*
            }
        }
    };
}

counters! {
    hub_connections_total: "Hubs that proved their key and connected.",
    hub_auth_failures_total: "Hub connections refused at the challenge.",
    hub_takeovers_total: "Hub connections that replaced an older one of the same hub.",
    tunnels_total: "Device tunnels opened to a connected hub.",
    tunnels_refused_total: "Device tunnels refused (hub offline, limits).",
    frames_relayed_total: "Opaque data frames relayed, both directions.",
    bytes_relayed_total: "Opaque data bytes relayed, both directions.",
    rate_limited_total: "Requests refused by a rate limit.",
    oversized_frames_total: "Frames refused for exceeding max_frame.",
    idle_closed_total: "Streams closed after carrying nothing for too long.",
    protocol_errors_total: "Connections or streams closed for breaking the protocol.",
    hubs_refused_total: "Hub connections refused by a limit (relay full, per-address cap, sockets waiting to authenticate).",
    buffer_full_total: "Streams closed because the relay's buffer budget was spent.",
    queue_overflows_total: "Hubs dropped for leaving more queued than the relay allows.",
    write_timeouts_total: "Hubs or streams dropped because a write to them timed out.",
    ping_floods_total: "Connections or streams closed for pinging too often.",
    connections_refused_total: "TCP connections dropped at accept by the per-address cap.",
    pushes_total: "Pushes a provider took.",
    pushes_refused_total: "Pushes refused: bad requests, limits, or a provider's no.",
    cards_total: "Card requests passed to a hub.",
    cards_refused_total: "Card requests answered by the relay itself (hub offline or busy, bad request, timeouts).",
    card_unlocks_held_total: "Card unlocks held back by brute-force protection (429).",
    downloads_total: "Download requests passed to a hub.",
    downloads_redirected_total: "Download requests on the relay's own host sent on to the downloads origin (307).",
    mcp_total: "MCP requests passed to a hub.",
    mcp_refused_total: "MCP requests answered by the relay itself (hub offline or busy, bad request, limits, timeouts).",
    downloads_refused_total: "Download requests answered by the relay itself (hub offline or busy, bad request, too large, timeouts).",
}

impl Metrics {
    /// Adds one to a counter.
    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one relayed frame of `bytes`.
    pub fn relayed(&self, bytes: usize) {
        self.frames_relayed_total.fetch_add(1, Ordering::Relaxed);
        self.bytes_relayed_total.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// The text `/metrics` answers.
    pub fn render(&self, hubs_online: usize, tunnels_open: usize, buffered_bytes: usize) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# HELP pill_link_hubs_online Hubs connected now.");
        let _ = writeln!(out, "# TYPE pill_link_hubs_online gauge");
        let _ = writeln!(out, "pill_link_hubs_online {hubs_online}");
        let _ = writeln!(out, "# HELP pill_link_tunnels_open Device tunnels open now.");
        let _ = writeln!(out, "# TYPE pill_link_tunnels_open gauge");
        let _ = writeln!(out, "pill_link_tunnels_open {tunnels_open}");
        let _ = writeln!(
            out,
            "# HELP pill_link_buffered_bytes Bytes queued for hubs and devices now (with per-frame overhead)."
        );
        let _ = writeln!(out, "# TYPE pill_link_buffered_bytes gauge");
        let _ = writeln!(out, "pill_link_buffered_bytes {buffered_bytes}");
        self.write_counters(&mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_prometheus_text() {
        let m = Metrics::default();
        Metrics::inc(&m.hub_connections_total);
        m.relayed(100);
        let text = m.render(2, 3, 7);
        assert!(text.contains("pill_link_hubs_online 2\n"));
        assert!(text.contains("pill_link_tunnels_open 3\n"));
        assert!(text.contains("pill_link_buffered_bytes 7\n"));
        assert!(text.contains("pill_link_hub_connections_total 1\n"));
        assert!(text.contains("pill_link_bytes_relayed_total 100\n"));
        assert!(text.contains("# TYPE pill_link_frames_relayed_total counter\n"));
    }
}
