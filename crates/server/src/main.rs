//! `pill-link`: the relay server.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::ExitCode;
use std::time::Duration;

use pill_link_server::Config;
use tracing_subscriber::EnvFilter;

mod service;

const HELP: &str = "\
pill-link: a zero-knowledge relay for self-hosted Pill hubs

USAGE:
    pill-link              serve (settings from PILL_LINK_* variables)
    pill-link healthcheck  exit 0 when the relay on PILL_LINK_LISTEN answers /healthz
    pill-link service ...  run in the background: install, status, uninstall, print
                           (launchd on macOS, systemd --user on Linux; see `pill-link service --help`)
    pill-link version      print the version (also --version, -V)
    pill-link help         this help (also --help, -h)

SETTINGS (environment):
    PILL_LINK_LISTEN                 address to listen on (default 0.0.0.0:8080, or 0.0.0.0:$PORT)
    PILL_LINK_PUBLIC_URL             this relay's origin, e.g. https://pill.link; hubs sign it into
                                     their proof of key. Required unless listening on loopback.
    PILL_LINK_APP_URL                where /pair/{hub_id} sends browsers (the Pill web app)
    PILL_LINK_CLIENT_IP_HEADER       client address header set by a trusted proxy (e.g. fly-client-ip)
    PILL_LINK_METRICS_TOKEN          enables /metrics for `Authorization: Bearer <token>` (16+ chars)
    PILL_LINK_MAX_FRAME              largest frame payload in bytes (default 17408)
    PILL_LINK_WINDOW                 per-stream flow-control credit in bytes, >= max frame + 128 (default 65536)
    PILL_LINK_BUFFER_BUDGET          bytes queued for all peers at once (default 167772160)
    PILL_LINK_MAX_BUFFER_PER_HUB     bytes one hub's streams may queue at once (default 4194304)
    PILL_LINK_MAX_STREAMS_PER_HUB    (default 256)
    PILL_LINK_MAX_HUBS               (default 1000)
    PILL_LINK_MAX_HUBS_PER_IP        (default 8)
    PILL_LINK_MAX_PENDING_AUTH       hub sockets not yet authenticated (default 256)
    PILL_LINK_MAX_TUNNELS            (default 4000)
    PILL_LINK_MAX_TUNNELS_PER_IP     (default 128)
    PILL_LINK_MAX_CONNECTIONS        TCP connections of every kind (default 5500)
    PILL_LINK_MAX_CONNECTIONS_PER_IP TCP connections per address, before any request; 0 = off;
                                     not applied with PILL_LINK_CLIENT_IP_HEADER (default 256)
    PILL_LINK_IDLE_TIMEOUT_SECS      (default 300)
    PILL_LINK_PING_INTERVAL_SECS     (default 20)
    PILL_LINK_WRITE_TIMEOUT_SECS     (default 20)
    PILL_LINK_HEADER_TIMEOUT_SECS    time to send request headers (default 10)
    PILL_LINK_AUTH_TIMEOUT_SECS      (default 10)
    PILL_LINK_AUTH_MAX_SKEW_SECS     (default 120)
    PILL_LINK_SHUTDOWN_GRACE_SECS    (default 10)
    PILL_LINK_RATE_TUNNEL            per minute[/burst] per address (default 120/60)
    PILL_LINK_RATE_HUB_CONNECT       per minute[/burst] per address (default 30/10)
    PILL_LINK_RATE_HUB_TAKEOVER      per minute[/burst] per hub (default 12/6)
    PILL_LINK_RATE_STATUS            per minute[/burst] per address (default 60/20)
    PILL_LINK_RATE_STREAM_OPEN       per minute[/burst] per address per hub, 10x per hub (default 600/120)
    PILL_LINK_HSTS_INCLUDE_SUBDOMAINS  1 adds includeSubDomains to HSTS (default 0)
    PILL_LINK_LOG_FORMAT             text (default) or json
    RUST_LOG                         log filter (default info)
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None => serve(),
        Some("-h" | "--help" | "help") => {
            print!("{HELP}");
            ExitCode::SUCCESS
        }
        Some("-V" | "--version" | "version") => {
            println!("pill-link {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("healthcheck") => healthcheck(),
        Some("service") => service::main(&args[1..]),
        Some(other) => {
            eprintln!("pill-link: unknown argument {other:?}; see --help");
            ExitCode::from(2)
        }
    }
}

fn init_logs() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter).with_target(false);
    if std::env::var("PILL_LINK_LOG_FORMAT").is_ok_and(|f| f == "json") {
        builder.json().init();
    } else {
        builder.init();
    }
}

fn serve() -> ExitCode {
    init_logs();
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(err) => {
            tracing::error!("{err}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(err) => {
            tracing::error!(error = %err, "no runtime");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async move {
        let listener = tokio::net::TcpListener::bind(config.listen).await?;
        tracing::info!(addr = %listener.local_addr()?, version = env!("CARGO_PKG_VERSION"), "pill-link listening");
        pill_link_server::serve(listener, config, shutdown_signal()).await
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(error = %err, "relay stopped");
            ExitCode::FAILURE
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// A container health check with no curl: GET /healthz on the local port.
fn healthcheck() -> ExitCode {
    let port = Config::from_env().map(|c| c.listen.port()).unwrap_or(8080);
    if probe_healthz(port) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Whether a relay on 127.0.0.1:`port` answers `/healthz` with `"ok":true`.
fn probe_healthz(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let answer = (|| -> std::io::Result<String> {
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
        let mut answer = String::new();
        stream.take(64 * 1024).read_to_string(&mut answer)?;
        Ok(answer)
    })();
    matches!(answer, Ok(answer) if answer.starts_with("HTTP/1.1 200") && answer.contains("\"ok\":true"))
}
