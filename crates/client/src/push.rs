//! A hub's pushes: sign a [`PushSendRequest`] and post it to the relay's
//! `POST /v1/push/send` (`docs/push-protocol.md`).
//!
//! The hub dials out over HTTPS, as it does for its rendezvous connection:
//! no webhook, nothing listening. The request carries only the opaque
//! envelope the hub sealed for the device; the relay, Apple and Google see
//! ciphertext. One request per connection (`Connection: close`), plain
//! HTTP/1.1 framing, so no HTTP client library is needed.

use std::time::Duration;

use pill_link_protocol::push::{MAX_PUSH_BODY, PUSH_PATH, sign_push};
use pill_link_protocol::{PushParams, PushSendRequest, PushSendResponse, unix_ms};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::url::relay_origin;
use crate::{ClientError, HubIdentity};

/// How long one push may take, connecting included.
pub const PUSH_TIMEOUT: Duration = Duration::from_secs(15);
/// The most of a relay's answer read.
const MAX_ANSWER: usize = 64 * 1024;

/// Signs pushes as a hub.
pub trait PushSigner {
    /// A push to the relay at `relay` (any address of it; its canonical
    /// origin is signed), with a fresh nonce, at `now_ms`.
    fn sign_push(&self, relay: &str, params: &PushParams, now_ms: u64) -> Result<PushSendRequest, ClientError>;
}

impl PushSigner for HubIdentity {
    fn sign_push(&self, relay: &str, params: &PushParams, now_ms: u64) -> Result<PushSendRequest, ClientError> {
        Ok(sign_push(self.signing_key(), &relay_origin(relay)?, params, now_ms))
    }
}

/// What the relay answered a push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushReply {
    /// The HTTP status: 200 when the provider took it.
    pub status: u16,
    /// The relay's answer.
    pub response: PushSendResponse,
    /// Seconds to wait before trying again, when the relay or provider said.
    pub retry_after: Option<u64>,
}

impl PushReply {
    /// Whether the provider took the push.
    pub fn delivered(&self) -> bool {
        self.status == 200 && self.response.ok
    }

    /// Whether the device token is dead and should be forgotten.
    pub fn drop_token(&self) -> bool {
        self.response.drop_token
    }
}

/// Signs `params` as `identity` and posts it to the relay at `relay`
/// (`https://pill.link`). A refusal or a provider error is a [`PushReply`]
/// with its status; only failing to reach the relay, or an answer that is
/// not the relay's, is an error.
pub async fn send_push(relay: &str, identity: &HubIdentity, params: &PushParams) -> Result<PushReply, ClientError> {
    let request = identity.sign_push(relay, params, unix_ms())?;
    post_push(relay, &request).await
}

/// Posts an already signed push.
pub async fn post_push(relay: &str, request: &PushSendRequest) -> Result<PushReply, ClientError> {
    let target = Target::parse(relay)?;
    let body = serde_json::to_vec(request).map_err(|e| ClientError::Protocol(e.to_string()))?;
    if body.len() > MAX_PUSH_BODY {
        return Err(ClientError::Protocol("push request over 8 KiB".into()));
    }
    let raw = tokio::time::timeout(PUSH_TIMEOUT, exchange(&target, &http_request(&target, &body)))
        .await
        .map_err(|_| ClientError::Timeout("sending a push"))??;
    parse_reply(&raw)
}

/// Where a push goes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    tls: bool,
    /// The host to connect to and check the certificate of (no brackets).
    host: String,
    port: u16,
    /// The Host header.
    authority: String,
    /// The path, base path included.
    path: String,
}

impl Target {
    fn parse(relay: &str) -> Result<Self, ClientError> {
        let relay = relay.trim().trim_end_matches('/');
        if relay.contains(['?', '#', ' ']) {
            return Err(ClientError::BadUrl(
                "an address has no query, fragment or spaces".into(),
            ));
        }
        let (scheme, rest) = relay
            .split_once("://")
            .ok_or_else(|| ClientError::BadUrl("no scheme".into()))?;
        let tls = match scheme.to_ascii_lowercase().as_str() {
            "https" | "wss" => true,
            "http" | "ws" => false,
            _ => return Err(ClientError::BadUrl(format!("unsupported scheme {scheme:?}"))),
        };
        let (authority, base) = match rest.find('/') {
            Some(at) => (&rest[..at], &rest[at..]),
            None => (rest, ""),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(ClientError::BadUrl("no host".into()));
        }
        let default_port = if tls { 443 } else { 80 };
        let (host, port) = if let Some(inside) = authority.strip_prefix('[') {
            let (host, after) = inside
                .split_once(']')
                .ok_or_else(|| ClientError::BadUrl("unclosed IPv6 address".into()))?;
            let port = match after.strip_prefix(':') {
                Some(port) => port,
                None if after.is_empty() => "",
                None => return Err(ClientError::BadUrl("bad port".into())),
            };
            (host, port)
        } else {
            match authority.rsplit_once(':') {
                Some((host, port)) => (host, port),
                None => (authority, ""),
            }
        };
        let port = if port.is_empty() {
            default_port
        } else {
            port.parse().map_err(|_| ClientError::BadUrl("bad port".into()))?
        };
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'_'))
        {
            return Err(ClientError::BadUrl("bad host".into()));
        }
        Ok(Self {
            tls,
            host: host.to_ascii_lowercase(),
            port,
            authority: authority.to_ascii_lowercase(),
            path: format!("{base}{PUSH_PATH}"),
        })
    }
}

fn http_request(target: &Target, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: pill-link-client/{}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        target.path,
        target.authority,
        env!("CARGO_PKG_VERSION"),
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

async fn exchange(target: &Target, request: &[u8]) -> Result<Vec<u8>, ClientError> {
    let tcp = TcpStream::connect((target.host.as_str(), target.port))
        .await
        .map_err(|e| ClientError::Connect(e.to_string()))?;
    let _ = tcp.set_nodelay(true);
    if target.tls {
        #[cfg(feature = "tls")]
        {
            let stream = tls_connect(tcp, &target.host).await?;
            return round_trip(stream, request).await;
        }
        #[cfg(not(feature = "tls"))]
        return Err(ClientError::BadUrl("https needs the tls feature".into()));
    }
    round_trip(tcp, request).await
}

#[cfg(feature = "tls")]
async fn tls_connect(tcp: TcpStream, host: &str) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ClientError> {
    use std::sync::{Arc, OnceLock};

    use rustls::pki_types::ServerName;

    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    crate::tls_init();
    let config = CONFIG
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let mut config = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            Arc::new(config)
        })
        .clone();
    let name = ServerName::try_from(host.to_owned()).map_err(|_| ClientError::BadUrl("bad host".into()))?;
    tokio_rustls::TlsConnector::from(config)
        .connect(name, tcp)
        .await
        .map_err(|e| ClientError::Connect(e.to_string()))
}

async fn round_trip<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, request: &[u8]) -> Result<Vec<u8>, ClientError> {
    stream
        .write_all(request)
        .await
        .map_err(|e| ClientError::Connect(e.to_string()))?;
    stream.flush().await.map_err(|e| ClientError::Connect(e.to_string()))?;
    let mut answer = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = match stream.read(&mut buf).await {
            Ok(n) => n,
            // A TLS peer that closes without close_notify: what came is the answer.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => 0,
            Err(e) => return Err(ClientError::Connect(e.to_string())),
        };
        if n == 0 {
            break;
        }
        answer.extend_from_slice(&buf[..n]);
        if answer.len() > MAX_ANSWER {
            return Err(ClientError::Protocol("relay answer too large".into()));
        }
        // Done once a whole answer is in, without waiting for the close.
        if complete(&answer) {
            break;
        }
    }
    Ok(answer)
}

/// An answer's status line and headers.
struct Head {
    status: u16,
    /// Lower-cased names.
    headers: Vec<(String, String)>,
    /// Where the body starts.
    body_at: usize,
}

/// The status, headers and where the body starts, once they are all in.
fn head(raw: &[u8]) -> Option<Head> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let text = std::str::from_utf8(&raw[..end]).ok()?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next()?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") {
        return None;
    }
    let status: u16 = parts.next()?.parse().ok()?;
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    Some(Head {
        status,
        headers,
        body_at: end + 4,
    })
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

fn is_chunked(headers: &[(String, String)]) -> bool {
    header(headers, "transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
}

/// Whether `raw` holds a whole answer (by its length or its last chunk).
fn complete(raw: &[u8]) -> bool {
    let Some(Head {
        headers,
        body_at: start,
        ..
    }) = head(raw)
    else {
        return false;
    };
    if is_chunked(&headers) {
        return dechunk(&raw[start..]).is_some();
    }
    match header(&headers, "content-length").and_then(|v| v.parse::<usize>().ok()) {
        Some(len) => raw.len() >= start + len,
        None => false,
    }
}

/// A chunked body, once its last chunk has arrived.
fn dechunk(mut body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = body.windows(2).position(|w| w == b"\r\n")?;
        let size_text = std::str::from_utf8(&body[..line_end]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        body = &body[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if body.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
}

fn parse_reply(raw: &[u8]) -> Result<PushReply, ClientError> {
    let Head {
        status,
        headers,
        body_at: start,
    } = head(raw).ok_or_else(|| ClientError::Protocol("not an HTTP answer".into()))?;
    let body = if is_chunked(&headers) {
        dechunk(&raw[start..]).ok_or_else(|| ClientError::Protocol("cut-off chunked answer".into()))?
    } else {
        let rest = &raw[start..];
        match header(&headers, "content-length").and_then(|v| v.parse::<usize>().ok()) {
            Some(len) if rest.len() >= len => rest[..len].to_vec(),
            Some(_) => return Err(ClientError::Protocol("cut-off answer".into())),
            None => rest.to_vec(),
        }
    };
    let response: PushSendResponse = serde_json::from_slice(&body).map_err(|_| match status {
        // Not the relay's JSON: a proxy, or a relay without push.
        404 | 405 => ClientError::Refused(status),
        _ => ClientError::Protocol(format!("answer {status} is not a push response")),
    })?;
    let retry_after = header(&headers, "retry-after").and_then(|v| v.parse().ok());
    Ok(PushReply {
        status,
        response,
        retry_after,
    })
}

#[cfg(test)]
mod tests {
    use pill_link_protocol::{PushEnvironment, PushPriority, PushProvider};

    use super::*;

    #[test]
    fn targets() {
        let t = Target::parse("https://Pill.Link/").unwrap();
        assert_eq!(
            t,
            Target {
                tls: true,
                host: "pill.link".into(),
                port: 443,
                authority: "pill.link".into(),
                path: "/v1/push/send".into()
            }
        );
        let t = Target::parse("http://127.0.0.1:8080").unwrap();
        assert_eq!(
            (t.tls, t.host.as_str(), t.port, t.authority.as_str()),
            (false, "127.0.0.1", 8080, "127.0.0.1:8080")
        );
        let t = Target::parse("wss://relay.example.com:8443/base").unwrap();
        assert_eq!((t.port, t.path.as_str()), (8443, "/base/v1/push/send"));
        let t = Target::parse("http://[::1]:9000").unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.authority.as_str()),
            ("::1", 9000, "[::1]:9000")
        );
        for bad in [
            "pill.link",
            "ftp://pill.link",
            "https://",
            "https:///x",
            "https://a?b",
            "https://u@pill.link",
            "https://pill.link:x",
            "https://[::1",
            "https://pill.link:70000",
        ] {
            assert!(Target::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_request_is_plain_http_1_1() {
        let t = Target::parse("https://pill.link").unwrap();
        let text = String::from_utf8(http_request(&t, b"{}")).unwrap();
        assert!(text.starts_with("POST /v1/push/send HTTP/1.1\r\nHost: pill.link\r\n"));
        assert!(text.contains("\r\nContent-Type: application/json\r\n"));
        assert!(text.contains("\r\nContent-Length: 2\r\n"));
        assert!(text.contains("\r\nConnection: close\r\n"));
        assert!(text.ends_with("\r\n\r\n{}"));
    }

    #[test]
    fn answers_by_length_chunked_or_to_close() {
        let by_length = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        assert!(complete(by_length));
        let reply = parse_reply(by_length).unwrap();
        assert!(reply.delivered());
        assert!(!complete(&by_length[..by_length.len() - 1]));

        let chunked = b"HTTP/1.1 410 Gone\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n{\"ok\":false,\"err\r\n26\r\nor\":\"invalid_token\",\"drop_token\":true}\r\n0\r\n\r\n";
        assert!(complete(chunked));
        let reply = parse_reply(chunked).unwrap();
        assert_eq!(reply.status, 410);
        assert!(reply.drop_token());
        assert!(!reply.delivered());
        assert!(!complete(&chunked[..chunked.len() - 5]));

        let to_close =
            b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\n\r\n{\"ok\":false,\"error\":\"rate_limited\"}";
        assert!(!complete(to_close));
        let reply = parse_reply(to_close).unwrap();
        assert_eq!(reply.retry_after, Some(30));
        assert_eq!(reply.response.error.as_deref(), Some("rate_limited"));
    }

    #[test]
    fn answers_that_are_not_the_relays() {
        assert!(matches!(parse_reply(b"garbage"), Err(ClientError::Protocol(_))));
        assert!(matches!(
            parse_reply(b"HTTP/1.1 404 Not Found\r\nContent-Length: 10\r\n\r\nnot found\n"),
            Err(ClientError::Refused(404))
        ));
        assert!(matches!(
            parse_reply(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{}"),
            Err(ClientError::Protocol(_))
        ));
        assert!(matches!(
            parse_reply(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 4\r\n\r\n<h1>"),
            Err(ClientError::Protocol(_))
        ));
    }

    #[test]
    fn a_hub_signs_for_its_relays_canonical_origin() {
        let identity = HubIdentity::from_secret_bytes(&[5; 32]);
        let params = PushParams {
            provider: PushProvider::Apns,
            environment: PushEnvironment::Sandbox,
            priority: PushPriority::Silent,
            ttl_secs: 60,
            device_token: "ab".repeat(32),
            ciphertext: vec![7; 64],
            collapse_id: None,
            topic: None,
        };
        let request = identity.sign_push("wss://Pill.Link:443/", &params, 1_000).unwrap();
        assert_eq!(request.origin, "https://pill.link");
        assert_eq!(request.hub_key, identity.hub_key().to_string());
        let verified = request.verify("https://pill.link", 1_000).unwrap();
        assert_eq!(verified.hub_id, identity.hub_id());
        assert!(identity.sign_push("pill.link", &params, 1_000).is_err());
    }
}
