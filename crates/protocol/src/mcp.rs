//! The remote MCP bridge: a hub's MCP server, reached over plain HTTPS
//! through its relay connection.
//!
//! `https://<relay>/mcp/<hub_id>` is the Streamable HTTP endpoint an agent
//! that has no shell of its own (only "add a remote MCP server") connects
//! to, with the OAuth endpoints below it (`/mcp/<hub_id>/oauth/…`) and the
//! two discovery documents (RFC 8414, RFC 9728) at the relay's root,
//! `/.well-known/oauth-{authorization-server,protected-resource}/mcp/<hub_id>`.
//! The relay takes the hub id out of the path and passes the rest on
//! ([`parse_mcp_path`]), so the hub sees the paths it serves directly
//! (`/mcp`, `/mcp/oauth/token`, `/.well-known/…/mcp`).
//!
//! On the wire a request is a card stream: `CardOpen` with a
//! [`CardRequestHead`] (an empty `token`), answered with `CardHead` and
//! `Data` frames. Only a request body past [`MAX_CARD_BODY`] differs: what
//! `CardOpen` cannot hold follows as `Data` frames, within the hub's credit,
//! up to the length the head's `content-length` gives
//! ([`CardRequestHead::mcp_body_len`]). A hub opts in with [`MCP_QUERY`],
//! apart from cards and downloads.
//!
//! The authorization page (`/mcp/<hub_id>/oauth/authorize`), the one route a
//! person sees, is served on an origin of its own, as cards and downloads
//! are; with none, it is off unless the relay opts in to serving it itself.
//!
//! Not end-to-end encrypted: the relay passes on the caller's
//! `Authorization` and both bodies in the clear, as any HTTPS proxy would,
//! and neither stores nor logs them. `docs/protocol.md` ("MCP") is the full
//! specification; the Cloudflare relay (`cf/src/mcp.ts`) follows it byte for
//! byte.

use crate::card::{CardRequestHead, CardResponseHead, MAX_CARD_BODY, is_asset_segment, is_csp_origin, is_plain_length};
use crate::download::{DOWNLOAD_CSP, download_content_type, is_plain_value};
use crate::origin::canonical_origin;

/// The prefix of an MCP path, before the hub id.
pub const MCP_PATH_PREFIX: &str = "/mcp/";
/// The query a hub adds to its connect URL to take MCP requests.
pub const MCP_QUERY: &str = "mcp=1";
/// The largest request body passed on (`POST` only): 4 MiB.
pub const MAX_MCP_BODY: usize = 4 * 1024 * 1024;
/// The most an answer's body may carry before the relay cuts it: 16 MiB.
pub const MAX_MCP_RESPONSE: u64 = 16 * 1024 * 1024;
/// The longest query passed on, without its `?`: an authorization request
/// (a signed client id, a redirect URI, PKCE, a state) outgrows a card's.
pub const MAX_MCP_QUERY: usize = 8192;
/// How long the hub has to send an answer's head, in milliseconds, once it
/// has the whole request: longer than a card's, for a tool call answered as
/// one JSON body or a pairing waiting for a tap.
pub const MCP_HEAD_TIMEOUT_MS: u64 = 60_000;
/// The request bodies past [`MAX_CARD_BODY`] on their way to one hub at
/// once; past it: 503 busy.
pub const MAX_MCP_UPLOADS: usize = 8;
/// Of those, from one address (IPv4, or IPv6 /64; twice that per /56 and
/// four times per /48); past it: 429.
pub const MAX_MCP_UPLOADS_PER_ADDRESS: usize = 2;
/// How long what follows `CardOpen` of a body may take to arrive in all,
/// however steadily it trickles, in milliseconds (408).
pub const MCP_UPLOAD_TIMEOUT_MS: u64 = 60_000;
/// The most segments under `/mcp/<hub_id>/`.
const MAX_MCP_SEGMENTS: usize = 16;

/// The head's `path` of the MCP endpoint itself; everything under it is
/// `/mcp/…`. Disjoint from every card and download subpath.
pub const MCP_SUBPATH: &str = "/mcp";
/// The head's `path` of the one page a person sees: the OAuth
/// authorization page.
pub const MCP_AUTHORIZE: &str = "/mcp/oauth/authorize";
/// Where the discovery documents live, before `/mcp/<hub_id>`.
pub const MCP_DISCOVERY: &[&str] = &[
    "/.well-known/oauth-authorization-server",
    "/.well-known/oauth-protected-resource",
];

/// Request headers a relay passes to the hub (lowercase, in this order).
/// `authorization` among them: the hub checks it, the relay never does.
/// Never a cookie or a referrer, nor what a proxy in front added.
pub const MCP_REQUEST_HEADERS: &[&str] = &[
    "accept",
    "accept-language",
    "authorization",
    "content-type",
    "last-event-id",
    "mcp-method",
    "mcp-name",
    "mcp-protocol-version",
    "mcp-session-id",
    "origin",
    "user-agent",
];
/// The answer headers passed on as the hub wrote them (the first of each,
/// but every `www-authenticate`), besides `content-type` and `location`,
/// which are checked.
pub const MCP_ANSWER_HEADERS: &[&str] = &[
    "allow",
    "content-language",
    "content-length",
    "mcp-protocol-version",
    "mcp-session-id",
    "retry-after",
    "www-authenticate",
];

/// The headers every answer a browser's script may read carries (lowercase
/// names): any origin, never with credentials of the browser's own. The
/// authorization page has none: only a navigation may open it.
pub const MCP_CORS_HEADERS: &[(&str, &str)] = &[
    ("access-control-allow-origin", "*"),
    (
        "access-control-expose-headers",
        "Mcp-Protocol-Version, Mcp-Session-Id, Retry-After, WWW-Authenticate",
    ),
];
/// `access-control-allow-headers` on a preflight's answer.
pub const MCP_CORS_ALLOW_HEADERS: &str =
    "Accept, Authorization, Content-Type, Last-Event-ID, Mcp-Method, Mcp-Name, Mcp-Protocol-Version, Mcp-Session-Id";
/// `access-control-max-age` on a preflight's answer, in seconds.
pub const MCP_CORS_MAX_AGE: &str = "86400";

/// The security headers on every MCP answer, the relay's own included
/// (lowercase names), besides `content-security-policy` ([`mcp_csp`]); HSTS
/// is added as on every route.
pub const MCP_SECURITY_HEADERS: &[(&str, &str)] = &[
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("x-robots-tag", "noindex, nofollow"),
    ("cache-control", "no-store"),
];

/// What an MCP path is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpRoute {
    /// The MCP endpoint, and anything below it but the authorization page.
    Endpoint,
    /// `/mcp/<hub_id>/oauth/authorize`: the page a person approves on.
    Authorize,
    /// A discovery document.
    Discovery,
}

impl McpRoute {
    /// Whether this route takes `method` (`OPTIONS` aside: a preflight, which
    /// the relay answers itself).
    pub fn allows(self, method: &str) -> bool {
        match self {
            McpRoute::Endpoint => matches!(method, "GET" | "POST" | "DELETE"),
            McpRoute::Authorize => matches!(method, "GET" | "POST"),
            McpRoute::Discovery => matches!(method, "GET" | "HEAD"),
        }
    }

    /// The `Allow` header for a 405, and a preflight's
    /// `access-control-allow-methods`.
    pub fn allow_header(self) -> &'static str {
        match self {
            McpRoute::Endpoint => "GET, POST, DELETE, OPTIONS",
            McpRoute::Authorize => "GET, POST",
            McpRoute::Discovery => "GET, HEAD, OPTIONS",
        }
    }

    /// Whether scripts of other origins may read it ([`MCP_CORS_HEADERS`]).
    pub fn cors(self) -> bool {
        self != McpRoute::Authorize
    }
}

/// An MCP path, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpPath<'a> {
    /// The hub id segment, checked as a `HubId`.
    pub hub_id: &'a str,
    /// The head's `path`: the request's, without the hub id.
    pub path: String,
    /// What it is for.
    pub route: McpRoute,
}

/// Whether `path` is an MCP route, valid or not.
pub fn is_mcp_route(path: &str) -> bool {
    path == MCP_SUBPATH
        || path.starts_with(MCP_PATH_PREFIX)
        || MCP_DISCOVERY
            .iter()
            .any(|base| path.strip_prefix(base).is_some_and(|rest| rest.starts_with('/')))
}

/// Parses a raw (undecoded) request path: `/mcp/<hub_id>`,
/// `/mcp/<hub_id>/<segments>` (each as an asset segment under cards) or
/// `/.well-known/oauth-…/mcp/<hub_id>`. `None` for anything else: 404, and
/// the hub is never asked.
pub fn parse_mcp_path(path: &str) -> Option<McpPath<'_>> {
    let hub = |id: &str| crate::HubId::parse(id).is_ok();
    for base in MCP_DISCOVERY {
        if let Some(rest) = path.strip_prefix(base) {
            let hub_id = rest.strip_prefix(MCP_PATH_PREFIX).filter(|id| hub(id))?;
            return Some(McpPath {
                hub_id,
                path: format!("{base}{MCP_SUBPATH}"),
                route: McpRoute::Discovery,
            });
        }
    }
    let rest = path.strip_prefix(MCP_PATH_PREFIX)?;
    let (hub_id, below) = rest.split_once('/').unwrap_or((rest, ""));
    if !hub(hub_id) {
        return None;
    }
    let path = if below.is_empty() {
        MCP_SUBPATH.to_owned()
    } else {
        if below.split('/').count() > MAX_MCP_SEGMENTS || !below.split('/').all(is_asset_segment) {
            return None;
        }
        format!("{MCP_PATH_PREFIX}{below}")
    };
    let route = if path == MCP_AUTHORIZE {
        McpRoute::Authorize
    } else {
        McpRoute::Endpoint
    };
    Some(McpPath { hub_id, path, route })
}

impl CardRequestHead {
    /// Whether this request is for the hub's MCP server, not a card or a
    /// download.
    pub fn is_mcp(&self) -> bool {
        self.path == MCP_SUBPATH
            || self.path.starts_with(MCP_PATH_PREFIX)
            || MCP_DISCOVERY
                .iter()
                .any(|base| self.path.strip_prefix(base) == Some(MCP_SUBPATH))
    }

    /// The whole length of an MCP request's body, which the relay counted
    /// and wrote as the head's one `content-length` (never the caller's).
    /// `Some(0)` when there is none; `None` when it is malformed or more
    /// than [`MAX_MCP_BODY`].
    pub fn mcp_body_len(&self) -> Option<usize> {
        let Some((_, value)) = self.headers.iter().find(|(name, _)| name == "content-length") else {
            return Some(0);
        };
        is_plain_length(value)
            .then(|| value.parse().ok())
            .flatten()
            .filter(|n| *n <= MAX_MCP_BODY)
    }
}

/// How much of a body of `total` bytes goes in `CardOpen`; the rest follows
/// as `Data` frames.
pub fn mcp_opening(total: usize) -> usize {
    total.min(MAX_CARD_BODY)
}

/// The `Content-Security-Policy` on an MCP answer. Nothing a hub sends here
/// may load, run or be framed: these are answers for programs.
///
/// The authorization page alone (served at `origin`) may be styled, show
/// inline images and post a form back to itself. No script runs in it
/// (`default-src 'none'`); `allow-scripts` is there because a sandbox without
/// it also ignores `<meta http-equiv="refresh">`, which the page polls with.
/// The sandbox gives it an opaque origin.
pub fn mcp_csp(route: McpRoute, origin: &str, hub_id: &str) -> String {
    if route != McpRoute::Authorize || !is_csp_origin(origin) || crate::HubId::parse(hub_id).is_err() {
        return DOWNLOAD_CSP.to_owned();
    }
    format!(
        "sandbox allow-forms allow-scripts allow-top-navigation-to-custom-protocols; default-src 'none'; \
         style-src 'unsafe-inline'; img-src data:; base-uri 'none'; \
         form-action {origin}{MCP_PATH_PREFIX}{hub_id}/oauth/authorize; frame-ancestors 'none'"
    )
}

/// The `Content-Type` an MCP answer goes out with. HTML only as the
/// authorization page's; elsewhere anything a browser may render or run is
/// opaque ([`download_content_type`]).
pub fn mcp_content_type(route: McpRoute, value: &str) -> String {
    let essence = value.split(';').next().unwrap_or("").trim_matches([' ', '\t']);
    if route == McpRoute::Authorize && essence.eq_ignore_ascii_case("text/html") {
        return "text/html; charset=utf-8".to_owned();
    }
    download_content_type(Some(value))
}

/// The schemes an authorization page may never send a browser to: those that
/// run or read something in it, and handlers of the system's own that are
/// known to. An app's own callback scheme is any other.
const REFUSED_SCHEMES: &[&str] = &[
    "about",
    "blob",
    "chrome",
    "chrome-extension",
    "data",
    "edge",
    "file",
    "filesystem",
    "ftp",
    "intent",
    "jar",
    "javascript",
    "livescript",
    "mocha",
    "moz-extension",
    "ms-appinstaller",
    "ms-msdt",
    "safari-extension",
    "search-ms",
    "smb",
    "vbscript",
    "view-source",
    "ws",
    "wss",
];

/// A canonical origin without its host's trailing dot (`host.` is `host`,
/// fully qualified).
fn undotted(origin: &str) -> String {
    origin.strip_suffix('.').unwrap_or(origin).replacen(".:", ":", 1)
}

/// `to` (a path, with any query and fragment) when it is the authorization
/// page of `hub_id` itself.
fn own_page(to: &str, hub_id: &str) -> Option<String> {
    let own = parse_mcp_path(to.split(['?', '#']).next()?)?;
    (own.route == McpRoute::Authorize && own.hub_id == hub_id).then(|| to.to_owned())
}

/// Whether a canonical origin is `http:` on this machine.
fn is_loopback(origin: &str) -> bool {
    origin.strip_prefix("http://").is_some_and(|authority| {
        ["localhost", "127.0.0.1", "[::1]"].iter().any(|host| {
            authority
                .strip_prefix(host)
                .is_some_and(|port| port.is_empty() || port.starts_with(':'))
        })
    })
}

/// A hub's `location` value on its authorization page, served at `origin`,
/// or `None` when it must be dropped. OAuth sends the browser back to the
/// client, so it may leave the relay: to an `https:` URL, `http:` on this
/// machine (`localhost`, `127.0.0.1`, `[::1]`), or an app's own scheme. On
/// `origin` itself, however it is written, only to the same page (as an
/// absolute path, or a full URL, going out as the path alone). Visible ASCII
/// only, no backslash, no user info. No other route may redirect.
pub fn mcp_location(value: &str, origin: &str, hub_id: &str) -> Option<String> {
    let to = value.trim_matches([' ', '\t']);
    if to.is_empty() || !to.bytes().all(|b| b.is_ascii_graphic() && b != b'\\') {
        return None;
    }
    if to.starts_with('/') {
        return own_page(to, hub_id);
    }
    let (scheme, rest) = to.split_once(':')?;
    let scheme = scheme.to_ascii_lowercase();
    let mut letters = scheme.bytes();
    if !letters.next().is_some_and(|b| b.is_ascii_lowercase())
        || !letters.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    if scheme != "https" && scheme != "http" {
        return (!REFUSED_SCHEMES.contains(&scheme.as_str())).then(|| to.to_owned());
    }
    // None for user info, no host, and a host a browser would decode first
    // (`pill%2elink`).
    let at = canonical_origin(to).ok()?;
    if undotted(&at) == undotted(origin) {
        let rest = rest.strip_prefix("//")?;
        let path = rest.find(['/', '?', '#']).map_or("", |at| &rest[at..]);
        return own_page(path, hub_id);
    }
    (scheme == "https" || is_loopback(&at)).then(|| to.to_owned())
}

/// A hub's MCP head the relay refuses before any of the body: its
/// `content-length` is past [`MAX_MCP_RESPONSE`] (502, and the stream ends
/// with 4029).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpTooLarge;

/// The headers a hub's MCP answer goes out with, before the relay's own
/// ([`MCP_SECURITY_HEADERS`], [`mcp_csp`], [`MCP_CORS_HEADERS`]): those of
/// [`MCP_ANSWER_HEADERS`] with a plain value, in the hub's order, then
/// `content-type` ([`mcp_content_type`], only when the hub gave one) and, on
/// the authorization page, `location` ([`mcp_location`]). Nothing else: no
/// cookie, cache rule, encoding, CORS header or `x-pill-*`.
pub fn mcp_answer_headers(
    head: &CardResponseHead,
    route: McpRoute,
    origin: &str,
    hub_id: &str,
) -> Result<Vec<(String, String)>, McpTooLarge> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut content_type = None;
    let mut location = None;
    for (name, value) in &head.headers {
        let name = name.to_ascii_lowercase();
        let value = value.trim_matches([' ', '\t']);
        match name.as_str() {
            "content-type" => {
                content_type.get_or_insert(value);
            }
            "location" if route == McpRoute::Authorize => {
                if location.is_none() {
                    location = mcp_location(value, origin, hub_id);
                }
            }
            _ if MCP_ANSWER_HEADERS.contains(&name.as_str()) => {
                let repeats = name != "www-authenticate" && out.iter().any(|(n, _)| *n == name);
                if repeats || value.is_empty() || !is_plain_value(value) {
                    continue;
                }
                if name == "content-length" {
                    if !is_plain_length(value) {
                        continue;
                    }
                    if !value.parse::<u64>().is_ok_and(|n| n <= MAX_MCP_RESPONSE) {
                        return Err(McpTooLarge);
                    }
                }
                out.push((name, value.to_owned()));
            }
            _ => {}
        }
    }
    if let Some(value) = content_type {
        out.push(("content-type".to_owned(), mcp_content_type(route, value)));
    }
    if let Some(to) = location {
        out.push(("location".to_owned(), to));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HUB: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const RELAY: &str = "https://pill.link";

    fn parsed(path: &str) -> Option<(String, McpRoute)> {
        parse_mcp_path(path).map(|p| {
            assert_eq!(p.hub_id, HUB);
            (p.path, p.route)
        })
    }

    fn request(path: &str, headers: &[(&str, &str)]) -> CardRequestHead {
        CardRequestHead {
            method: "POST".into(),
            token: String::new(),
            path: path.into(),
            query: String::new(),
            origin: RELAY.into(),
            headers: headers.iter().map(|(n, v)| ((*n).into(), (*v).into())).collect(),
        }
    }

    fn answer(pairs: &[(&str, &str)]) -> CardResponseHead {
        CardResponseHead {
            headers: pairs.iter().map(|(n, v)| ((*n).into(), (*v).into())).collect(),
        }
    }

    #[test]
    fn paths_lose_their_hub_id() {
        for (path, head, route) in [
            (format!("/mcp/{HUB}"), "/mcp", McpRoute::Endpoint),
            (format!("/mcp/{HUB}/"), "/mcp", McpRoute::Endpoint),
            (format!("/mcp/{HUB}/sse"), "/mcp/sse", McpRoute::Endpoint),
            (
                format!("/mcp/{HUB}/oauth/token"),
                "/mcp/oauth/token",
                McpRoute::Endpoint,
            ),
            (
                format!("/mcp/{HUB}/oauth/register"),
                "/mcp/oauth/register",
                McpRoute::Endpoint,
            ),
            (
                format!("/mcp/{HUB}/oauth/authorize"),
                MCP_AUTHORIZE,
                McpRoute::Authorize,
            ),
            // Not the authorization page as the relay reads it: no HTML.
            (
                format!("/mcp/{HUB}/oauth/%61uthorize"),
                "/mcp/oauth/%61uthorize",
                McpRoute::Endpoint,
            ),
            (
                format!("/.well-known/oauth-authorization-server/mcp/{HUB}"),
                "/.well-known/oauth-authorization-server/mcp",
                McpRoute::Discovery,
            ),
            (
                format!("/.well-known/oauth-protected-resource/mcp/{HUB}"),
                "/.well-known/oauth-protected-resource/mcp",
                McpRoute::Discovery,
            ),
        ] {
            assert_eq!(parsed(&path), Some((head.to_owned(), route)), "{path}");
            assert!(is_mcp_route(&path), "{path}");
            let head = request(head, &[]);
            assert!(head.is_mcp() && !head.is_download(), "{path}");
        }
    }

    #[test]
    fn other_paths_are_refused() {
        let long = "x/".repeat(16) + "y";
        for bad in [
            "/mcp".to_owned(),
            "/mcp/".to_owned(),
            "/mcp/short".to_owned(),
            format!("/mcp/{}", "A".repeat(32)),
            format!("/mcp/{HUB}//"),
            format!("/mcp/{HUB}/a/"),
            format!("/mcp/{HUB}/../x"),
            format!("/mcp/{HUB}/%2e%2e/x"),
            format!("/mcp/{HUB}/a%2fb"),
            format!("/mcp/{HUB}/a%00"),
            format!("/mcp/{HUB}/{long}"),
            "/.well-known/oauth-protected-resource/".to_owned(),
            "/.well-known/oauth-protected-resource/mcp".to_owned(),
            format!("/.well-known/oauth-protected-resource/{HUB}"),
            format!("/.well-known/oauth-protected-resource/mcp/{HUB}/"),
            format!("/.well-known/oauth-protected-resource/mcp/{HUB}/x"),
        ] {
            assert_eq!(parse_mcp_path(&bad), None, "{bad}");
            assert!(is_mcp_route(&bad), "{bad}");
        }
        for other in [
            "/",
            "/mcpx",
            "/c/x",
            "/.well-known/assetlinks.json",
            "/.well-known/oauth-protected-resource",
        ] {
            assert!(!is_mcp_route(other), "{other}");
        }
        for path in ["/", "/d", "/d/app.zip", "/unlock", "/assets/mcp", "/mcpx"] {
            assert!(!request(path, &[]).is_mcp(), "{path}");
        }
    }

    #[test]
    fn methods_by_route() {
        use McpRoute::{Authorize, Discovery, Endpoint};
        for (method, takes) in [
            ("GET", [true, true, true]),
            ("POST", [true, true, false]),
            ("DELETE", [true, false, false]),
            ("HEAD", [false, false, true]),
            ("PUT", [false, false, false]),
            ("OPTIONS", [false, false, false]),
        ] {
            assert_eq!(
                [Endpoint, Authorize, Discovery].map(|r| r.allows(method)),
                takes,
                "{method}"
            );
        }
        assert!(Endpoint.cors() && Discovery.cors() && !Authorize.cors());
        assert!(!Authorize.allow_header().contains("OPTIONS"));
    }

    #[test]
    fn a_body_length_is_the_relays_count() {
        let len = |v: &str| request("/mcp", &[("content-length", v)]).mcp_body_len();
        assert_eq!(request("/mcp", &[]).mcp_body_len(), Some(0));
        assert_eq!(len("4194304"), Some(MAX_MCP_BODY));
        for bad in ["4194305", "", "-1", "1x", "99999999999999999999"] {
            assert_eq!(len(bad), None, "{bad:?}");
        }
        assert_eq!(mcp_opening(10), 10);
        assert_eq!(mcp_opening(MAX_MCP_BODY), MAX_CARD_BODY);
    }

    #[test]
    fn only_the_authorization_page_is_html_and_no_page_runs_scripts() {
        let strict = mcp_csp(McpRoute::Endpoint, RELAY, HUB);
        assert_eq!(strict, DOWNLOAD_CSP);
        assert_eq!(mcp_csp(McpRoute::Discovery, RELAY, HUB), strict);
        assert_eq!(mcp_csp(McpRoute::Authorize, "invalid:X", HUB), strict);
        assert_eq!(mcp_csp(McpRoute::Authorize, RELAY, "x; script-src *"), strict);
        assert_eq!(
            mcp_csp(McpRoute::Authorize, RELAY, HUB),
            format!(
                "sandbox allow-forms allow-scripts allow-top-navigation-to-custom-protocols; default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action https://pill.link/mcp/{HUB}/oauth/authorize; frame-ancestors 'none'"
            )
        );
        let html = "Text/HTML; charset=utf-16";
        assert_eq!(mcp_content_type(McpRoute::Authorize, html), "text/html; charset=utf-8");
        for (route, value, out) in [
            (McpRoute::Endpoint, html, "application/octet-stream"),
            (McpRoute::Discovery, html, "application/octet-stream"),
            (McpRoute::Authorize, "image/svg+xml", "application/octet-stream"),
            (McpRoute::Endpoint, "text/event-stream", "text/event-stream"),
            (McpRoute::Endpoint, "application/json", "application/json"),
        ] {
            assert_eq!(mcp_content_type(route, value), out, "{value}");
        }
    }

    #[test]
    fn redirects_leave_only_for_a_client() {
        for (to, out) in [
            ("https://claude.ai/api/mcp/auth_callback?code=a&state=b", None),
            ("http://localhost:3118/callback?code=a", None),
            ("http://127.0.0.1/cb", None),
            ("http://[::1]:9/cb", None),
            ("cursor://anysphere.cursor-retrieval/oauth/cb?code=a", None),
            ("com.example.agent:/oauth2redirect?code=a", None),
            ("https://pill.link.example/cb", None),
            ("https://pill.link:8443/cb", None),
            (
                "HTTPS://Pill.Link.:443/mcp/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/oauth/authorize?r=1",
                Some("/mcp/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/oauth/authorize?r=1"),
            ),
            (
                "https://pill.link/mcp/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/oauth/authorize?r=1",
                Some("/mcp/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/oauth/authorize?r=1"),
            ),
            ("/mcp/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/oauth/authorize?r=1", None),
        ] {
            assert_eq!(mcp_location(to, RELAY, HUB).as_deref(), Some(out.unwrap_or(to)), "{to}");
        }
        for bad in [
            "",
            "authorize?r=1",
            "//evil.example",
            "/pair/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "https://pill.link/pair/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "HTTPS://pill.link/pair/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "https://pill.link:443/pair/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "https://PILL.link./pair/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "https://pill.link.:443/pair/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "https://pill%2elink/pair/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "https://pill.link",
            "https://pill.link?x=/mcp/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/oauth/authorize",
            "http://pill.link/pair/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "/mcp/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "/mcp/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/oauth/token",
            "https://pill.link/mcp/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/oauth/token",
            "https://pill.link:443/mcp/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/oauth/authorize",
            "/mcp/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/oauth/authorize",
            "/mcp/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/../../pair/x",
            "/.well-known/oauth-protected-resource/mcp/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "http://evil.example/cb",
            "http://localhost.evil.example/cb",
            "http://localhost@evil.example/cb",
            "https://good.example@evil.example/cb",
            "https:/evil.example",
            "https://",
            "https:evil.example",
            "javascript:alert(1)",
            "JavaScript:alert(1)",
            "data:text/html,x",
            "blob:https://pill.link/x",
            "view-source:https://pill.link",
            "https://a.example\\@b.example",
            "https://a.example/é",
            "1x://a",
            "a b://c",
        ] {
            assert_eq!(mcp_location(bad, RELAY, HUB), None, "{bad:?}");
        }
        for scheme in REFUSED_SCHEMES {
            for to in [format!("{scheme}://x"), format!("{}:x", scheme.to_uppercase())] {
                assert_eq!(mcp_location(&to, RELAY, HUB), None, "{to}");
            }
        }
    }

    #[test]
    fn answers_are_filtered() {
        let hub = answer(&[
            ("Content-Type", "application/json"),
            ("Mcp-Session-Id", "s1"),
            ("mcp-session-id", "s2"),
            ("WWW-Authenticate", "Bearer resource_metadata=\"https://pill.link/x\""),
            ("www-authenticate", "Basic"),
            ("Content-Length", "12"),
            ("Set-Cookie", "a=b"),
            ("Cache-Control", "public, max-age=99"),
            ("Access-Control-Allow-Origin", "https://evil.example"),
            ("Access-Control-Allow-Credentials", "true"),
            ("Content-Security-Policy", "default-src *"),
            ("Location", "https://claude.ai/cb"),
            ("Link", "<x>; rel=preload"),
            ("X-Pill-Anything", "1"),
            ("Retry-After", "5\u{e9}"),
        ]);
        let names = |route| -> Vec<(String, String)> { mcp_answer_headers(&hub, route, RELAY, HUB).unwrap() };
        let own = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs.iter().map(|(n, v)| ((*n).into(), (*v).into())).collect()
        };
        let mut expected = own(&[
            ("mcp-session-id", "s1"),
            ("www-authenticate", "Bearer resource_metadata=\"https://pill.link/x\""),
            ("www-authenticate", "Basic"),
            ("content-length", "12"),
            ("content-type", "application/json"),
        ]);
        assert_eq!(names(McpRoute::Endpoint), expected);
        expected.extend(own(&[("location", "https://claude.ai/cb")]));
        assert_eq!(names(McpRoute::Authorize), expected);

        let length = |v: &str| mcp_answer_headers(&answer(&[("content-length", v)]), McpRoute::Endpoint, RELAY, HUB);
        assert_eq!(length("16777216"), Ok(own(&[("content-length", "16777216")])));
        assert_eq!(length("16777217"), Err(McpTooLarge));
        assert_eq!(length("99999999999999999999"), Err(McpTooLarge));
        assert_eq!(length("1, 2"), Ok(vec![]));
    }

    #[test]
    fn a_heads_debug_never_shows_what_it_carries() {
        let mut head = request("/mcp", &[("authorization", "Bearer pea_secret")]);
        head.token = "CapabilityToken00".into();
        head.query = "code=querysecret".into();
        let text = format!("{head:?}");
        assert!(text.contains("/mcp") && text.contains("authorization"), "{text}");
        for secret in ["pea_secret", "CapabilityToken00", "querysecret"] {
            assert!(!text.contains(secret), "{text}");
        }
        let text = format!("{:?}", request("/d/Severance%20Letter.pdf", &[]));
        assert!(text.contains("/d/") && !text.contains("Severance"), "{text}");
        let text = format!("{:?}", answer(&[("location", "https://a.example/cb?code=s3cret")]));
        assert!(text.contains("location") && !text.contains("s3cret"), "{text}");
    }
}
