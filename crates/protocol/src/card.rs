//! Cards: plain HTTP a hub answers through its relay connection.
//!
//! `https://<relay>/c/<hub_id>/<token>[/subpath]` is a link anyone can open
//! (a browser, a chat app's link preview). The relay checks the request
//! ([`parse_card_path`], [`method_allowed`]), passes it to the hub in a
//! `CardOpen` frame with a [`CardRequestHead`], and streams back the hub's
//! [`CardResponseHead`] (a `CardHead` frame) and body (`Data` frames),
//! filtered ([`response_header_allowed`]) and with the card security
//! headers ([`card_csp`]). Cards are **not** end-to-end encrypted: they are
//! meant for whoever holds the link. `docs/protocol.md` ("Cards") is the
//! full specification; the Cloudflare relay (`cf/src/card.ts`) follows it
//! byte for byte.

use serde::{Deserialize, Serialize};

/// The prefix of a card's path, before the hub id.
pub const CARD_PATH_PREFIX: &str = "/c/";
/// The largest request or response head, in bytes of JSON.
pub const MAX_CARD_HEAD: usize = 16 * 1024;
/// The largest request body passed to a hub (a `POST` to `/unlock` or `/action`).
pub const MAX_CARD_BODY: usize = 64 * 1024;
/// The longest query passed on, without its `?`.
pub const MAX_CARD_QUERY: usize = 2048;
/// The longest request header value passed on; longer ones are dropped.
pub const MAX_CARD_HEADER_VALUE: usize = 4096;
/// The most a card's response body may carry before the relay cuts it.
pub const MAX_CARD_RESPONSE: u64 = 64 * 1024 * 1024;
/// How long the hub has to send a card's head, in milliseconds.
pub const CARD_HEAD_TIMEOUT_MS: u64 = 30_000;
/// How long a card's body may carry nothing, in milliseconds.
pub const CARD_IDLE_TIMEOUT_MS: u64 = 30_000;
/// How long a waiting body may go unread by its caller, in milliseconds.
pub const CARD_DRAIN_TIMEOUT_MS: u64 = 30_000;
/// How long a card may be open in all, however steadily it trickles.
pub const CARD_LIFETIME_MS: u64 = 300_000;
/// The largest `CardOpen` frame (header, window, head length, head, body):
/// the one relay → hub frame that may exceed `max_frame`.
pub const MAX_CARD_OPEN_FRAME: usize = crate::frame::HEADER_LEN + 8 + MAX_CARD_HEAD + MAX_CARD_BODY;
/// The most cookies one card answer may set.
pub const MAX_SET_COOKIES: usize = 4;
/// The longest cookie (`set-cookie` value) a card answer may set.
pub const MAX_SET_COOKIE_LEN: usize = 4096;
/// The hub's response header that says how a password went (`ok`/`fail`).
pub const CARD_AUTH_HEADER: &str = "x-pill-card-auth";
/// The hub's response header that marks a private answer (password
/// protected, expired, revoked): never cached.
pub const CARD_PRIVATE_HEADER: &str = "x-pill-card-private";
/// The query a hub adds to its connect URL to take card requests.
pub const CARDS_QUERY: &str = "cards=1";

/// The shortest and longest card token.
const TOKEN_LEN: std::ops::RangeInclusive<usize> = 16..=128;
/// The most segments under `/assets/`, and the longest one.
const MAX_ASSET_SEGMENTS: usize = 16;
const MAX_ASSET_SEGMENT: usize = 128;

/// Request headers a relay passes to the hub (lowercase).
pub const FORWARDED_REQUEST_HEADERS: &[&str] = &[
    "accept",
    "accept-language",
    "content-type",
    "cookie",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "range",
    "user-agent",
];

/// The only response headers the relay passes on from a hub (lowercase),
/// `set-cookie` after [`rewrite_set_cookie`] and `location` after
/// [`rewrite_location`]. An allowlist: every hub's cards share one origin,
/// and headers such as `NEL`, `Report-To` or `Clear-Site-Data` would reach
/// every other card on it. Never `link`: a preload or preconnect in it is
/// fetched outside what the card's own CSP allows its scripts.
pub const ANSWER_HEADERS: &[&str] = &[
    "content-type",
    "content-length",
    "content-range",
    "accept-ranges",
    "content-language",
    "content-disposition",
    "cache-control",
    "etag",
    "last-modified",
    "expires",
    "vary",
    "location",
    "set-cookie",
];
/// The longest cookie `Path` browsers honour (RFC 6265bis): a longer one is
/// ignored, and the cookie would get a wider default path.
pub const MAX_COOKIE_PATH: usize = 1024;

/// The static page for a hub that is offline (or takes no cards).
pub const OFFLINE_PAGE: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"color-scheme\" content=\"light dark\">\
<meta name=\"robots\" content=\"noindex,nofollow\"><title>Pill Hub offline</title>\
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1.5rem}</style></head>\
<body><h1>This Pill Hub is offline — try again shortly</h1><p>The hub sharing this card is not connected right now.</p></body></html>";
/// The static page for a hub at its stream cap.
pub const BUSY_PAGE: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"color-scheme\" content=\"light dark\">\
<meta name=\"robots\" content=\"noindex,nofollow\"><title>Pill Hub busy</title>\
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1.5rem}</style></head>\
<body><h1>This Pill Hub is busy — try again shortly</h1></body></html>";
/// The static page for an unlock held back by brute-force protection.
pub const LOCKED_PAGE: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"color-scheme\" content=\"light dark\">\
<meta name=\"robots\" content=\"noindex,nofollow\"><title>Too many attempts</title>\
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1.5rem}</style></head>\
<body><h1>Too many attempts</h1><p>Wait a while before trying the password again.</p></body></html>";

/// A card request, as the relay hands it to the hub (`CardOpen`'s head).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardRequestHead {
    /// `GET`, `HEAD` or `POST` (or `DELETE`, on an MCP request).
    pub method: String,
    /// The card's token.
    pub token: String,
    /// The subpath under the card: `/` for the card itself.
    pub path: String,
    /// The query as sent, without its `?` (empty when none).
    pub query: String,
    /// Where the card is served (`https://pill.link`, or the cards origin),
    /// for absolute URLs.
    pub origin: String,
    /// The forwarded request headers, names lowercase, in order.
    pub headers: Vec<(String, String)>,
}

impl std::fmt::Debug for CardRequestHead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The token, the query and header values (`authorization`, `cookie`)
        // are credentials, and a download's filename is its owner's: never in
        // logs.
        let path = match self.download_filename() {
            Some(Some(_)) => "/d/<filename>",
            _ => self.path.as_str(),
        };
        f.debug_struct("CardRequestHead")
            .field("method", &self.method)
            .field("path", &path)
            .field("origin", &self.origin)
            .field("headers", &names(&self.headers))
            .finish_non_exhaustive()
    }
}

/// Headers' names, without their values.
fn names(headers: &[(String, String)]) -> Vec<&str> {
    headers.iter().map(|(name, _)| name.as_str()).collect()
}

/// The hub's answer head (`CardHead`'s JSON).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardResponseHead {
    /// Response headers, in order.
    pub headers: Vec<(String, String)>,
}

impl std::fmt::Debug for CardResponseHead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Values may be credentials (`set-cookie`, an OAuth code in
        // `location`): never in logs.
        f.debug_struct("CardResponseHead")
            .field("headers", &names(&self.headers))
            .finish()
    }
}

/// What follows a card's token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardSubpath {
    /// The card itself (`` or `/`).
    Root,
    /// `/og.png`: its link preview image.
    OgImage,
    /// `/unlock`: a password.
    Unlock,
    /// `/action`: a card's action.
    Action,
    /// `/assets/<file>`.
    Asset,
}

/// A card path, parsed: `/c/<hub_id>/<token><subpath>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardPath<'a> {
    /// The hub id segment, unchecked (the relay parses it as a `HubId`).
    pub hub_id: &'a str,
    /// The card's token.
    pub token: &'a str,
    /// The subpath as sent (`/` for the card itself).
    pub subpath: &'a str,
    /// Which subpath.
    pub kind: CardSubpath,
}

/// Whether `token` is a well-formed card token.
pub fn is_card_token(token: &str) -> bool {
    TOKEN_LEN.contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Whether `segment` may be one segment of an asset path (or a download's
/// filename).
pub(crate) fn is_asset_segment(segment: &str) -> bool {
    if segment.is_empty() || segment.len() > MAX_ASSET_SEGMENT {
        return false;
    }
    // Never `.` or `..`, written plainly or percent-encoded (`%2e%2E`): a
    // hub that decodes the path must never be walked out of a card's assets.
    let dots = segment.replace("%2e", ".").replace("%2E", ".");
    if dots == "." || dots == ".." {
        return false;
    }
    let bytes = segment.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            let hex = |at: usize| bytes.get(at).is_some_and(u8::is_ascii_hexdigit);
            if !(hex(i + 1) && hex(i + 2)) {
                return false;
            }
            // Never an encoded separator or NUL: a hub that decodes the
            // whole subpath would see `/`, `\\` or a string end there.
            let code = &segment[i + 1..i + 3];
            if ["2f", "5c", "00"].iter().any(|c| code.eq_ignore_ascii_case(c)) {
                return false;
            }
            i += 3;
            continue;
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-' | b'@' | b'+' | b',' | b'=')) {
            return false;
        }
        i += 1;
    }
    true
}

/// Parses a raw (undecoded) request path under `/c/`. `None` when it is not
/// a card path the relay serves: 404.
pub fn parse_card_path(path: &str) -> Option<CardPath<'_>> {
    let rest = path.strip_prefix(CARD_PATH_PREFIX)?;
    let (hub_id, rest) = rest.split_once('/')?;
    let (token, subpath) = match rest.find('/') {
        Some(at) => rest.split_at(at),
        None => (rest, ""),
    };
    if !is_card_token(token) {
        return None;
    }
    let kind = match subpath {
        "" | "/" => CardSubpath::Root,
        "/og.png" => CardSubpath::OgImage,
        "/unlock" => CardSubpath::Unlock,
        "/action" => CardSubpath::Action,
        other => {
            let file = other.strip_prefix("/assets/")?;
            let segments: Vec<&str> = file.split('/').collect();
            if segments.len() > MAX_ASSET_SEGMENTS || !segments.iter().all(|s| is_asset_segment(s)) {
                return None;
            }
            CardSubpath::Asset
        }
    };
    Some(CardPath {
        hub_id,
        token,
        subpath: if subpath.is_empty() { "/" } else { subpath },
        kind,
    })
}

/// Whether `method` may be used on `kind`: `GET` and `HEAD` everywhere,
/// `POST` on `/unlock` and `/action` only.
pub fn method_allowed(method: &str, kind: CardSubpath) -> bool {
    match method {
        "GET" | "HEAD" => true,
        "POST" => matches!(kind, CardSubpath::Unlock | CardSubpath::Action),
        _ => false,
    }
}

/// The `Allow` header for a 405 on `kind`.
pub fn allow_header(kind: CardSubpath) -> &'static str {
    match kind {
        CardSubpath::Unlock | CardSubpath::Action => "GET, HEAD, POST",
        _ => "GET, HEAD",
    }
}

/// Whether a request header (any case) is passed to the hub.
pub fn request_header_forwarded(name: &str) -> bool {
    FORWARDED_REQUEST_HEADERS.iter().any(|h| h.eq_ignore_ascii_case(name))
}

/// Whether a hub's response header (any case) is passed to the caller
/// ([`ANSWER_HEADERS`]).
pub fn response_header_allowed(name: &str) -> bool {
    ANSWER_HEADERS.iter().any(|h| h.eq_ignore_ascii_case(name))
}

/// `s` without leading and trailing spaces and tabs: what browsers trim in a
/// cookie (never other whitespace, so both relays give the same bytes).
fn trim_wsp(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

/// A hub's `set-cookie` value, rewritten so it can only reach its own card
/// (`base` = `/c/<hub_id>/<token>`), or `None` when it must be dropped
/// (`docs/protocol.md`, "Cookies"): no `Domain`, no `__Host-` name, a
/// `Path` of `base` or below it (set to `base` when there is none), at most
/// [`MAX_SET_COOKIE_LEN`] bytes. The Cloudflare relay's `rewriteSetCookie`
/// gives the same bytes.
pub fn rewrite_set_cookie(value: &str, base: &str) -> Option<String> {
    let mut parts = value.split(';').map(trim_wsp).filter(|p| !p.is_empty());
    let pair = parts.next()?;
    let (name, _) = pair.split_once('=')?;
    let name = trim_wsp(name);
    if name.is_empty() || name.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("__host-")) {
        return None;
    }
    let mut out = vec![pair];
    let mut paths = 0;
    for part in parts {
        let key = trim_wsp(part.split_once('=').map_or(part, |(k, _)| k));
        if key.eq_ignore_ascii_case("domain") {
            continue;
        }
        if key.eq_ignore_ascii_case("path") {
            paths += 1;
            let path = trim_wsp(part.split_once('=').map_or("", |(_, v)| v));
            if path.len() > MAX_COOKIE_PATH || !path_within(path, base) {
                return None;
            }
        }
        out.push(part);
    }
    if paths > 1 {
        return None;
    }
    let mut cookie = out.join("; ");
    if paths == 0 {
        cookie.push_str("; Path=");
        cookie.push_str(base);
    }
    (cookie.len() <= MAX_SET_COOKIE_LEN).then_some(cookie)
}

/// Whether a cookie's `path` is `base` or below it, with no dot segments.
fn path_within(path: &str, base: &str) -> bool {
    if path == base {
        return true;
    }
    path.strip_prefix(base)
        .and_then(|rest| rest.strip_prefix('/'))
        .is_some_and(|rest| !rest.split('/').any(|s| s == "." || s == ".."))
}

/// A hub's `location` value, made safe for an origin every hub's cards share
/// (`docs/protocol.md`, "Redirects"), or `None` when it must be dropped. A
/// card may only redirect within itself: `base` (`/c/<hub_id>/<token>`) or a
/// subpath of it the protocol allows ([`parse_card_path`]), with any query
/// or fragment. It is written as an absolute path, or as a full URL on
/// `origin`, where the card is served (what a hub makes from its request
/// head's `origin`); it always goes out as the path alone. Everything else
/// is dropped: another card, the relay's own routes, another site
/// (`https://…`, `//…`), a path relative to the page, a dot segment, a
/// backslash (browsers read it as `/`), anything but visible ASCII. The
/// Cloudflare relay's `rewriteLocation` gives the same bytes.
pub fn rewrite_location(value: &str, origin: &str, base: &str) -> Option<String> {
    let value = trim_wsp(value);
    let to = value
        .strip_prefix(origin)
        .filter(|rest| rest.starts_with('/'))
        .unwrap_or(value);
    if !to.bytes().all(|b| b.is_ascii_graphic() && b != b'\\') {
        return None;
    }
    let path = to.split(['?', '#']).next()?;
    parse_card_path(path)?;
    let below = path.strip_prefix(base)?;
    (below.is_empty() || below.starts_with('/')).then(|| to.to_owned())
}

/// Whether a `content-length` value is a plain number.
pub fn is_plain_length(value: &str) -> bool {
    !value.is_empty() && value.len() <= 20 && value.bytes().all(|b| b.is_ascii_digit())
}

/// Where one card's own scripts may `fetch`: `{origin}/c/<hub_id>/<token>/`,
/// the origin the card is served at and the card's path. A sandboxed card
/// (no `allow-same-origin`) runs in an opaque origin, which `'self'` never
/// matches for `fetch` in WebKit, so the card's own URL is named. The
/// trailing `/` keeps a card's direct fetches to this card (`/action`,
/// `/unlock`, `/assets/…`), never another card on a shared cards origin.
///
/// It also bounds where the card's forms may go ([`card_csp`]). CSP ignores
/// a source's path once a request has been redirected, but a card can only
/// redirect within itself ([`rewrite_location`]). A card's links and scripts
/// may still navigate it anywhere, by `GET`: the path is defence in depth,
/// not a boundary between cards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardScope(String);

impl CardScope {
    /// The scope of the card at `base` (`/c/<hub_id>/<token>`) served at
    /// `origin` (`http(s)://host[:port]`, canonical: lowercase, no path), or
    /// `None` when either is not exactly that shape: nothing from outside
    /// the grammar ever reaches a header.
    pub fn new(origin: &str, base: &str) -> Option<Self> {
        (is_csp_origin(origin) && is_card_base(base)).then(|| Self(format!("{origin}{base}/")))
    }

    /// The scope's text: `{origin}{base}/`.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Whether `origin` is a canonical `http(s)://host[:port]` origin, safe
/// inside a CSP source list.
pub(crate) fn is_csp_origin(origin: &str) -> bool {
    let Some(authority) = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
    else {
        return false;
    };
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return false;
        };
        if inside.is_empty() || !inside.bytes().all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.') {
            return false;
        }
        if inside.bytes().any(|b| b.is_ascii_uppercase()) {
            return false;
        }
        (None, after)
    } else {
        let end = authority.find(':').unwrap_or(authority.len());
        let (host, after) = authority.split_at(end);
        (Some(host), after)
    };
    if let Some(host) = host {
        let label = |l: &str| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        };
        if host.is_empty() || host.len() > 253 || !host.split('.').all(label) {
            return false;
        }
    }
    match port {
        "" => true,
        p => p.strip_prefix(':').is_some_and(|digits| {
            (1..=5).contains(&digits.len())
                && digits.bytes().all(|b| b.is_ascii_digit())
                && digits.parse::<u16>().is_ok_and(|n| n != 0)
        }),
    }
}

/// Whether `base` is exactly a card's path, `/c/<hub_id>/<token>`.
fn is_card_base(base: &str) -> bool {
    let Some(rest) = base.strip_prefix(CARD_PATH_PREFIX) else {
        return false;
    };
    let Some((hub_id, token)) = rest.split_once('/') else {
        return false;
    };
    crate::HubId::parse(hub_id).is_ok() && is_card_token(token)
}

/// The `Content-Security-Policy` on every card answer. `app_origin`, the
/// origin of the relay's Pill app URL, may frame cards; nothing else may.
/// `scope` is where the card's scripts may connect ([`CardScope`]), with
/// `data:` and `blob:` as `default-src` allows them: the hub's answers
/// carry it, the relay's own pages (no scripts) `connect-src 'none'`. The
/// card's own subresources (`assets/…`) load under `default-src 'self'`,
/// which WebKit does match for them (only `fetch` it refuses).
///
/// `form-action` names the card's URL too, without and with its trailing `/`
/// (a card is opened at either, and a form with no `action` goes back to
/// it): a card's form reaches this card (`/unlock`), never another card, the
/// relay or another site. `'self'` would allow every other card on a shared
/// cards origin. The relay's own pages have no forms: `form-action 'none'`.
pub fn card_csp(app_origin: Option<&str>, scope: Option<&CardScope>) -> String {
    let ancestors = match app_origin {
        Some(origin) => format!("'self' {origin}"),
        None => "'self'".to_owned(),
    };
    let connect = scope.map_or_else(
        || "'none'".to_owned(),
        |scope| format!("{} data: blob:", scope.as_str()),
    );
    let forms = scope.map_or_else(
        || "'none'".to_owned(),
        |scope| format!("{} {}", scope.as_str().trim_end_matches('/'), scope.as_str()),
    );
    format!(
        "sandbox allow-scripts allow-forms; default-src 'self' 'unsafe-inline' data: blob:; connect-src {connect}; form-action {forms}; frame-ancestors {ancestors}; base-uri 'none'"
    )
}

/// What decides whether a card answer must not be cached.
#[derive(Debug, Clone, Copy, Default)]
pub struct CacheFacts {
    /// The request was a `POST`.
    pub post: bool,
    /// The request was for `/unlock`.
    pub unlock: bool,
    /// The request carried a cookie.
    pub cookie: bool,
    /// The hub's head had `x-pill-card-auth` or `x-pill-card-private`.
    pub private: bool,
    /// The status.
    pub status: u16,
}

/// Whether `Cache-Control: no-store` replaces the hub's.
pub fn must_not_store(facts: CacheFacts) -> bool {
    facts.post || facts.unlock || facts.cookie || facts.private || facts.status >= 400
}

/// How a hub said a password went, from its `x-pill-card-auth` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardAuth {
    /// Right.
    Ok,
    /// Wrong.
    Fail,
}

/// Reads `x-pill-card-auth` from a response head: `None` when absent or
/// anything but `ok`/`fail`. A head saying both is a `fail`.
pub fn card_auth(head: &CardResponseHead) -> Option<CardAuth> {
    let mut outcome = None;
    for (name, value) in &head.headers {
        if !name.eq_ignore_ascii_case(CARD_AUTH_HEADER) {
            continue;
        }
        match value.trim().to_ascii_lowercase().as_str() {
            "fail" => return Some(CardAuth::Fail),
            "ok" => outcome = Some(CardAuth::Ok),
            _ => {}
        }
    }
    outcome
}

/// Whether a response head marks the answer private (an auth outcome or
/// `x-pill-card-private`).
pub fn is_private(head: &CardResponseHead) -> bool {
    head.headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case(CARD_AUTH_HEADER) || name.eq_ignore_ascii_case(CARD_PRIVATE_HEADER))
}

/// The path of a card: `/c/<hub_id>/<token>`.
pub fn card_path(hub_id: &crate::HubId, token: &str) -> String {
    format!("{CARD_PATH_PREFIX}{hub_id}/{token}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const HUB: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TOKEN: &str = "Q2FyZHNBcmVQdWJsaWNMaW5r";

    fn kind(path: &str) -> Option<CardSubpath> {
        parse_card_path(path).map(|p| p.kind)
    }

    #[test]
    fn card_paths_parse() {
        let root = format!("/c/{HUB}/{TOKEN}");
        let p = parse_card_path(&root).unwrap();
        assert_eq!(
            (p.hub_id, p.token, p.subpath, p.kind),
            (HUB, TOKEN, "/", CardSubpath::Root)
        );
        assert_eq!(kind(&format!("/c/{HUB}/{TOKEN}/")), Some(CardSubpath::Root));
        assert_eq!(kind(&format!("/c/{HUB}/{TOKEN}/og.png")), Some(CardSubpath::OgImage));
        assert_eq!(kind(&format!("/c/{HUB}/{TOKEN}/unlock")), Some(CardSubpath::Unlock));
        assert_eq!(kind(&format!("/c/{HUB}/{TOKEN}/action")), Some(CardSubpath::Action));
        assert_eq!(
            kind(&format!("/c/{HUB}/{TOKEN}/assets/app.css")),
            Some(CardSubpath::Asset)
        );
        assert_eq!(
            kind(&format!("/c/{HUB}/{TOKEN}/assets/img/hero%20shot@2x.png")),
            Some(CardSubpath::Asset)
        );
        let nested = format!("/c/{HUB}/{TOKEN}/assets/a/b.js");
        let p = parse_card_path(&nested).unwrap();
        assert_eq!(p.subpath, "/assets/a/b.js");
    }

    #[test]
    fn other_paths_are_refused() {
        for bad in [
            format!("/c/{HUB}"),
            format!("/c/{HUB}/"),
            format!("/c/{HUB}/short"),
            format!("/c/{HUB}/{}", "a".repeat(129)),
            format!("/c/{HUB}/{TOKEN}=="),
            format!("/c/{HUB}/{TOKEN}/other"),
            format!("/c/{HUB}/{TOKEN}/og.png/x"),
            format!("/c/{HUB}/{TOKEN}/unlock/"),
            format!("/c/{HUB}/{TOKEN}/assets/"),
            format!("/c/{HUB}/{TOKEN}/assets"),
            format!("/c/{HUB}/{TOKEN}/assets/../secret"),
            format!("/c/{HUB}/{TOKEN}/assets/./x"),
            format!("/c/{HUB}/{TOKEN}/assets/%2e%2e/secret"),
            format!("/c/{HUB}/{TOKEN}/assets/%2E/x"),
            format!("/c/{HUB}/{TOKEN}/assets/.%2e/x"),
            format!("/c/{HUB}/{TOKEN}/assets/a//b"),
            format!("/c/{HUB}/{TOKEN}/assets/a%2"),
            format!("/c/{HUB}/{TOKEN}/assets/a%zz"),
            format!("/c/{HUB}/{TOKEN}/assets/a b"),
            format!("/c/{HUB}/{TOKEN}/assets/{}", "x/".repeat(16) + "y"),
            format!("/c/{HUB}/{TOKEN}/assets/{}", "x".repeat(129)),
            "/x/a/b".to_owned(),
        ] {
            assert!(parse_card_path(&bad).is_none(), "{bad}");
        }
        assert!(parse_card_path(&format!("/c/{HUB}/{TOKEN}/assets/{}", "x/".repeat(15) + "y")).is_some());
        for encoded in ["a%2F", "a%2fb", "x%5Cy", "%5c", "a%00", "..%2F..%2Fsecret"] {
            assert!(
                parse_card_path(&format!("/c/{HUB}/{TOKEN}/assets/{encoded}")).is_none(),
                "{encoded}"
            );
        }
        assert!(parse_card_path(&format!("/c/{HUB}/{TOKEN}/assets/a%20b%41")).is_some());
    }

    #[test]
    fn methods() {
        for kind in [CardSubpath::Root, CardSubpath::OgImage, CardSubpath::Asset] {
            assert!(method_allowed("GET", kind) && method_allowed("HEAD", kind));
            assert!(!method_allowed("POST", kind));
            assert_eq!(allow_header(kind), "GET, HEAD");
        }
        for kind in [CardSubpath::Unlock, CardSubpath::Action] {
            assert!(method_allowed("POST", kind));
            assert_eq!(allow_header(kind), "GET, HEAD, POST");
        }
        assert!(!method_allowed("PUT", CardSubpath::Unlock));
        assert!(!method_allowed("get", CardSubpath::Root));
    }

    #[test]
    fn headers_are_filtered_both_ways() {
        assert!(request_header_forwarded("Range"));
        assert!(request_header_forwarded("cookie"));
        assert!(!request_header_forwarded("x-forwarded-for"));
        assert!(!request_header_forwarded("cf-connecting-ip"));
        assert!(!request_header_forwarded("authorization"));
        assert!(!request_header_forwarded("x-pill-card-auth"));
        for kept in ANSWER_HEADERS
            .iter()
            .copied()
            .chain(["Content-Range", "ETag", "Set-Cookie"])
        {
            assert!(response_header_allowed(kept), "{kept}");
        }
        for dropped in [
            "X-Pill-Card-Auth",
            "x-pill-card-private",
            "x-pill-anything",
            "Transfer-Encoding",
            "connection",
            "content-security-policy",
            "X-Frame-Options",
            "access-control-allow-origin",
            "strict-transport-security",
            "alt-svc",
            // Origin-wide: they would reach every other card on the origin.
            "nel",
            "Report-To",
            "reporting-endpoints",
            "clear-site-data",
            "set-login",
            "service-worker-allowed",
            "origin-agent-cluster",
            "accept-ch",
            "critical-ch",
            // Callers' encodings are never passed to the hub, and Cloudflare
            // would encode the body again: no content-encoding.
            "content-encoding",
            "permissions-policy",
            "x-foo",
            "server",
            "",
        ] {
            assert!(!response_header_allowed(dropped), "{dropped}");
        }
        assert!(is_plain_length("1024") && !is_plain_length("-1") && !is_plain_length("") && !is_plain_length("1,2"));
    }

    #[test]
    fn the_csp_is_exact() {
        let base = format!("/c/{HUB}/{TOKEN}");
        let scope = CardScope::new("https://cards.pill.link", &base).unwrap();
        assert_eq!(scope.as_str(), format!("https://cards.pill.link{base}/"));
        assert_eq!(
            card_csp(Some("https://app.pill.link"), Some(&scope)),
            format!(
                "sandbox allow-scripts allow-forms; default-src 'self' 'unsafe-inline' data: blob:; connect-src https://cards.pill.link{base}/ data: blob:; form-action https://cards.pill.link{base} https://cards.pill.link{base}/; frame-ancestors 'self' https://app.pill.link; base-uri 'none'"
            )
        );
        assert_eq!(
            card_csp(Some("https://app.pill.link"), None),
            "sandbox allow-scripts allow-forms; default-src 'self' 'unsafe-inline' data: blob:; connect-src 'none'; form-action 'none'; frame-ancestors 'self' https://app.pill.link; base-uri 'none'"
        );
        assert!(card_csp(None, None).contains("frame-ancestors 'self'; base-uri"));
        // Never `allow-same-origin`: the card must stay in an opaque origin.
        assert!(!card_csp(None, Some(&scope)).contains("allow-same-origin"));
    }

    #[test]
    fn card_scopes_take_only_canonical_origins_and_card_paths() {
        let base = format!("/c/{HUB}/{TOKEN}");
        for origin in [
            "https://cards.pill.link",
            "http://127.0.0.1:18471",
            "http://localhost:8080",
            "https://[::1]:8443",
            "http://[fe80::1]",
        ] {
            let scope = CardScope::new(origin, &base).unwrap_or_else(|| panic!("{origin}"));
            assert_eq!(scope.as_str(), format!("{origin}{base}/"));
        }
        for origin in [
            "",
            "cards.pill.link",
            "ftp://cards.pill.link",
            "javascript:alert(1)",
            "https://",
            "https://cards.pill.link/",
            "https://cards.pill.link/x",
            "https://Cards.pill.link",
            "https://cards.pill.link:",
            "https://cards.pill.link:0",
            "https://cards.pill.link:65536",
            "https://cards.pill.link:123456",
            "https://cards.pill.link:80a",
            "https://user@cards.pill.link",
            "https://cards.pill.link; script-src *",
            "https://cards.pill.link;",
            "https://cards.pill.link 'unsafe-eval'",
            "https://cards.pill.link\r\nx-evil: 1",
            "https://cards.pill.link\u{0}",
            "https://cards..pill.link",
            "https://-cards.pill.link",
            "https://cards.pill.link?x",
            "https://cards.pill.link#x",
            "https://*.pill.link",
            "https://[]",
            "https://[::1",
            "https://[::G]",
            " https://cards.pill.link",
            "https://cards.pill.link ",
        ] {
            assert!(CardScope::new(origin, &base).is_none(), "{origin:?}");
        }
        for base in [
            String::new(),
            "/".to_owned(),
            format!("/c/{HUB}"),
            format!("/c/{HUB}/"),
            format!("/c/{HUB}/{TOKEN}/"),
            format!("/c/{HUB}/{TOKEN}/action"),
            format!("/c/{HUB}/short"),
            format!("/c/{HUB}/{TOKEN};x"),
            format!("/c/{HUB}/{TOKEN} x"),
            format!("/c/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/{TOKEN}"),
            format!("/x/{HUB}/{TOKEN}"),
            format!("c/{HUB}/{TOKEN}"),
        ] {
            assert!(CardScope::new("https://cards.pill.link", &base).is_none(), "{base:?}");
        }
    }

    #[test]
    fn no_store_rules() {
        let public = CacheFacts {
            status: 200,
            ..CacheFacts::default()
        };
        assert!(!must_not_store(public));
        assert!(must_not_store(CacheFacts { post: true, ..public }));
        assert!(must_not_store(CacheFacts { unlock: true, ..public }));
        assert!(must_not_store(CacheFacts { cookie: true, ..public }));
        assert!(must_not_store(CacheFacts {
            private: true,
            ..public
        }));
        assert!(must_not_store(CacheFacts { status: 410, ..public }));
        assert!(!must_not_store(CacheFacts { status: 304, ..public }));
    }

    #[test]
    fn auth_outcomes() {
        let head = |v: &str| CardResponseHead {
            headers: vec![("X-Pill-Card-Auth".into(), v.into())],
        };
        assert_eq!(card_auth(&head("fail")), Some(CardAuth::Fail));
        assert_eq!(card_auth(&head(" OK ")), Some(CardAuth::Ok));
        assert_eq!(card_auth(&head("maybe")), None);
        assert_eq!(card_auth(&CardResponseHead::default()), None);
        let both = CardResponseHead {
            headers: vec![
                ("x-pill-card-auth".into(), "ok".into()),
                ("x-pill-card-auth".into(), "fail".into()),
            ],
        };
        assert_eq!(card_auth(&both), Some(CardAuth::Fail));
        assert!(is_private(&head("maybe")));
        assert!(is_private(&CardResponseHead {
            headers: vec![("x-pill-card-private".into(), "1".into())]
        }));
        assert!(!is_private(&CardResponseHead::default()));
    }

    #[test]
    fn heads_are_the_documented_json() {
        let head = CardRequestHead {
            method: "GET".into(),
            token: TOKEN.into(),
            path: "/og.png".into(),
            query: "v=3".into(),
            origin: "https://pill.link".into(),
            headers: vec![("range".into(), "bytes=0-1023".into())],
        };
        assert_eq!(
            serde_json::to_string(&head).unwrap(),
            r#"{"method":"GET","token":"Q2FyZHNBcmVQdWJsaWNMaW5r","path":"/og.png","query":"v=3","origin":"https://pill.link","headers":[["range","bytes=0-1023"]]}"#
        );
        let answer: CardResponseHead = serde_json::from_str(
            r#"{"headers":[["content-type","text/html; charset=utf-8"],["x-pill-card-auth","fail"]]}"#,
        )
        .unwrap();
        assert_eq!(card_auth(&answer), Some(CardAuth::Fail));
    }

    #[test]
    fn a_card_redirects_only_within_itself() {
        let origin = "https://cards.pill.link";
        let base = format!("/c/{HUB}/{TOKEN}");
        let rw = |v: &str| rewrite_location(v, origin, &base);
        // The same cases as cf/test/card.test.ts. What a hub sends after an
        // unlock is a full URL on the origin the card is served at.
        for (value, to) in [
            (format!("{origin}{base}/"), format!("{base}/")),
            (format!("{origin}{base}"), base.clone()),
            (format!("{base}/"), format!("{base}/")),
            (format!(" {base}/\t"), format!("{base}/")),
            (format!("{base}?t=a/b"), format!("{base}?t=a/b")),
            (format!("{base}/#top"), format!("{base}/#top")),
            (format!("{base}/og.png?v=2"), format!("{base}/og.png?v=2")),
            (format!("{base}/unlock"), format!("{base}/unlock")),
            (format!("{base}/assets/a/b.css"), format!("{base}/assets/a/b.css")),
            (
                format!("{base}/?next=https://evil.example/"),
                format!("{base}/?next=https://evil.example/"),
            ),
        ] {
            assert_eq!(rw(&value), Some(to), "{value:?}");
        }
        let other = "b".repeat(32);
        for bad in [
            String::new(),
            "/".into(),
            "https://evil.example/".into(),
            format!("https://evil.example{base}/"),
            format!("http://cards.pill.link{base}/"),
            format!("HTTPS://CARDS.pill.link{base}/"),
            format!("https://cards.pill.link.evil.example{base}/"),
            format!("https://cards.pill.link@evil.example{base}/"),
            format!("https://cards.pill.link:8443{base}/"),
            format!("{origin}{origin}{base}/"),
            format!("{origin}//evil.example/"),
            origin.to_owned(),
            "//evil.example/".into(),
            format!("//evil.example{base}/"),
            format!("/\\evil.example{base}/"),
            format!("\\\\evil.example{base}/"),
            "javascript:alert(1)".into(),
            "data:text/html,x".into(),
            // Relative to the page: never resolved, so never passed.
            "./".into(),
            "assets/a.css".into(),
            "?t=1".into(),
            "#top".into(),
            // Another card, another hub, the relay's own routes.
            format!("/c/{HUB}/AnotherCardsTokenNotThisOne/"),
            format!("/c/{other}/{TOKEN}/"),
            format!("{base}x/"),
            format!("/pair/{HUB}"),
            format!("/d/{HUB}/{TOKEN}"),
            // Paths the protocol does not have, dot segments included.
            format!("{base}/other"),
            format!("{base}//evil.example/"),
            format!("{base}/../AnotherCardsTokenNotThisOne/"),
            format!("{base}/assets/../../AnotherCardsTokenNotThisOne/"),
            format!("{base}/assets/%2e%2E/x"),
            format!("{base}/assets/..%2f..%2fx"),
            format!("{base}/assets/a\\b"),
            format!("{base}/?a\\b"),
            format!("{base}/ x"),
            format!("{base}/?a\r\nset-cookie: a=1"),
            format!("{base}/?\u{e9}"),
            format!("\u{a0}{base}/"),
        ] {
            assert_eq!(rw(&bad), None, "{bad:?}");
        }
        assert!(!response_header_allowed("link") && !response_header_allowed("Link"));
    }

    #[test]
    fn cookies_only_reach_their_own_card() {
        let base = "/c/H/T";
        let rw = |v: &str| rewrite_set_cookie(v, base);
        // The documented examples, byte for byte (cf/test/card.test.ts has the same).
        assert_eq!(
            rw("sid=1; Domain=pill.link; HttpOnly; SameSite=Lax").as_deref(),
            Some("sid=1; HttpOnly; SameSite=Lax; Path=/c/H/T")
        );
        assert_eq!(
            rw("sid=1;Path=/c/H/T/assets ; Secure").as_deref(),
            Some("sid=1; Path=/c/H/T/assets; Secure")
        );
        assert_eq!(rw("sid=1; Path=/"), None);
        assert_eq!(
            rw("a=1; path=/c/H/T; Max-Age=60").as_deref(),
            Some("a=1; path=/c/H/T; Max-Age=60")
        );
        assert_eq!(rw(" b = 2 ;; Secure").as_deref(), Some("b = 2; Secure; Path=/c/H/T"));
        assert_eq!(
            rw("a=1; domain=.pill.link; PATH=/c/H/T/x").as_deref(),
            Some("a=1; PATH=/c/H/T/x")
        );
        // Dropped: another card, a prefix that is not a parent, dot segments,
        // two paths, __Host-, no name, too long.
        for bad in [
            "a=1; Path=/c/H/U",
            "a=1; Path=/c/H/Tx",
            "a=1; Path=/c/H/T/../U",
            "a=1; Path=/c/H/T/./x",
            "a=1; Path=/c/H/T; Path=/",
            "__Host-a=1; Secure; Path=/",
            "__HOST-a=1",
            "=1",
            "novalue",
            "",
        ] {
            assert_eq!(rw(bad), None, "{bad}");
        }
        assert!(rw(&format!("a={}", "x".repeat(MAX_SET_COOKIE_LEN))).is_none());
        assert!(
            rw(&format!(
                "a={}",
                "x".repeat(MAX_SET_COOKIE_LEN - 2 - "; Path=/c/H/T".len())
            ))
            .is_some()
        );
        // __Secure- cookies are fine (they only demand Secure).
        assert!(rw("__Secure-a=1; Secure").is_some());
        // A Path browsers would ignore (over 1,024 bytes) would widen it: dropped.
        let long = format!("{base}/{}", "x".repeat(MAX_COOKIE_PATH - base.len() - 1));
        assert_eq!(long.len(), MAX_COOKIE_PATH);
        assert!(rw(&format!("a=1; Path={long}")).is_some());
        assert_eq!(rw(&format!("a=1; Path={long}x")), None);
        assert_eq!(rw(&format!("a=1; Path=/c/H/T/{}", "x".repeat(1100))), None);
        // Only spaces and tabs are trimmed (as browsers do), the same on both relays.
        assert_eq!(rw("\u{feff}a=1").as_deref(), Some("\u{feff}a=1; Path=/c/H/T"));
        assert_eq!(rw("\t a=1 ").as_deref(), Some("a=1; Path=/c/H/T"));
        assert_eq!(rw("a=1\u{85}").as_deref(), Some("a=1\u{85}; Path=/c/H/T"));
    }
}
