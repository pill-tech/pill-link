//! Downloads: one-shot file links a hub answers through its relay
//! connection.
//!
//! `https://<relay>/d/<hub_id>/<token>[/<filename>]` is a link a program or
//! a browser fetches with no cookies (`curl -fLO`, `wget`, a cloud simulator
//! pulling an `.ipa`). It is served on the relay's downloads origin when it
//! has one, else on its own, never on the cards origin, and always as an
//! attachment that nothing can run: the
//! relay forces [`DOWNLOAD_CSP`], `nosniff`, `private, no-store, no-transform`, a
//! non-active `Content-Type` ([`download_content_type`]) and an
//! `attachment` disposition ([`download_content_disposition`]), and passes
//! on only the few headers a file transfer needs
//! ([`download_answer_headers`]).
//!
//! On the wire a download is a card stream: `CardOpen` with a
//! [`CardRequestHead`] whose `path` is `/d` or `/d/<filename>` (never a card
//! subpath), answered with `CardHead` and `Data` frames under the same
//! window, budget and per-hub cap as cards. Only the body limits differ:
//! [`MAX_DOWNLOAD_RESPONSE`] (configurable) and [`DOWNLOAD_LIFETIME_MS`]. A
//! hub opts in apart from cards, with [`DOWNLOADS_QUERY`] on its connect
//! URL. `docs/protocol.md` ("Downloads") is the full specification; the
//! Cloudflare relay (`cf/src/download.ts`) follows it byte for byte.

use crate::card::{CardRequestHead, CardResponseHead, is_asset_segment, is_card_token, is_plain_length};

/// The prefix of a download's path, before the hub id.
pub const DOWNLOAD_PATH_PREFIX: &str = "/d/";
/// The query a hub adds to its connect URL to take download requests
/// (apart from, or with, [`crate::card::CARDS_QUERY`]).
pub const DOWNLOADS_QUERY: &str = "downloads=1";
/// The most a download's body may carry by default before the relay cuts
/// it: 2 GiB.
pub const MAX_DOWNLOAD_RESPONSE: u64 = 2 * 1024 * 1024 * 1024;
/// The smallest download cap a relay may be set to (`PILL_LINK_MAX_DOWNLOAD_BYTES`).
pub const MIN_DOWNLOAD_LIMIT: u64 = 1024 * 1024;
/// The largest download cap a relay may be set to.
pub const MAX_DOWNLOAD_LIMIT: u64 = 16 * 1024 * 1024 * 1024;
/// How long a download may be open in all by default (cards: 5 minutes);
/// `PILL_LINK_DOWNLOAD_LIFETIME_SECS` sets it.
pub const DOWNLOAD_LIFETIME_MS: u64 = 1_800_000;
/// The bounds of `PILL_LINK_DOWNLOAD_LIFETIME_SECS`: 1 minute to 4 hours.
pub const MIN_DOWNLOAD_LIFETIME_SECS: u64 = 60;
pub const MAX_DOWNLOAD_LIFETIME_SECS: u64 = 14_400;
/// The most credit a hub gets toward the relay on a download stream
/// (`CardOpen`'s window; cards get the relay's `window`, 256 KiB on Cloudflare). A
/// stream moves at most a window per round trip, so a download's
/// throughput is about `DOWNLOAD_WINDOW / RTT` (2 MiB at 100 ms: ~20 MiB/s).
/// It holds three of the Cloudflare relay's largest frames (512 KiB + 64),
/// so a hub sends the next while the last is granted back. Downloads open
/// at once share the hub's card memory: on both relays each opens with a
/// quarter of what the others were not promised, so slow callers' windows
/// fit it together.
pub const DOWNLOAD_WINDOW: u32 = 2 * 1024 * 1024;
/// What the offline and busy answers to a download ask callers to wait
/// (`Retry-After`), in seconds: a hub whose connection dropped is back in
/// one or two.
pub const DOWNLOAD_RETRY_AFTER_S: u64 = 5;
/// The `Content-Security-Policy` on every download answer: nothing loads,
/// runs, submits or frames it.
pub const DOWNLOAD_CSP: &str =
    "sandbox; default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
/// The `Cache-Control` on every download answer: a one-shot link is never
/// stored on the way, nor compressed there (`no-transform`), which would
/// cost it its `Content-Length`.
pub const DOWNLOAD_CACHE_CONTROL: &str = "private, no-store, no-transform";
/// The methods a download takes, as an `Allow` header.
pub const DOWNLOAD_ALLOW: &str = "GET, HEAD";
/// The `Content-Type` of anything the relay will not pass on as typed.
pub const OPAQUE_CONTENT_TYPE: &str = "application/octet-stream";
/// The request headers a relay passes to the hub on a download (lowercase,
/// in this order); never a cookie, credential, referrer or origin.
pub const DOWNLOAD_REQUEST_HEADERS: &[&str] = &["range", "if-range"];
/// The answer headers passed on as the hub wrote them (the first of each),
/// besides `content-type` and `content-disposition`, which are checked
/// and forced.
pub const DOWNLOAD_ANSWER_HEADERS: &[&str] = &["content-length", "content-range", "accept-ranges", "etag"];
/// The head's `path` of a download with no filename; with one it is
/// `/d/<filename>`. Disjoint from every card subpath (`/`, `/og.png`,
/// `/unlock`, `/action`, `/assets/…`).
pub const DOWNLOAD_SUBPATH: &str = "/d";

/// A download path, parsed: `/d/<hub_id>/<token>[/<filename>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadPath<'a> {
    /// The hub id segment, checked as a `HubId`.
    pub hub_id: &'a str,
    /// The link's token.
    pub token: &'a str,
    /// The filename segment, raw (still percent-encoded), if any.
    pub filename: Option<&'a str>,
}

impl DownloadPath<'_> {
    /// The head's `path`: `/d`, or `/d/<filename>`.
    pub fn subpath(&self) -> String {
        download_subpath(self.filename)
    }
}

/// Whether `path` is under `/d` (a download route, valid or not).
pub fn is_download_route(path: &str) -> bool {
    path == "/d" || path.starts_with(DOWNLOAD_PATH_PREFIX)
}

/// Parses a raw (undecoded) request path under `/d/`: `None` when it is not
/// exactly `/d/<hub_id>/<token>` or `/d/<hub_id>/<token>/<filename>` with a
/// well-formed id, token and filename (no trailing `/`, no other segment).
/// 404, and the hub is never asked.
pub fn parse_download_path(path: &str) -> Option<DownloadPath<'_>> {
    let rest = path.strip_prefix(DOWNLOAD_PATH_PREFIX)?;
    let mut parts = rest.split('/');
    let hub_id = parts.next()?;
    let token = parts.next()?;
    let filename = parts.next();
    if parts.next().is_some() || crate::HubId::parse(hub_id).is_err() || !is_card_token(token) {
        return None;
    }
    if filename.is_some_and(|f| !is_asset_segment(f)) {
        return None;
    }
    Some(DownloadPath {
        hub_id,
        token,
        filename,
    })
}

/// Whether a download takes `method`: `GET` and `HEAD` only.
pub fn download_method_allowed(method: &str) -> bool {
    matches!(method, "GET" | "HEAD")
}

/// The head's `path` for a download of `filename`.
pub fn download_subpath(filename: Option<&str>) -> String {
    match filename {
        Some(name) => format!("{DOWNLOAD_SUBPATH}/{name}"),
        None => DOWNLOAD_SUBPATH.to_owned(),
    }
}

impl CardRequestHead {
    /// Whether this request is a download (`/d/…`), not a card.
    pub fn is_download(&self) -> bool {
        self.download_filename().is_some()
    }

    /// A download's filename: `Some(None)` for `/d`, `Some(Some(name))` for
    /// `/d/<name>` (raw, percent-encoded as in the link), `None` when the
    /// request is not a download (a card's subpath).
    pub fn download_filename(&self) -> Option<Option<&str>> {
        if self.path == DOWNLOAD_SUBPATH {
            return Some(None);
        }
        let name = self.path.strip_prefix(DOWNLOAD_SUBPATH)?.strip_prefix('/')?;
        is_asset_segment(name).then_some(Some(name))
    }
}

/// Whether `b` is a `tchar` (RFC 9110).
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn is_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(is_tchar)
}

/// Whether a header value is plain: visible ASCII, spaces and tabs only.
/// Anything else is dropped (or forced), the same on both relays.
pub fn is_plain_value(value: &str) -> bool {
    value.bytes().all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
}

/// Parses `type/subtype *( OWS ";" OWS token "=" ( token / quoted-string ) )`
/// (a quoted string here has no `\` escapes), never with a `,` anywhere:
/// one media type. Its essence, lowercase, or `None`.
fn media_type_essence(value: &str) -> Option<String> {
    let value = value.trim_matches([' ', '\t']);
    if value.contains(',') || !is_plain_value(value) {
        return None;
    }
    let (essence, mut rest) = match value.find(';') {
        Some(at) => (value[..at].trim_end_matches([' ', '\t']), &value[at..]),
        None => (value, ""),
    };
    let (kind, sub) = essence.split_once('/')?;
    if !is_token(kind) || !is_token(sub) {
        return None;
    }
    while !rest.is_empty() {
        rest = rest.strip_prefix(';')?.trim_start_matches([' ', '\t']);
        let (name, after) = rest.split_once('=')?;
        if !is_token(name) {
            return None;
        }
        let (_, after) = if let Some(quoted) = after.strip_prefix('"') {
            let end = quoted.find('"')?;
            if quoted[..end].contains('\\') {
                return None;
            }
            (&quoted[..end], &quoted[end + 1..])
        } else {
            let end = after
                .find(|c: char| !(c.is_ascii() && is_tchar(c as u8)))
                .unwrap_or(after.len());
            if end == 0 {
                return None;
            }
            after.split_at(end)
        };
        rest = after.trim_start_matches([' ', '\t']);
    }
    Some(essence.to_ascii_lowercase())
}

/// Whether a media type's essence (lowercase) is one a browser may render
/// or run: HTML, anything XML (XHTML, SVG, XSL, `*+xml`), scripts, and
/// `multipart/*`. Such a file is still passed on, as
/// [`OPAQUE_CONTENT_TYPE`].
pub fn is_active_media_type(essence: &str) -> bool {
    essence.starts_with("multipart/")
        || ["html", "xml", "xsl", "svg", "script"]
            .iter()
            .any(|word| essence.contains(word))
}

/// The `Content-Type` a download goes out with: the hub's, when it is one
/// well-formed media type that is not active, else
/// [`OPAQUE_CONTENT_TYPE`].
pub fn download_content_type(value: Option<&str>) -> String {
    match value.and_then(|v| media_type_essence(v).map(|essence| (v, essence))) {
        Some((v, essence)) if !is_active_media_type(&essence) => v.trim_matches([' ', '\t']).to_owned(),
        _ => OPAQUE_CONTENT_TYPE.to_owned(),
    }
}

/// The `Content-Disposition` a download goes out with: the hub's, when it
/// is plain and exactly the `attachment` type (any case), followed only by
/// spaces or tabs and then `;` or the end (`^attachment[ \t]*(?:;|$)`),
/// else `attachment`, naming the link's `filename` when it has one
/// ([`attachment_for`]). `attachment inline` is not an attachment.
pub fn download_content_disposition(value: Option<&str>, filename: Option<&str>) -> String {
    if let Some(value) = value {
        let value = value.trim_matches([' ', '\t']);
        let rest = value
            .get(..10)
            .filter(|p| p.eq_ignore_ascii_case("attachment"))
            .map(|_| value[10..].trim_start_matches([' ', '\t']));
        if let Some(rest) = rest
            && is_plain_value(value)
            && (rest.is_empty() || rest.starts_with(';'))
        {
            return value.to_owned();
        }
    }
    attachment_for(filename)
}

/// `attachment`, with the link's filename segment (already checked: no
/// quote, backslash or separator can be in it) as `filename="…"`, or as
/// `filename*=UTF-8''…` when it is percent-encoded (`@`, `,` and `=`
/// encoded too, as RFC 8187 asks).
pub fn attachment_for(filename: Option<&str>) -> String {
    match filename {
        None => "attachment".to_owned(),
        Some(name) if !name.contains('%') => format!("attachment; filename=\"{name}\""),
        Some(name) => {
            let mut ext = String::with_capacity(name.len() + 8);
            for c in name.chars() {
                match c {
                    '@' => ext.push_str("%40"),
                    ',' => ext.push_str("%2C"),
                    '=' => ext.push_str("%3D"),
                    c => ext.push(c),
                }
            }
            format!("attachment; filename*=UTF-8''{ext}")
        }
    }
}

/// A hub's download head the relay refuses before any of the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadRefusal {
    /// Its `content-length` is past the relay's download cap: 502, and the
    /// stream ends (4029).
    TooLarge,
}

/// Whether a plain `content-length` is more than `max`.
fn longer_than(value: &str, max: u64) -> bool {
    !value.parse::<u64>().is_ok_and(|n| n <= max)
}

/// The headers a hub's download answer goes out with, before the relay's
/// security headers: the first of each of [`DOWNLOAD_ANSWER_HEADERS`] with
/// a plain value (`content-length` only as plain digits), then
/// `content-type` ([`download_content_type`]) and `content-disposition`
/// ([`download_content_disposition`], naming `filename`), always. Nothing
/// else: no cookie, redirect, link, cache rule, encoding or `x-pill-*`.
/// [`DownloadRefusal::TooLarge`] when the hub declares more than `max`
/// bytes.
pub fn download_answer_headers(
    head: &CardResponseHead,
    max: u64,
    filename: Option<&str>,
) -> Result<Vec<(String, String)>, DownloadRefusal> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut content_type = None;
    let mut disposition = None;
    for (name, value) in &head.headers {
        let name = name.to_ascii_lowercase();
        let value = value.trim_matches([' ', '\t']);
        match name.as_str() {
            "content-type" => {
                content_type.get_or_insert(value);
            }
            "content-disposition" => {
                disposition.get_or_insert(value);
            }
            _ if DOWNLOAD_ANSWER_HEADERS.contains(&name.as_str()) => {
                if out.iter().any(|(n, _)| *n == name) || value.is_empty() || !is_plain_value(value) {
                    continue;
                }
                if name == "content-length" {
                    if !is_plain_length(value) {
                        continue;
                    }
                    if longer_than(value, max) {
                        return Err(DownloadRefusal::TooLarge);
                    }
                }
                out.push((name, value.to_owned()));
            }
            _ => {}
        }
    }
    out.push(("content-type".to_owned(), download_content_type(content_type)));
    out.push((
        "content-disposition".to_owned(),
        download_content_disposition(disposition, filename),
    ));
    Ok(out)
}

/// The security headers on every download answer, the relay's own
/// included (lowercase names); HSTS is added as on every route.
pub const DOWNLOAD_SECURITY_HEADERS: &[(&str, &str)] = &[
    ("content-security-policy", DOWNLOAD_CSP),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("x-robots-tag", "noindex, nofollow"),
    ("cache-control", DOWNLOAD_CACHE_CONTROL),
];

#[cfg(test)]
mod tests {
    use super::*;

    const HUB: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TOKEN: &str = "Q2FyZHNBcmVQdWJsaWNMaW5r";

    fn head(pairs: &[(&str, &str)]) -> CardResponseHead {
        CardResponseHead {
            headers: pairs.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned())).collect(),
        }
    }

    fn request(path: &str) -> CardRequestHead {
        CardRequestHead {
            method: "GET".into(),
            token: TOKEN.into(),
            path: path.into(),
            query: String::new(),
            origin: "https://pill.link".into(),
            headers: vec![],
        }
    }

    #[test]
    fn download_paths_parse() {
        let bare = format!("/d/{HUB}/{TOKEN}");
        let p = parse_download_path(&bare).unwrap();
        assert_eq!((p.hub_id, p.token, p.filename), (HUB, TOKEN, None));
        assert_eq!(p.subpath(), "/d");
        let named = format!("/d/{HUB}/{TOKEN}/Pill%20Build@2x.ipa");
        let p = parse_download_path(&named).unwrap();
        assert_eq!(p.filename, Some("Pill%20Build@2x.ipa"));
        assert_eq!(p.subpath(), "/d/Pill%20Build@2x.ipa");
        for name in ["app.zip", "a", "x.apk", "clip.mp4", "~a+b,c=d-e_f.g", "%41"] {
            assert!(
                parse_download_path(&format!("/d/{HUB}/{TOKEN}/{name}")).is_some(),
                "{name}"
            );
        }
        assert!(is_download_route("/d") && is_download_route("/d/") && is_download_route(&bare));
        assert!(!is_download_route("/dx") && !is_download_route("/c/x") && !is_download_route("/"));
    }

    #[test]
    fn other_download_paths_are_refused() {
        for bad in [
            "/d".to_owned(),
            "/d/".to_owned(),
            format!("/d/{HUB}"),
            format!("/d/{HUB}/"),
            format!("/d/{HUB}/{TOKEN}/"),
            format!("/d/{HUB}/{TOKEN}/a/b"),
            format!("/d/{HUB}/{TOKEN}/a/"),
            format!("/d/{HUB}/{TOKEN}//"),
            format!("/d/{HUB}/short"),
            format!("/d/{HUB}/{}", "a".repeat(129)),
            format!("/d/{HUB}/{TOKEN}=="),
            format!("/d/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/{TOKEN}"),
            format!("/d/{}/{TOKEN}", "a".repeat(31)),
            format!("/d/{HUB}/{TOKEN}/.."),
            format!("/d/{HUB}/{TOKEN}/."),
            format!("/d/{HUB}/{TOKEN}/%2e%2e"),
            format!("/d/{HUB}/{TOKEN}/%2E"),
            format!("/d/{HUB}/{TOKEN}/.%2e"),
            format!("/d/{HUB}/{TOKEN}/a%2fb"),
            format!("/d/{HUB}/{TOKEN}/a%2F"),
            format!("/d/{HUB}/{TOKEN}/a%5cb"),
            format!("/d/{HUB}/{TOKEN}/a%00"),
            format!("/d/{HUB}/{TOKEN}/a%2"),
            format!("/d/{HUB}/{TOKEN}/a%zz"),
            format!("/d/{HUB}/{TOKEN}/a b"),
            format!("/d/{HUB}/{TOKEN}/a\"b"),
            format!("/d/{HUB}/{TOKEN}/{}", "x".repeat(129)),
            format!("/c/{HUB}/{TOKEN}"),
        ] {
            assert!(parse_download_path(&bad).is_none(), "{bad}");
        }
        assert!(parse_download_path(&format!("/d/{HUB}/{TOKEN}/{}", "x".repeat(128))).is_some());
    }

    #[test]
    fn methods() {
        assert!(download_method_allowed("GET") && download_method_allowed("HEAD"));
        for bad in ["POST", "PUT", "DELETE", "OPTIONS", "get", ""] {
            assert!(!download_method_allowed(bad), "{bad}");
        }
        assert_eq!(DOWNLOAD_ALLOW, "GET, HEAD");
    }

    #[test]
    fn heads_say_whether_they_are_downloads() {
        assert_eq!(request("/d").download_filename(), Some(None));
        assert_eq!(request("/d/app.ipa").download_filename(), Some(Some("app.ipa")));
        assert!(request("/d").is_download() && request("/d/a%20b.zip").is_download());
        for card in [
            "/",
            "/og.png",
            "/unlock",
            "/action",
            "/assets/a.js",
            "/d/",
            "/d/a/b",
            "/dx",
            "/d/..",
            "",
        ] {
            assert!(!request(card).is_download(), "{card}");
            assert_eq!(request(card).download_filename(), None, "{card}");
        }
    }

    #[test]
    fn active_or_malformed_types_become_opaque() {
        for kept in [
            "application/zip",
            "application/octet-stream",
            "video/mp4",
            "image/png",
            "text/plain",
            "text/plain; charset=utf-8",
            "text/plain;charset=\"utf-8\"",
            "application/vnd.android.package-archive",
            "application/json",
            "application/pdf",
            " image/jpeg ",
        ] {
            assert_eq!(download_content_type(Some(kept)), kept.trim(), "{kept}");
        }
        for active in [
            "text/html",
            "TEXT/HTML; charset=utf-8",
            "application/xhtml+xml",
            "image/svg+xml",
            "text/xml",
            "application/xml",
            "application/rss+xml",
            "application/atom+xml",
            "application/xslt+xml",
            "text/xsl",
            "text/javascript",
            "application/javascript",
            "application/ecmascript",
            "application/x-javascript",
            "text/jscript",
            "text/livescript",
            "text/x-ecmascript",
            "multipart/x-mixed-replace; boundary=x",
            "application/xml-dtd",
            "text/vnd.html",
        ] {
            assert_eq!(download_content_type(Some(active)), OPAQUE_CONTENT_TYPE, "{active}");
        }
        for malformed in [
            "",
            "text",
            "text/",
            "/plain",
            "text/plain, text/html",
            "text/plain,text/html",
            "text/plain; charset",
            "text/plain; charset=",
            "text/plain; charset=\"utf-8",
            "text/plain; charset=\"a\\\"b\"",
            "text/plain; =x",
            "text/plain x",
            "text /plain",
            "text/pl ain",
            "text/plain\r\nx-evil: 1",
            "text/plain\u{0}",
            "text/plaïn",
            "text/plain;;",
        ] {
            assert_eq!(
                download_content_type(Some(malformed)),
                OPAQUE_CONTENT_TYPE,
                "{malformed:?}"
            );
        }
        assert_eq!(download_content_type(None), OPAQUE_CONTENT_TYPE);
    }

    #[test]
    fn dispositions_are_always_attachments() {
        for kept in [
            "attachment",
            "Attachment",
            "ATTACHMENT; filename=\"a.zip\"",
            "attachment;filename=a.zip",
            "attachment; filename*=UTF-8''%E2%82%AC.txt",
            // The shared vectors (cf/test/download.test.ts has the same).
            "attachment ; filename=\"a.bin\"",
            "ATTACHMENT; filename=\"a.bin\"",
            "attachment\t;x=1",
        ] {
            assert_eq!(download_content_disposition(Some(kept), Some("x.bin")), kept, "{kept}");
        }
        for forced in [
            "inline",
            "inline; filename=\"a.html\"",
            "attachmentx",
            "attachment inline",
            "attachment\tx",
            "attachment x; filename=a.png",
            "form-data; name=x",
            "",
            "attachment\r\nset-cookie: a=1",
            "attachment; filename=\"ü\"",
        ] {
            assert_eq!(
                download_content_disposition(Some(forced), None),
                "attachment",
                "{forced:?}"
            );
            assert_eq!(
                download_content_disposition(Some(forced), Some("app.ipa")),
                "attachment; filename=\"app.ipa\"",
                "{forced:?}"
            );
        }
        assert_eq!(download_content_disposition(None, None), "attachment");
        assert_eq!(
            attachment_for(Some("Pill%20Build@2x,v=1.zip")),
            "attachment; filename*=UTF-8''Pill%20Build%402x%2Cv%3D1.zip"
        );
        assert_eq!(attachment_for(Some("a@b.zip")), "attachment; filename=\"a@b.zip\"");
    }

    #[test]
    fn answer_headers_are_an_allowlist() {
        let hub = head(&[
            ("Content-Type", "text/html"),
            ("content-type", "image/png"),
            ("Content-Length", "1024"),
            ("content-length", "5"),
            ("Content-Range", "bytes 0-1023/4096"),
            ("Accept-Ranges", "bytes"),
            ("ETag", "\"v3\""),
            ("Content-Disposition", "inline"),
            ("Set-Cookie", "a=1"),
            ("Location", "https://evil.example"),
            ("Link", "<https://evil.example>; rel=preload"),
            ("Cache-Control", "public, max-age=31536000"),
            ("Content-Encoding", "gzip"),
            ("X-Pill-Card-Auth", "ok"),
            ("x-pill-card-private", "1"),
            ("NEL", "{}"),
            ("Report-To", "{}"),
            ("Content-Security-Policy", "default-src *"),
            ("Access-Control-Allow-Origin", "*"),
            ("Last-Modified", "Mon, 01 Jan 2024 00:00:00 GMT"),
            ("Vary", "*"),
            ("X-Frame-Options", "ALLOWALL"),
        ]);
        let out = download_answer_headers(&hub, MAX_DOWNLOAD_RESPONSE, Some("page.html")).unwrap();
        let pairs: Vec<(&str, &str)> = out.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
        assert_eq!(
            pairs,
            vec![
                ("content-length", "1024"),
                ("content-range", "bytes 0-1023/4096"),
                ("accept-ranges", "bytes"),
                ("etag", "\"v3\""),
                ("content-type", OPAQUE_CONTENT_TYPE),
                ("content-disposition", "attachment; filename=\"page.html\""),
            ]
        );
        // Nothing at all: still typed and an attachment.
        let out = download_answer_headers(&CardResponseHead::default(), MAX_DOWNLOAD_RESPONSE, None).unwrap();
        assert_eq!(
            out,
            vec![
                ("content-type".to_owned(), OPAQUE_CONTENT_TYPE.to_owned()),
                ("content-disposition".to_owned(), "attachment".to_owned()),
            ]
        );
        // Lengths that are not plain digits, and values that are not plain, are dropped.
        for bad in ["-1", "1,2", "0x10", "", "1 2", "١٢"] {
            let out = download_answer_headers(&head(&[("content-length", bad)]), 100, None).unwrap();
            assert!(!out.iter().any(|(n, _)| n == "content-length"), "{bad}");
        }
        let out = download_answer_headers(&head(&[("etag", "\"a\r\nb\"")]), 100, None).unwrap();
        assert!(!out.iter().any(|(n, _)| n == "etag"));
    }

    #[test]
    fn a_declared_length_past_the_cap_is_refused() {
        let max = MAX_DOWNLOAD_RESPONSE;
        let ok = download_answer_headers(&head(&[("content-length", &max.to_string())]), max, None).unwrap();
        assert_eq!(ok[0], ("content-length".to_owned(), max.to_string()));
        assert_eq!(
            download_answer_headers(&head(&[("content-length", &(max + 1).to_string())]), max, None),
            Err(DownloadRefusal::TooLarge)
        );
        // Past what a u64 holds: too large, never a wrap.
        assert_eq!(
            download_answer_headers(&head(&[("content-length", "99999999999999999999")]), max, None),
            Err(DownloadRefusal::TooLarge)
        );
        assert!(download_answer_headers(&head(&[("content-length", "00000000000000000001")]), max, None).is_ok());
        assert_eq!(MAX_DOWNLOAD_RESPONSE, 2_147_483_648);
        assert_eq!(DOWNLOAD_LIFETIME_MS, 1_800_000);
        // Over 64 MiB: a download is not held to a card's cap.
        const { assert!(MAX_DOWNLOAD_RESPONSE > crate::card::MAX_CARD_RESPONSE) };
    }

    #[test]
    fn the_security_headers_are_exact() {
        assert_eq!(
            DOWNLOAD_CSP,
            "sandbox; default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        );
        let names: Vec<&str> = DOWNLOAD_SECURITY_HEADERS.iter().map(|(n, _)| *n).collect();
        assert_eq!(
            names,
            [
                "content-security-policy",
                "x-content-type-options",
                "referrer-policy",
                "x-robots-tag",
                "cache-control"
            ]
        );
        assert!(!DOWNLOAD_CSP.contains("allow-"));
    }
}
