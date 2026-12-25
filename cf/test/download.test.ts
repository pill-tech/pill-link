// The pure side of downloads (src/download.ts), in parity with
// crates/protocol/src/download.rs: the path grammar (404s that never wake a
// hub), methods, the hub's opt-in, the Content-Type and Content-Disposition
// rules, the answer-header allowlist and the declared-length cap, the
// security headers, and the relay's own answers.

import assert from "node:assert/strict";
import { test } from "node:test";

import {
  DOWNLOAD_CSP,
  DOWNLOAD_LIFETIME_MS,
  MAX_DOWNLOAD_LIMIT,
  MAX_DOWNLOAD_RESPONSE,
  MIN_DOWNLOAD_LIMIT,
  OPAQUE_CONTENT_TYPE,
  attachmentFor,
  downloadAnswer,
  downloadAnswerHeaders,
  downloadContentDisposition,
  downloadContentType,
  downloadError,
  downloadFilename,
  downloadMethodAllowed,
  downloadOffline,
  downloadRequestHeaders,
  downloadSubpath,
  downloadsOrigin,
  downloadsOriginSet,
  downloadsRedirectRelayOrigin,
  isDownloadRoute,
  parseDownloadPath,
  takesDownloads,
} from "../src/download.ts";
import { MAX_CARD_HEADER_VALUE, MAX_CARD_RESPONSE } from "../src/card.ts";
import { onHostOf } from "../src/http.ts";

const HUB = "a".repeat(32);
const TOKEN = "Q2FyZHNBcmVQdWJsaWNMaW5r";

test("download paths parse: bare, or one clean filename segment", () => {
  assert.deepEqual(parseDownloadPath(`/d/${HUB}/${TOKEN}`), { hubId: HUB, token: TOKEN, filename: null });
  assert.deepEqual(parseDownloadPath(`/d/${HUB}/${TOKEN}/Pill%20Build@2x.ipa`), {
    hubId: HUB,
    token: TOKEN,
    filename: "Pill%20Build@2x.ipa",
  });
  for (const name of ["app.zip", "a", "x.apk", "clip.mp4", "~a+b,c=d-e_f.g", "%41", "x".repeat(128)]) {
    assert.ok(parseDownloadPath(`/d/${HUB}/${TOKEN}/${name}`), name);
  }
  assert.equal(downloadSubpath(null), "/d");
  assert.equal(downloadSubpath("app.zip"), "/d/app.zip");
  assert.ok(isDownloadRoute("/d") && isDownloadRoute("/d/") && isDownloadRoute(`/d/${HUB}/${TOKEN}`));
  assert.ok(!isDownloadRoute("/dx") && !isDownloadRoute(`/c/${HUB}/${TOKEN}`) && !isDownloadRoute("/"));
});

test("any other download path is refused: trailing slash, extra segments, bad id, token or filename", () => {
  for (const bad of [
    "/d",
    "/d/",
    `/d/${HUB}`,
    `/d/${HUB}/`,
    `/d/${HUB}/${TOKEN}/`,
    `/d/${HUB}/${TOKEN}/a/b`,
    `/d/${HUB}/${TOKEN}/a/`,
    `/d/${HUB}/${TOKEN}//`,
    `/d/${HUB}/short`,
    `/d/${HUB}/${"a".repeat(129)}`,
    `/d/${HUB}/${TOKEN}==`,
    `/d/${"A".repeat(32)}/${TOKEN}`,
    `/d/${"a".repeat(31)}/${TOKEN}`,
    `/d/${HUB}/${TOKEN}/..`,
    `/d/${HUB}/${TOKEN}/.`,
    `/d/${HUB}/${TOKEN}/%2e%2e`,
    `/d/${HUB}/${TOKEN}/%2E`,
    `/d/${HUB}/${TOKEN}/.%2e`,
    `/d/${HUB}/${TOKEN}/a%2fb`,
    `/d/${HUB}/${TOKEN}/a%2F`,
    `/d/${HUB}/${TOKEN}/a%5cb`,
    `/d/${HUB}/${TOKEN}/a%00`,
    `/d/${HUB}/${TOKEN}/a%2`,
    `/d/${HUB}/${TOKEN}/a%zz`,
    `/d/${HUB}/${TOKEN}/a b`,
    `/d/${HUB}/${TOKEN}/a"b`,
    `/d/${HUB}/${TOKEN}/${"x".repeat(129)}`,
    `/c/${HUB}/${TOKEN}`,
  ]) {
    assert.equal(parseDownloadPath(bad), null, bad);
  }
});

test("GET and HEAD only", () => {
  assert.ok(downloadMethodAllowed("GET") && downloadMethodAllowed("HEAD"));
  for (const bad of ["POST", "PUT", "DELETE", "OPTIONS", "get", ""]) assert.ok(!downloadMethodAllowed(bad), bad);
});

test("a head's path says whether it is a download, and its filename", () => {
  assert.equal(downloadFilename("/d"), "");
  assert.equal(downloadFilename("/d/app.ipa"), "app.ipa");
  for (const card of ["/", "/og.png", "/unlock", "/action", "/assets/a.js", "/d/", "/d/a/b", "/dx", "/d/..", ""]) {
    assert.equal(downloadFilename(card), null, card);
  }
});

test("hubs opt in with exactly downloads=1, apart from cards", () => {
  for (const on of ["?downloads=1", "downloads=1", "?cards=1&downloads=1", "?downloads=1&cards=1", "?x=2&downloads=1"]) {
    assert.ok(takesDownloads(on), on);
  }
  for (const off of ["", "?", "?cards=1", "?downloads=0", "?downloads=10", "?downloads", "?xdownloads=1", "?downloads=%31"]) {
    assert.ok(!takesDownloads(off), off);
  }
});

test("only range and if-range reach the hub, never cookies, credentials, referrers or origins", () => {
  const headers = new Headers({
    Cookie: "sid=1",
    Authorization: "Bearer x",
    Referer: "https://evil.example",
    Origin: "https://evil.example",
    "User-Agent": "curl/8",
    Accept: "*/*",
    "If-Range": '"v3"',
    Range: "bytes=0-1023",
  });
  assert.deepEqual(downloadRequestHeaders(headers, MAX_CARD_HEADER_VALUE), [
    ["range", "bytes=0-1023"],
    ["if-range", '"v3"'],
  ]);
  assert.deepEqual(downloadRequestHeaders(new Headers({ Range: "1".repeat(MAX_CARD_HEADER_VALUE + 1) }), MAX_CARD_HEADER_VALUE), []);
  assert.deepEqual(downloadRequestHeaders(new Headers(), MAX_CARD_HEADER_VALUE), []);
});

test("active or malformed types become application/octet-stream", () => {
  for (const kept of [
    "application/zip",
    "application/octet-stream",
    "video/mp4",
    "image/png",
    "text/plain",
    "text/plain; charset=utf-8",
    'text/plain;charset="utf-8"',
    "application/vnd.android.package-archive",
    "application/json",
    "application/pdf",
    " image/jpeg ",
  ]) {
    assert.equal(downloadContentType(kept), kept.trim(), kept);
  }
  for (const active of [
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
  ]) {
    assert.equal(downloadContentType(active), OPAQUE_CONTENT_TYPE, active);
  }
  for (const malformed of [
    "",
    "text",
    "text/",
    "/plain",
    "text/plain, text/html",
    "text/plain,text/html",
    "text/plain; charset",
    "text/plain; charset=",
    'text/plain; charset="utf-8',
    'text/plain; charset="a\\"b"',
    "text/plain; =x",
    "text/plain x",
    "text /plain",
    "text/pl ain",
    "text/plain\r\nx-evil: 1",
    "text/plain\u0000",
    "text/plaïn",
    "text/plain;;",
  ]) {
    assert.equal(downloadContentType(malformed), OPAQUE_CONTENT_TYPE, JSON.stringify(malformed));
  }
  assert.equal(downloadContentType(null), OPAQUE_CONTENT_TYPE);
});

test("dispositions are always attachments, naming the link's filename when forced", () => {
  for (const kept of [
    "attachment",
    "Attachment",
    'ATTACHMENT; filename="a.zip"',
    "attachment;filename=a.zip",
    "attachment; filename*=UTF-8''%E2%82%AC.txt",
    // The shared vectors (crates/protocol/src/download.rs has the same).
    'attachment ; filename="a.bin"',
    'ATTACHMENT; filename="a.bin"',
    "attachment\t;x=1",
  ]) {
    assert.equal(downloadContentDisposition(kept, "x.bin"), kept, kept);
  }
  for (const forced of ["inline", 'inline; filename="a.html"', "attachmentx", "attachment inline", "attachment\tx", "attachment x; filename=a.png", "form-data; name=x", "", "attachment\r\nset-cookie: a=1", 'attachment; filename="ü"']) {
    assert.equal(downloadContentDisposition(forced, null), "attachment", JSON.stringify(forced));
    assert.equal(downloadContentDisposition(forced, "app.ipa"), 'attachment; filename="app.ipa"', JSON.stringify(forced));
  }
  assert.equal(downloadContentDisposition(null, null), "attachment");
  assert.equal(attachmentFor("Pill%20Build@2x,v=1.zip"), "attachment; filename*=UTF-8''Pill%20Build%402x%2Cv%3D1.zip");
  assert.equal(attachmentFor("a@b.zip"), 'attachment; filename="a@b.zip"');
});

test("answer headers are an allowlist: the first of each, type and disposition forced, everything else stripped", () => {
  const out = downloadAnswerHeaders(
    [
      ["Content-Type", "text/html"],
      ["content-type", "image/png"],
      ["Content-Length", "1024"],
      ["content-length", "5"],
      ["Content-Range", "bytes 0-1023/4096"],
      ["Accept-Ranges", "bytes"],
      ["ETag", '"v3"'],
      ["Content-Disposition", "inline"],
      ["Set-Cookie", "a=1"],
      ["Location", "https://evil.example"],
      ["Link", "<https://evil.example>; rel=preload"],
      ["Cache-Control", "public, max-age=31536000"],
      ["Content-Encoding", "gzip"],
      ["X-Pill-Card-Auth", "ok"],
      ["x-pill-card-private", "1"],
      ["NEL", "{}"],
      ["Report-To", "{}"],
      ["Content-Security-Policy", "default-src *"],
      ["Access-Control-Allow-Origin", "*"],
      ["Last-Modified", "Mon, 01 Jan 2024 00:00:00 GMT"],
      ["Vary", "*"],
      ["X-Frame-Options", "ALLOWALL"],
    ],
    MAX_DOWNLOAD_RESPONSE,
    "page.html",
  );
  assert.deepEqual(out, [
    ["content-length", "1024"],
    ["content-range", "bytes 0-1023/4096"],
    ["accept-ranges", "bytes"],
    ["etag", '"v3"'],
    ["content-type", OPAQUE_CONTENT_TYPE],
    ["content-disposition", 'attachment; filename="page.html"'],
  ]);
  assert.deepEqual(downloadAnswerHeaders([], MAX_DOWNLOAD_RESPONSE, null), [
    ["content-type", OPAQUE_CONTENT_TYPE],
    ["content-disposition", "attachment"],
  ]);
  for (const bad of ["-1", "1,2", "0x10", "", "1 2", "١٢"]) {
    const headers = downloadAnswerHeaders([["content-length", bad]], 100, null);
    assert.ok(Array.isArray(headers) && !headers.some(([n]) => n === "content-length"), bad);
  }
  const etag = downloadAnswerHeaders([["etag", '"a\r\nb"']], 100, null);
  assert.ok(Array.isArray(etag) && !etag.some(([n]) => n === "etag"));
});

test("a declared length past the cap is refused, never wrapped", () => {
  const max = MAX_DOWNLOAD_RESPONSE;
  assert.deepEqual(downloadAnswerHeaders([["content-length", String(max)]], max, null)[0], ["content-length", String(max)]);
  assert.equal(downloadAnswerHeaders([["content-length", String(max + 1)]], max, null), "too-large");
  assert.equal(downloadAnswerHeaders([["content-length", "99999999999999999999"]], max, null), "too-large");
  assert.ok(Array.isArray(downloadAnswerHeaders([["content-length", "00000000000000000001"]], max, null)));
  assert.equal(MAX_DOWNLOAD_RESPONSE, 2_147_483_648);
  assert.equal(MIN_DOWNLOAD_LIMIT, 1_048_576);
  assert.equal(MAX_DOWNLOAD_LIMIT, 17_179_869_184);
  assert.equal(DOWNLOAD_LIFETIME_MS, 1_800_000);
  assert.ok(MAX_DOWNLOAD_RESPONSE > MAX_CARD_RESPONSE, "a download is not held to a card's cap");
});

test("every answer carries the download security headers, over anything the hub said", () => {
  const headers = downloadAnswer([["content-type", "application/zip"], ["cache-control", "public"]]);
  assert.equal(headers.get("content-security-policy"), DOWNLOAD_CSP);
  assert.equal(DOWNLOAD_CSP, "sandbox; default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
  assert.equal(headers.get("cache-control"), "private, no-store, no-transform");
  assert.equal(headers.get("x-content-type-options"), "nosniff");
  assert.equal(headers.get("referrer-policy"), "no-referrer");
  assert.equal(headers.get("x-robots-tag"), "noindex, nofollow");
  assert.equal(headers.get("content-type"), "application/zip");
  const offline = downloadOffline();
  assert.equal(offline.status, 503);
  assert.equal(offline.headers.get("retry-after"), "30");
  assert.equal(offline.headers.get("content-type"), "text/plain; charset=utf-8");
  assert.equal(offline.headers.get("cache-control"), "private, no-store, no-transform");
  assert.equal(offline.headers.get("content-security-policy"), DOWNLOAD_CSP);
  const missing = downloadError(404, "not found");
  assert.equal(missing.headers.get("x-robots-tag"), "noindex, nofollow");
});

test("the downloads origin is a canonical http(s) origin, or unset", () => {
  const origin = (value: string | undefined, extra: Record<string, string> = {}) =>
    downloadsOrigin({ PILL_LINK_DOWNLOADS_ORIGIN: value, ...extra });
  assert.equal(origin("https://dl.example.net"), "https://dl.example.net");
  assert.equal(origin(" https://DL.Example.net:443/ "), "https://dl.example.net");
  assert.equal(origin("http://localhost:8788"), "http://localhost:8788");
  for (const bad of [
    undefined,
    "",
    " ",
    "dl.example.net",
    "https://",
    "https:///x",
    "javascript:alert(1)",
    "ftp://dl.example.net",
    "wss://dl.example.net",
    "https://dl.example.net/files",
    "https://user@dl.example.net",
    "https://user:pass@dl.example.net",
    "https://dl.example.net?x=1",
    "https://dl.example.net/#f",
    "https://dl.example.net:0",
    "https://dl.example.net:99999",
    // Never matched by a request, whose host is read without the dot.
    "https://dl.example.net.",
    "https://dl.example.net.:8443",
    "https://dl.example.net, https://other.example",
    // A host the URL parser refuses must not throw on every request.
    "https://999.999.999.999",
  ]) {
    assert.equal(origin(bad), null, String(bad));
    // Set but unusable is not unset: the relay's own origin must not serve instead.
    assert.equal(downloadsOriginSet({ PILL_LINK_DOWNLOADS_ORIGIN: bad }), (bad ?? "").trim() !== "", String(bad));
  }
});

test("a downloads origin on the host of the relay, the app, the cards origin or the secret form is unusable", () => {
  const env = {
    PILL_LINK_PUBLIC_URL: "https://pill.link",
    PILL_LINK_APP_URL: "https://app.pill.link/x",
    PILL_LINK_CARDS_ORIGIN: "https://cards.example.org",
    PILL_LINK_SECRETS_URL: "https://secrets.pill.link/form?x=1",
  };
  // Whatever the scheme or port: routes are kept apart by hostname.
  for (const host of ["PILL.link", "app.pill.link", "cards.example.org", "secrets.pill.link"]) {
    for (const own of [`https://${host}/`, `http://${host}`, `https://${host}:8443`, `https://${host}.`]) {
      const taken = { ...env, PILL_LINK_DOWNLOADS_ORIGIN: own };
      assert.equal(downloadsOrigin(taken), null, own);
      assert.equal(downloadsOriginSet(taken), true);
    }
  }
  // However the other setting writes the host.
  for (const [name, other] of [
    ["PILL_LINK_PUBLIC_URL", "https://dl.example.net:8443"],
    ["PILL_LINK_PUBLIC_URL", "https://DL.example.net."],
    ["PILL_LINK_APP_URL", "https://user@dl.example.net/x"],
    ["PILL_LINK_SECRETS_URL", "http://dl.example.net:3000?y"],
  ] as const) {
    assert.equal(downloadsOrigin({ PILL_LINK_DOWNLOADS_ORIGIN: "https://dl.example.net", [name]: other }), null, `${name}=${other}`);
  }
  assert.equal(downloadsOrigin({ ...env, PILL_LINK_DOWNLOADS_ORIGIN: "https://dl.pill.link" }), "https://dl.pill.link");
});

test("only 1 or true turns the redirect on", () => {
  for (const on of ["1", "true", " TRUE ", "True"]) {
    assert.equal(downloadsRedirectRelayOrigin({ PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN: on }), true, on);
  }
  for (const off of [undefined, "", "0", "false", "yes", "on", "11"]) {
    assert.equal(downloadsRedirectRelayOrigin({ PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN: off }), false, String(off));
  }
});

test("a host is matched whole, fully qualified or not, on any port unless the origin names one", () => {
  const on = (url: string, origin = "https://dl.example.net", relay?: string) => onHostOf(new URL(url), origin, relay);
  for (const same of [
    "https://dl.example.net/x",
    "https://DL.example.net:443",
    "https://dl.example.net./x",
    "http://dl.example.net",
    "https://dl.example.net:8443",
    "https://dl.example.net.:2053/x",
    "http://dl.example.net:8080",
  ]) {
    assert.ok(on(same), same);
    assert.ok(on(same, "https://dl.example.net", "https://pill.link"), same);
  }
  for (const other of ["https://example.net", "https://x.dl.example.net", "https://dl.example.net.evil.example", "https://x.dl.example.net:8443"]) {
    assert.ok(!on(other), other);
  }
  // An origin with a port: that port alone.
  assert.ok(on("http://localhost.:8788/", "http://localhost:8788"));
  assert.ok(!on("http://localhost:8789/", "http://localhost:8788"));
  assert.ok(!on("http://localhost/", "http://localhost:8788"));
  // One that shares the relay's hostname: only the port tells them apart.
  assert.ok(on("https://pill.link/", "https://pill.link", "https://pill.link:8443"));
  assert.ok(!on("https://pill.link:8443/", "https://pill.link", "https://pill.link:8443"));
});
