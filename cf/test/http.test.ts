// The pure HTTP helpers shared by the Worker and the Durable Object.

import assert from "node:assert/strict";
import { test } from "node:test";

import { addressKey, joinRedirect, percentEncode, redirectBase, relayOrigin, text, withSecurityHeaders } from "../src/http.ts";

test("percent-encoding as the Rust relay", () => {
  assert.equal(percentEncode("https://pill.link:443"), "https%3A%2F%2Fpill.link%3A443");
  assert.equal(percentEncode("a-b_c.d~e"), "a-b_c.d~e");
  assert.equal(percentEncode("!'()*é"), "%21%27%28%29%2A%C3%A9");
});

test("security headers on every plain answer, HSTS over HTTPS only", () => {
  const plain = withSecurityHeaders(text("x"), false);
  assert.equal(plain.headers.get("x-content-type-options"), "nosniff");
  assert.equal(plain.headers.get("referrer-policy"), "no-referrer");
  assert.equal(plain.headers.get("x-frame-options"), "DENY");
  assert.equal(plain.headers.get("strict-transport-security"), null);
  assert.equal(withSecurityHeaders(text("x"), true).headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains");
});

test("the security headers leave a declared length and its body alone", async () => {
  const sized = withSecurityHeaders(new Response("hello", { status: 206, headers: { "Content-Length": "5" } }), true);
  assert.equal(sized.status, 206);
  assert.equal(sized.headers.get("content-length"), "5");
  assert.equal(await sized.text(), "hello");
  // HEAD: a length, and no body.
  const head = withSecurityHeaders(new Response(null, { headers: { "Content-Length": "5" } }), true);
  assert.equal(head.headers.get("content-length"), "5");
  assert.equal(head.body, null);
});

test("addresses are limited per IPv4 address or IPv6 /64", () => {
  const key = (ip: string) => addressKey(new Request("https://pill.link/", { headers: { "CF-Connecting-IP": ip } }));
  assert.equal(key("203.0.113.9"), "203.0.113.9");
  assert.equal(key("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::/64");
  assert.equal(key("2001:db8:1:2::9"), "2001:db8:1:2::/64");
  assert.equal(key("2001:db8::1"), "2001:db8:0:0::/64");
  assert.equal(addressKey(new Request("https://pill.link/")), "unknown");
});

test("the relay origin is its public URL, else where it was reached", () => {
  const request = new Request("http://127.0.0.1:8787/v1/hub/connect/x");
  assert.equal(relayOrigin({ PILL_LINK_PUBLIC_URL: "https://Pill.Link/" }, request), "https://pill.link");
  assert.equal(relayOrigin({}, request), "http://127.0.0.1:8787");
  // A public URL with a path is not an origin: it matches no proof.
  assert.equal(relayOrigin({ PILL_LINK_PUBLIC_URL: "https://pill.link/a" }, request), "invalid:PILL_LINK_PUBLIC_URL");
});

test("redirectBase: http(s) only, no fragment, backslash, space or control character; trailing slashes trimmed", () => {
  assert.equal(redirectBase("https://app.pill.link/"), "https://app.pill.link");
  assert.equal(redirectBase(" https://app.pill.link// "), "https://app.pill.link");
  assert.equal(redirectBase("http://127.0.0.1:5173/x?a=1"), "http://127.0.0.1:5173/x?a=1");
  // Browsers read a backslash as `/`: the host would not be the one it seems.
  for (const bad of ["https://\\evil.example", "https://evil.example\\.pill.link", "https://app.pill.link/a\\b", "https://app.pill.link\\"]) {
    assert.equal(redirectBase(bad), null, bad);
  }
  for (const bad of [undefined, "", "javascript:alert(1)", "https://", "https:///x", "https://a/#k", "https://a b", "https://a\u0000", "//a.example"]) {
    assert.equal(redirectBase(bad), null, String(bad));
  }
});

test("joinRedirect appends a path segment and a query, keeping the base's own", () => {
  assert.equal(joinRedirect("https://a.example", "secret", "x=1"), "https://a.example/secret?x=1");
  assert.equal(joinRedirect("https://a.example/p/", "secret", "x=1"), "https://a.example/p/secret?x=1");
  assert.equal(joinRedirect("https://a.example/p?y=2", "h", "x=1"), "https://a.example/p/h?y=2&x=1");
});
