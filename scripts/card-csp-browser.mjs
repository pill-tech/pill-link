// The card CSP in real browsers (Chromium and WebKit, via Playwright): run
// by scripts/card-csp-browser.sh against a real Rust relay and the
// card_page_hub example. A card is sandboxed without allow-same-origin, so
// its document's origin is opaque ("null"); its inline and external
// scripts, stylesheets and images must still load, and
// fetch('{base}/action', { mode: 'no-cors', method: 'POST', … }) must reach
// the hub, and fetch() of a data: and a blob: URL must work, with no CSP
// violation but the one expected: another card's action on the same origin
// is refused. Its forms must reach the card itself (an unlock, answered by a
// 303 back to the card; a form with no action, from the card's URL with and
// without its trailing `/`), and never another card or another site.
//
// Env: CARD_URLS (space-separated `mode=url` pairs, each a card page ending
// in `/`), STATS_URL (the hub's per-token action counts, fetched directly),
// PROBE_RELAY (the relay's origin, for the CSP variant probe).
//
// The probe serves the same card through a small proxy that swaps the CSP
// for variants (the old one, connect-src on the origin only, connect-src on
// the card's path with default-src 'self' only): what each browser does
// with them is printed, never asserted. It shows why the relay names the
// card's own URL.

import http from "node:http";
import { chromium, webkit } from "playwright";

const cardUrls = (process.env.CARD_URLS ?? "").split(/\s+/).filter(Boolean).map((pair) => pair.split(/=(.*)/s, 2));
const statsUrl = process.env.STATS_URL ?? "";
const probeRelay = process.env.PROBE_RELAY ?? "";
const browsers = { chromium, webkit };
let failed = 0;

function check(ok, what) {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}`);
  if (!ok) failed += 1;
}

async function stats() {
  return await (await fetch(statsUrl)).json();
}

async function visit(browser, url) {
  const context = await browser.newContext();
  const page = await context.newPage();
  const console_ = [];
  page.on("console", (m) => console_.push(`${m.type()}: ${m.text()}`));
  const answer = await page.goto(url, { waitUntil: "load" });
  const csp = answer?.headers()["content-security-policy"] ?? "";
  const result = await page.evaluate(() => window.__run());
  await context.close();
  return { csp, result, console: console_ };
}

/** Submits the form `id` of the card at `url`: where the page ended, and the CSP directives that refused something. */
async function submit(browser, url, id) {
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto(url, { waitUntil: "load" });
  const started = page.url();
  const sent = [];
  page.on("request", (r) => r.isNavigationRequest() && sent.push(`${r.method()} ${r.url()}`));
  await page.evaluate((form) => document.getElementById(form).requestSubmit(), id);
  // Either it navigates, or the browser reports the refusal.
  await Promise.race([
    page.waitForURL((to) => to.href !== started, { timeout: 5000 }),
    page.waitForFunction(() => window.__v.some((v) => String(v.directive).startsWith("form-action")), null, { timeout: 5000 }),
  ]).catch(() => {});
  await page.waitForLoadState("load").catch(() => {});
  const refused = await page.evaluate(() => (window.__v ?? []).map((v) => v.directive)).catch(() => []);
  const ended = page.url();
  await context.close();
  return { started, ended, sent, refused };
}

const proven = {};

for (const [name, launcher] of Object.entries(browsers)) {
  const browser = await launcher.launch();
  console.log(`\n== ${name} ${browser.version()}`);
  for (const [mode, url] of cardUrls) {
    const token = new URL(url).pathname.split("/")[3];
    const before = (await stats())[token] ?? 0;
    const { csp, result, console: lines } = await visit(browser, url);
    const after = (await stats())[token] ?? 0;
    console.log(`-- ${mode}: ${url}\n   csp: ${csp}\n   ${JSON.stringify(result)}`);
    for (const line of lines) console.log(`   console ${line}`);
    const what = `${name} ${mode}`;
    check(!csp.includes("allow-same-origin") && csp.startsWith("sandbox allow-scripts allow-forms;"), `${what}: sandboxed, never allow-same-origin`);
    check(result.origin === "null", `${what}: window.origin is "null" (opaque), got ${result.origin}`);
    for (const key of ["inline", "relJs", "absJs", "relCss", "absCss", "relImg", "absImg"]) {
      check(result[key] === true, `${what}: ${key} loaded`);
    }
    for (const key of ["action", "actionQuery", "relAction", "dataFetch", "blobFetch"]) {
      check(result[key] === "ok", `${what}: ${key} fetch ${result[key]}`);
    }
    check(after - before === 3, `${what}: 3 actions reached the hub (got ${after - before})`);
    check(result.otherCard.startsWith("blocked"), `${what}: another card's action is refused (${result.otherCard})`);
    const unexpected = result.violations.filter((v) => !String(v.uri).includes("AnotherCardsToken"));
    check(unexpected.length === 0, `${what}: 0 CSP violations besides the other card (${JSON.stringify(result.violations)})`);
    const unlocks = async (t) => (await stats())[`unlock:${t}`] ?? 0;
    const unlocked = await unlocks(token);
    const base = url.replace(/\/$/, "");
    const forms = await Promise.all(
      [
        ["unlock", url, `${url}?unlocked=1`],
        ["own", url, `${url}?q=1`],
        ["own", base, `${base}?q=1`],
        ["other", url, null],
        ["away", url, null],
      ].map(async ([id, from, to]) => ({ id, to, ...(await submit(browser, from, id)) })),
    );
    for (const { id, to, started, ended, sent, refused } of forms) {
      const how = `${what}: form #${id} from ${started.endsWith("/") ? ".../" : "..."}`;
      if (to !== null) check(ended === to && refused.length === 0, `${how} arrives (${ended}${refused.length ? `, refused by ${refused}` : ""})`);
      else check(ended === started && refused.includes("form-action"), `${how} is refused (${ended}, ${JSON.stringify(refused)}, sent ${JSON.stringify(sent)})`);
    }
    check((await unlocks(token)) - unlocked === 1, `${what}: 1 unlock reached the hub`);
    check((await unlocks("AnotherCardsTokenNotThisOne")) === 0, `${what}: no unlock reached the other card`);
    proven[`${name} ${mode}`] = { csp, ...result };
  }
  await browser.close();
}

const others = (await stats()).AnotherCardsTokenNotThisOne ?? 0;
check(others === 0, `no action ever reached the other card (${others})`);

// ---------------------------------------------------------------- probe (printed, not asserted)

if (probeRelay && cardUrls.length > 0) {
  const variants = {
    "old (default-src 'self' only)": () => "sandbox allow-scripts allow-forms; default-src 'self' 'unsafe-inline' data: blob:; base-uri 'none'",
    "connect-src origin only": (origin) =>
      `sandbox allow-scripts allow-forms; default-src 'self' 'unsafe-inline' data: blob:; connect-src ${origin}; base-uri 'none'`,
    "form-action 'self'": (origin, base) =>
      `sandbox allow-scripts allow-forms; default-src 'self' 'unsafe-inline' data: blob:; connect-src ${origin}${base}/ data: blob:; form-action 'self'; base-uri 'none'`,
    "card path in connect-src, form-action (shipped)": (origin, base) =>
      `sandbox allow-scripts allow-forms; default-src 'self' 'unsafe-inline' data: blob:; connect-src ${origin}${base}/ data: blob:; form-action ${origin}${base} ${origin}${base}/; base-uri 'none'`,
  };
  let variant = null;
  const relay = new URL(probeRelay);
  const proxy = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", async () => {
      const own = `http://127.0.0.1:${proxy.address().port}`;
      const answer = await fetch(`${relay.origin}${req.url}`, {
        method: req.method,
        headers: { "content-type": req.headers["content-type"] ?? "text/plain" },
        body: req.method === "POST" ? Buffer.concat(chunks) : undefined,
      });
      const base = req.url.split("/").slice(0, 4).join("/");
      let body = Buffer.from(await answer.arrayBuffer());
      const type = answer.headers.get("content-type") ?? "text/plain";
      if (type.startsWith("text/html")) body = Buffer.from(body.toString("utf8").replaceAll(relay.origin, own));
      res.writeHead(answer.status, {
        "content-type": type,
        "cache-control": "no-store",
        "content-security-policy": variants[variant](own, base),
      });
      res.end(body);
    });
  });
  await new Promise((resolve) => proxy.listen(0, "127.0.0.1", resolve));
  const path = new URL(cardUrls[0][1]).pathname;
  const url = `http://127.0.0.1:${proxy.address().port}${path}`;
  console.log(`\n== probe: CSP variants through ${url}`);
  const rows = [];
  for (const [name, launcher] of Object.entries(browsers)) {
    const browser = await launcher.launch();
    for (const key of Object.keys(variants)) {
      variant = key;
      const { result } = await visit(browser, url);
      const went = async (id) => {
        const { started, ended, refused } = await submit(browser, url, id);
        return refused.includes("form-action") ? "blocked" : ended === started ? "stayed" : "sent";
      };
      const [own, other] = await Promise.all([went("own"), went("other")]);
      const loaded = ["inline", "relJs", "absJs", "relCss", "absCss", "relImg", "absImg"].filter((k) => result[k]).length;
      rows.push(
        `${name.padEnd(8)} | ${key.padEnd(48)} | assets ${loaded}/7 | action ${result.action.slice(0, 7).padEnd(7)} | ?t= ${result.actionQuery.slice(0, 7).padEnd(7)} | relative ${result.relAction.slice(0, 7).padEnd(7)} | data: ${result.dataFetch.slice(0, 7).padEnd(7)} | blob: ${result.blobFetch.slice(0, 7).padEnd(7)} | other card ${result.otherCard.slice(0, 7).padEnd(7)} | own form ${own.padEnd(7)} | other card's form ${other.padEnd(7)} | violations ${result.violations.length}`,
      );
    }
    await browser.close();
  }
  proxy.close();
  for (const row of rows) console.log(row);
}

console.log(failed === 0 ? "\nall card CSP browser checks passed" : `\n${failed} card CSP browser checks FAILED`);
process.exit(failed === 0 ? 0 : 1);
