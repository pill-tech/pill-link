// The MCP authorization page's CSP in real browsers (Chromium and WebKit, via
// Playwright): run by scripts/card-csp-browser.sh against a real Rust relay
// and the card_page_hub example. The page is on the relay's own origin, so no
// script may run in it; what an authorization needs must work without one: its
// style, a form posted back to the hub, polling with
// <meta http-equiv="refresh">, and the last redirect to the client's callback
// on another origin. A form to anywhere else is refused.
//
// Env: AUTHORIZE_URL (https://<relay>/mcp/<hub_id>/oauth/authorize).

import http from "node:http";
import { chromium, webkit } from "playwright";

const authorize = process.env.AUTHORIZE_URL;
let failed = 0;
function check(ok, what) {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}`);
  if (!ok) failed += 1;
}

const reached = [];
const client = http.createServer((req, res) => {
  reached.push(req.url);
  res.end("back at the client");
});
await new Promise((resolve) => client.listen(0, "127.0.0.1", resolve));
const callback = `http://127.0.0.1:${client.address().port}/callback`;

/** Submits a form as its button would. Not a click: Playwright's waits for the navigation a refused form never makes. */
const submit = (page, form) => page.evaluate((id) => document.getElementById(id).requestSubmit(), form);

for (const [name, launcher] of Object.entries({ chromium, webkit })) {
  const browser = await launcher.launch();
  const page = await browser.newPage();
  const url = `${authorize}?cb=${callback}`;
  const answer = await page.goto(url, { waitUntil: "load" });
  check(answer.headers()["content-security-policy"]?.includes("default-src 'none'"), `${name}: the relay's CSP`);
  check((await page.title()) === "authorize", `${name}: no inline script ran (title ${await page.title()})`);
  check((await page.locator("h1").evaluate((el) => getComputedStyle(el).color)) === "rgb(1, 2, 3)", `${name}: the page is styled`);

  reached.length = 0;
  await submit(page, "away");
  await page.waitForTimeout(500);
  check(page.url() === url && reached.length === 0, `${name}: a form to another site is refused (${page.url()})`);

  await page.goto(url, { waitUntil: "load" });
  await submit(page, "approve");
  await page.waitForURL((to) => to.href.startsWith(callback), { timeout: 10_000 }).catch(() => {});
  check(page.url() === `${callback}?code=1`, `${name}: form, refresh and redirect reach the client (${page.url()})`);
  await browser.close();
}
client.close();
console.log(failed === 0 ? "\nall MCP authorization page checks passed" : `\n${failed} MCP authorization page checks FAILED`);
process.exit(failed === 0 ? 0 : 1);
