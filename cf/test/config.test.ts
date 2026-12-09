// The production limits. The live suites run on wrangler.test.toml's short
// values, so these pin what pill.link itself runs: config() over
// wrangler.toml's [vars], which set no tuning, gives the Rust relay's
// defaults (crates/server/src/config.rs, crates/protocol/src/lib.rs).

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { test } from "node:test";

// The Workers runtime is not here: `cloudflare:workers` becomes a stub.
registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "cloudflare:workers") {
      const source = "export class DurableObject {}";
      return { url: `data:text/javascript,${encodeURIComponent(source)}`, shortCircuit: true };
    }
    return next(specifier, context);
  },
});

// Imported by URL so the test's type check does not pull in the Workers types.
type Config = { pingIntervalMs: number; idleTimeoutMs: number; writeTimeoutMs: number; maxStreams: number };
const { config, limits } = (await import(new URL("../src/hub_relay.ts", import.meta.url).href)) as {
  config: (env: Record<string, string | undefined>) => Config;
  limits: (cfg: Config) => Record<string, number>;
};

/** The tuning settings config() reads. */
const TUNING = ["PILL_LINK_PING_INTERVAL_MS", "PILL_LINK_IDLE_TIMEOUT_MS", "PILL_LINK_WRITE_TIMEOUT_MS", "PILL_LINK_MAX_STREAMS"];

const DEFAULTS: Config = { pingIntervalMs: 20_000, idleTimeoutMs: 300_000, writeTimeoutMs: 20_000, maxStreams: 256 };

/** The settings a wrangler file sets, comments left out. */
function settings(file: string): string[] {
  const source = readFileSync(new URL(`../${file}`, import.meta.url), "utf8");
  return [...source.matchAll(/^\s*([A-Z_]+)\s*=/gm)].map((m) => m[1]!);
}

test("with no tuning set, config() gives the Rust relay's defaults", () => {
  assert.deepEqual(config({}), DEFAULTS);
});

test("welcome announces the production limits", () => {
  assert.deepEqual(limits(config({})), {
    max_frame: 17 * 1024,
    window: 64 * 1024,
    max_streams: 256,
    ping_interval_ms: 20_000,
    idle_timeout_ms: 300_000,
  });
});

test("wrangler.toml sets no tuning, so production runs on the defaults", () => {
  const prod = settings("wrangler.toml");
  // The file is read: its two origins are there.
  assert.ok(prod.includes("PILL_LINK_PUBLIC_URL") && prod.includes("PILL_LINK_APP_URL"));
  assert.deepEqual(prod.filter((name) => TUNING.includes(name)), []);
  // Control: the same check finds the test config's short values.
  assert.deepEqual(settings("wrangler.test.toml").filter((name) => TUNING.includes(name)).sort(), [...TUNING].sort());
});

test("each tuning setting is one config() reads", () => {
  for (const name of TUNING) {
    assert.notDeepEqual(config({ [name]: "4000" }), DEFAULTS, name);
  }
});

test("a setting that is not a whole number in range falls back to its default", () => {
  for (const bad of ["", "abc", "1.5", "-1", "0", "999", "600001", "1e9"]) {
    assert.equal(config({ PILL_LINK_PING_INTERVAL_MS: bad }).pingIntervalMs, 20_000, bad);
  }
  for (const bad of ["0", "4097", "2.5"]) {
    assert.equal(config({ PILL_LINK_MAX_STREAMS: bad }).maxStreams, 256, bad);
  }
  assert.equal(config({ PILL_LINK_PING_INTERVAL_MS: "1000" }).pingIntervalMs, 1_000);
  assert.equal(config({ PILL_LINK_MAX_STREAMS: "4096" }).maxStreams, 4096);
});
