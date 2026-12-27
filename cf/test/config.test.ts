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
type Config = {
  pingIntervalMs: number;
  idleTimeoutMs: number;
  writeTimeoutMs: number;
  maxStreams: number;
  closeConfirmMs: number;
  hubBytesBurst: number;
  hubBytesPerSec: number;
  maxDownloadBytes: number;
  downloadLifetimeMs: number;
};
const { config, limits } = (await import(new URL("../src/hub_relay.ts", import.meta.url).href)) as {
  config: (env: Record<string, string | undefined>) => Config;
  limits: (cfg: Config) => Record<string, number>;
};

/** The tuning settings config() reads. */
const TUNING = ["PILL_LINK_PING_INTERVAL_MS", "PILL_LINK_IDLE_TIMEOUT_MS", "PILL_LINK_WRITE_TIMEOUT_MS", "PILL_LINK_MAX_STREAMS"];

/** The fair-use settings: unset in every wrangler file, so the relay's generous defaults hold. */
const FAIR_USE = ["PILL_LINK_HUB_BYTES_BURST", "PILL_LINK_HUB_BYTES_PER_SEC"];

/** How long a socket the relay closed has to answer its close: unset in every wrangler file too. */
const CLOSE_CONFIRM = ["PILL_LINK_CLOSE_CONFIRM_MS"];

/** The download cap and lifetime (src/download.ts): unset in every wrangler file, so downloads run at 2 GiB and 30 min. */
const DOWNLOAD_CAP = ["PILL_LINK_MAX_DOWNLOAD_BYTES", "PILL_LINK_DOWNLOAD_LIFETIME_SECS"];

const DEFAULTS: Config = {
  pingIntervalMs: 20_000,
  idleTimeoutMs: 300_000,
  writeTimeoutMs: 45_000,
  maxStreams: 256,
  closeConfirmMs: 10_000,
  hubBytesBurst: 2 * 1024 * 1024 * 1024,
  hubBytesPerSec: 100 * 1024 * 1024,
  maxDownloadBytes: 2 * 1024 * 1024 * 1024,
  downloadLifetimeMs: 1_800_000,
};

/** Which config() field each tuning setting sets. */
const FIELDS: [string, keyof Config][] = [
  ["PILL_LINK_PING_INTERVAL_MS", "pingIntervalMs"],
  ["PILL_LINK_IDLE_TIMEOUT_MS", "idleTimeoutMs"],
  ["PILL_LINK_WRITE_TIMEOUT_MS", "writeTimeoutMs"],
  ["PILL_LINK_MAX_STREAMS", "maxStreams"],
];

/** A TOML text with its comment lines left out. */
function uncommented(source: string): string {
  return source.split("\n").filter((line) => !/^\s*#/.test(line)).join("\n");
}

/** A wrangler file, comment lines left out. */
function wrangler(file: string): string {
  return uncommented(readFileSync(new URL(`../${file}`, import.meta.url), "utf8"));
}

/**
 * The tuning settings a TOML text names anywhere outside a comment line:
 * bare, quoted or dotted keys and inline tables alike.
 */
function tuningIn(text: string): string[] {
  return TUNING.filter((name) => text.includes(name));
}

test("with no tuning set, config() gives the Rust relay's defaults", () => {
  assert.deepEqual(config({}), DEFAULTS);
});

test("welcome announces the production limits: 512 KiB fragments (PLK2) and an 8 MiB window", () => {
  assert.deepEqual(limits(config({})), {
    max_frame: 512 * 1024 + 64,
    window: 8 * 1024 * 1024,
    max_streams: 256,
    ping_interval_ms: 20_000,
    idle_timeout_ms: 300_000,
  });
});

test("wrangler.toml sets no tuning, so production runs on the defaults", () => {
  const prod = wrangler("wrangler.toml");
  // The file is read: its two origins are there.
  assert.ok(prod.includes("PILL_LINK_PUBLIC_URL") && prod.includes("PILL_LINK_APP_URL"));
  assert.deepEqual(tuningIn(prod), []);
  // Control: the same check finds the test config's short values.
  assert.deepEqual(tuningIn(wrangler("wrangler.test.toml")), TUNING);
  // Fair use is never tuned in a wrangler file: production and the live suites run on the defaults.
  for (const file of ["wrangler.toml", "wrangler.test.toml"]) {
    assert.deepEqual([...FAIR_USE, ...CLOSE_CONFIRM, ...DOWNLOAD_CAP].filter((name) => wrangler(file).includes(name)), [], file);
  }
});

test("the wrangler check finds tuning however TOML spells the key", () => {
  for (const spelling of [
    'PILL_LINK_MAX_STREAMS = "8"',
    '"PILL_LINK_WRITE_TIMEOUT_MS" = "4000"',
    'vars.PILL_LINK_IDLE_TIMEOUT_MS = "4000"',
    'vars = { PILL_LINK_PING_INTERVAL_MS = "3000" }',
    '[env.staging.vars]\nPILL_LINK_MAX_STREAMS = "8"',
  ]) {
    assert.equal(tuningIn(uncommented(spelling)).length, 1, spelling);
  }
  // A comment line is not a setting.
  assert.deepEqual(tuningIn(uncommented('  # PILL_LINK_MAX_STREAMS = "8"')), []);
});

test("config() reads exactly the tuning settings, each into its own field", () => {
  const read: string[] = [];
  const env = new Proxy({} as Record<string, string | undefined>, {
    get(_target, key) {
      if (typeof key === "string") read.push(key);
      return undefined;
    },
  });
  assert.deepEqual(config(env), DEFAULTS);
  assert.deepEqual([...new Set(read)].sort(), [...TUNING, ...FAIR_USE, ...CLOSE_CONFIRM, ...DOWNLOAD_CAP].sort());
  assert.deepEqual(FIELDS.map(([name]) => name), TUNING);
  for (const [name, field] of FIELDS) {
    assert.deepEqual(config({ [name]: "4000" }), { ...DEFAULTS, [field]: 4000 }, name);
  }
});

test("fair use: 0, unset or out of range keeps the defaults; a whole number in range is taken", () => {
  for (const bad of ["", "0", "-1", "abc", "1.5", "1000", String(2 ** 41)]) {
    assert.equal(config({ PILL_LINK_HUB_BYTES_BURST: bad }).hubBytesBurst, DEFAULTS.hubBytesBurst, bad);
    assert.equal(config({ PILL_LINK_HUB_BYTES_PER_SEC: bad }).hubBytesPerSec, DEFAULTS.hubBytesPerSec, bad);
  }
  assert.deepEqual(config({ PILL_LINK_HUB_BYTES_BURST: String(64 * 1024 * 1024), PILL_LINK_HUB_BYTES_PER_SEC: String(1024 * 1024) }), {
    ...DEFAULTS,
    hubBytesBurst: 64 * 1024 * 1024,
    hubBytesPerSec: 1024 * 1024,
  });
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

test("write timeout: 45 s by default, so a slow link's short blackout keeps its tunnel; 1 s to 600 s is taken, anything else falls back", () => {
  assert.equal(config({}).writeTimeoutMs, 45_000);
  for (const bad of ["", "0", "-1", "abc", "1.5", "999", "600001", "1e9"]) {
    assert.equal(config({ PILL_LINK_WRITE_TIMEOUT_MS: bad }).writeTimeoutMs, 45_000, bad);
  }
  for (const good of [1_000, 20_000, 600_000]) {
    assert.deepEqual(config({ PILL_LINK_WRITE_TIMEOUT_MS: String(good) }), { ...DEFAULTS, writeTimeoutMs: good });
  }
});

test("close confirmation: 10 s by default; a whole number from 100 ms to 60 s is taken, anything else falls back", () => {
  assert.equal(config({}).closeConfirmMs, 10_000);
  for (const bad of ["", "0", "-1", "abc", "1.5", "99", "60001", "1e9"]) {
    assert.equal(config({ PILL_LINK_CLOSE_CONFIRM_MS: bad }).closeConfirmMs, 10_000, bad);
  }
  for (const good of [100, 2_500, 60_000]) {
    assert.deepEqual(config({ PILL_LINK_CLOSE_CONFIRM_MS: String(good) }), { ...DEFAULTS, closeConfirmMs: good });
  }
});
