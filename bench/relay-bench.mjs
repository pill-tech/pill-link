#!/usr/bin/env node
// What the pill.link relay costs: connecting, small messages while bulk moves, bulk itself, and the relay's own hop.
// Runs both relays on this machine, the Cloudflare one (cf/, in workerd) and the self-hosted one (crates/server), with
// the production hub client (crates/client) behind them. README.md says how to run it and what the numbers mean.
//
//   node bench/relay-bench.mjs [--relays=cf,rust] [--rtts=0,80,250] [--only=connect,interactive,bulk,hop]
//                              [--quick] [--rounds=5] [--rate-mbps=0] [--out=bench/results] [--run-id=<name>]
//   node bench/relay-bench.mjs --compare <before.json> <after.json>

import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

import { Device } from "./lib/device.mjs";
import { startLoad } from "./lib/load.mjs";
import { combine, compare, markdown, metric } from "./lib/report.mjs";
import { Stack } from "./lib/stack.mjs";
import { mbps, round, summary } from "./lib/stats.mjs";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const MIB = 1024 * 1024;
const BULK = 10 * MIB;
const PING_BYTES = 256;
const SCENARIOS = ["connect", "interactive", "bulk", "hop"];

const FULL = { rounds: 5, cold: 5, coldQuietMs: 25_000, warm: 20, pings: 600, pingEveryMs: 10, bulkRuns: 7, hopPings: 1500, hopEveryMs: 4, floodMs: 3_000, tunnels: [1, 10, 50] };
const QUICK = { rounds: 2, cold: 2, coldQuietMs: 1_000, warm: 4, pings: 60, pingEveryMs: 10, bulkRuns: 2, hopPings: 100, hopEveryMs: 4, floodMs: 500, tunnels: [1, 50] };
/** Messages on their way at once in the flood, over all tunnels together: what changes is how many tunnels carry them. */
const FLOOD_DEPTH = 64;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const say = (words) => console.error(`${new Date().toISOString().slice(11, 19)} ${words}`);

/**
 * `count` pings, one every `everyMs` whether or not the last came back (a stalled relay is then seen by every ping it
 * holds up, not by one), taking the devices in turn.
 */
async function pingEvery(devices, count, everyMs) {
  const rtts = [];
  const t0 = performance.now();
  for (let i = 0; i < count; i++) {
    const wait = t0 + i * everyMs - performance.now();
    if (wait > 0) await sleep(wait);
    rtts.push(devices[i % devices.length].ping(PING_BYTES));
  }
  return Promise.all(rtts);
}

/** One dial, its handshake and one message there and back. */
async function connectOnce(target) {
  const device = await Device.open(target);
  await device.ping(PING_BYTES);
  const firstByteMs = performance.now() - device.dialledAt;
  device.close();
  return { ...device.timing, firstByteMs };
}

async function connect(stack, k) {
  // The runtime's own first WebSocket and first keys are no part of a dial. On the last hub, which is not timed cold.
  await connectOnce(stack.target(k.cold));
  await sleep(k.coldQuietMs);
  const cold = [];
  for (let i = 0; i < k.cold; i++) cold.push(await connectOnce(stack.target(i)));
  const warm = [];
  for (let i = 0; i < k.warm; i++) warm.push(await connectOnce(stack.target(k.cold)));
  const out = [];
  for (const [state, runs] of Object.entries({ cold, warm })) {
    out.push(metric(`connect.${state}.ws_open`, "ms", "lower", summary(runs.map((r) => r.wsOpenMs))));
    out.push(metric(`connect.${state}.plk2_handshake`, "ms", "lower", summary(runs.map((r) => r.handshakeMs))));
    out.push(metric(`connect.${state}.first_app_byte`, "ms", "lower", summary(runs.map((r) => r.firstByteMs))));
  }
  return out;
}

async function interactive(stack, k) {
  const target = stack.target();
  const device = await Device.open(target);
  await pingEvery([device], 50, k.pingEveryMs);
  const out = [metric("interactive.idle", "ms", "lower", summary(await pingEvery([device], k.pings, k.pingEveryMs)))];
  for (const direction of ["download", "upload"]) {
    const load = startLoad({ target, direction, bytes: BULK });
    await load.flowing;
    const rtts = await pingEvery([device], k.pings, k.pingEveryMs);
    const { runs } = await load.stop();
    const sum = summary(rtts);
    out.push(metric(`interactive.under_${direction}`, "ms", "lower", sum, { load_MBps: round(mbps(runs.length * BULK, runs.reduce((a, r) => a + r.ms, 0))), p99_over_idle: round(sum.p99 / out[0].p99) }));
  }
  device.close();
  return out;
}

async function bulk(stack, k) {
  const out = [];
  for (const direction of ["download", "upload"]) {
    // The first grows the windows and warms every buffer: an open app's tunnel has moved bytes before.
    const { runs, fragment } = await startLoad({ target: stack.target(), direction, bytes: BULK, count: k.bulkRuns + 1 }).done;
    const [first, ...rest] = runs;
    const extra = { fragment, first_transfer_MBps: round(mbps(first.bytes, first.ms)), sustained_MBps: round(summary(rest.map((r) => mbps(r.sustainedBytes, r.sustainedMs))).p50) };
    out.push(metric(`bulk.${direction}`, "MB/s", "higher", summary(rest.map((r) => mbps(r.bytes, r.ms))), extra));
  }
  return out;
}

/** Messages there and back a second, `FLOOD_DEPTH` on their way at once over `devices`. */
async function flood(devices, ms) {
  let done = 0;
  const t0 = performance.now();
  const lane = async (device) => {
    while (performance.now() - t0 < ms) {
      await device.ping(PING_BYTES);
      done++;
    }
  };
  await Promise.all(Array.from({ length: FLOOD_DEPTH }, (_, i) => lane(devices[i % devices.length])));
  return (done * 1000) / (performance.now() - t0);
}

async function hop(stack, k) {
  const open = (target, n) => Promise.all(Array.from({ length: n }, () => Device.open(target)));
  const measure = async (target, n) => {
    const devices = await open(target, n);
    await pingEvery(devices, 200, 2);
    const light = summary(await pingEvery(devices, k.hopPings, k.hopEveryMs), 3);
    const perSecond = await flood(devices, k.floodMs);
    for (const d of devices) d.close();
    return { light, perSecond };
  };
  const direct = await measure(stack.directTarget(), 1);
  // A message there and back is two frames through the relay.
  const out = [
    metric("hop.direct.rtt", "ms", "lower", direct.light, { note: "no relay: what the two ends cost" }),
    metric("hop.direct.frames_per_s", "frames/s", "higher", { n: 1, p50: round(2 * direct.perSecond, 0) }, { note: "no relay: the most this harness can ask for" }),
  ];
  for (const n of k.tunnels) {
    const { light, perSecond } = await measure(stack.target(), n);
    const over = { n: light.n, p50: round(light.p50 - direct.light.p50, 3), p99: round(light.p99 - direct.light.p99, 3) };
    out.push(metric(`hop.${n}_tunnels.overhead`, "ms", "lower", over, { rtt: light }));
    out.push(metric(`hop.${n}_tunnels.frames_per_s`, "frames/s", "higher", { n: 1, p50: round(2 * perSecond, 0) }));
  }
  return out;
}

const RUN = { connect, interactive, bulk, hop };

function commit() {
  if (process.env.BENCH_COMMIT) return process.env.BENCH_COMMIT;
  try {
    return execFileSync("git", ["-C", ROOT, "rev-parse", "HEAD"], { stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
  } catch {
    return null;
  }
}

const list = (words) => words.split(",").filter(Boolean);

async function main() {
  const { values: a, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      relays: { type: "string", default: "cf,rust" },
      rtts: { type: "string", default: "0,80,250" },
      only: { type: "string", default: SCENARIOS.join(",") },
      quick: { type: "boolean", default: false },
      rounds: { type: "string" },
      "rate-mbps": { type: "string", default: "0" },
      out: { type: "string", default: join(ROOT, "bench/results") },
      "run-id": { type: "string" },
      compare: { type: "boolean", default: false },
    },
  });
  if (a.compare) {
    const [before, after] = positionals.map((f) => JSON.parse(readFileSync(f, "utf8")));
    if (!after) throw new Error("--compare takes two reports: before.json after.json");
    console.log(compare(before, after));
    return;
  }
  const k = { ...(a.quick ? QUICK : FULL) };
  if (a.rounds) k.rounds = Number(a.rounds);
  const relays = list(a.relays);
  const rtts = list(a.rtts).map(Number);
  const only = list(a.only);
  const rateMbps = Number(a["rate-mbps"]);
  if (relays.some((r) => r !== "cf" && r !== "rust")) throw new Error(`--relays takes cf and rust: ${a.relays}`);
  if ([...rtts, rateMbps].some((n) => !(n >= 0))) throw new Error("--rtts and --rate-mbps take numbers of 0 or more");
  if (!(Number.isInteger(k.rounds) && k.rounds >= 1)) throw new Error("--rounds takes a whole number of 1 or more");
  if (only.some((s) => !SCENARIOS.includes(s))) throw new Error(`--only takes ${SCENARIOS.join(", ")}: ${a.only}`);
  const bins = { relay: join(ROOT, "target/release/pill-link"), hub: join(ROOT, "bench/hub/target/release/pill-link-bench-hub") };
  for (const [what, path] of [...Object.entries(bins), ["wrangler", join(ROOT, "cf/node_modules/wrangler")]]) {
    if (!existsSync(path)) throw new Error(`no ${what} at ${path}: bench/run.sh builds everything first`);
  }

  const started = new Date();
  const report = {
    schema: "bench@1",
    suite: "pill-link-relay",
    title: "pill.link relay benchmark",
    commit: commit(),
    started: started.toISOString(),
    scale: a.quick ? "quick" : "full",
    host: { cpu: os.cpus()[0]?.model, cpus: os.cpus().length, memory_gib: round(os.totalmem() / 2 ** 30, 1), kernel: os.release(), node: process.version },
    network: { rtt_ms: "device to hub and back, half on each leg", handshake_rtts: 2, rate_mbps: rateMbps || null },
    rounds: k.rounds,
    settings: k,
    cells: [],
  };
  // The hop is what the relay itself costs: distance would only hide it.
  const cells = relays.flatMap((relay) => rtts.flatMap((rttMs) => only.filter((s) => s !== "hop" || rttMs === 0).map((scenario) => ({ relay, rttMs, scenario, rounds: [] }))));
  for (let i = 1; i <= k.rounds; i++) {
    for (const { relay, rttMs, scenario, rounds } of cells) {
      say(`round ${i} of ${k.rounds}: ${relay} ${rttMs} ms ${scenario}`);
      const stack = await Stack.start({ relay, rttMs, rateMbps, hubs: scenario === "connect" ? k.cold + 1 : 1, direct: scenario === "hop", bins });
      try {
        rounds.push(await RUN[scenario](stack, k));
      } catch (e) {
        console.error(stack.logs());
        throw e;
      } finally {
        await stack.stop();
      }
    }
  }
  report.cells = cells.map(({ relay, rttMs, scenario, rounds }) => ({ relay, rtt_ms: rttMs, scenario, metrics: combine(rounds) }));
  report.took_s = round((Date.now() - started) / 1000, 0);
  mkdirSync(a.out, { recursive: true });
  const base = join(a.out, a["run-id"] ?? `${started.toISOString().slice(0, 10)}-${(report.commit ?? "unknown").slice(0, 7)}`);
  writeFileSync(`${base}.json`, `${JSON.stringify(report, null, 1)}\n`);
  writeFileSync(`${base}.md`, markdown(report));
  console.log(markdown(report));
  say(`wrote ${base}.json and .md`);
}

await main();
