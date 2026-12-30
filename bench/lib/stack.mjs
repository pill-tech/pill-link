// One relay, its hubs and the distance between, as child processes: what a scenario of ../relay-bench.mjs measures.

import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

import { IP_HEADER } from "./device.mjs";

const LIB = fileURLToPath(new URL(".", import.meta.url));
const ROOT = resolve(LIB, "../..");
const START_MOST = 120_000;

function freePort() {
  return new Promise((done, reject) => {
    const s = net.createServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => done(port));
    });
  });
}

/**
 * A child process whose stdout is JSON lines. Only `stop()` is sure to end it. When the harness dies without it, the
 * proxy and workerd's host end with their stdin, and the bench hub, which does not read its own, once it loses its relay.
 * The self-hosted relay does not read its own either and stays up, and with no proxy between (0 ms) so does its hub.
 */
class Child {
  constructor(name, command, args, env = {}) {
    this.name = name;
    this.lines = [];
    this.log = "";
    this.waiting = new Set();
    this.child = spawn(command, args, { env: { ...process.env, ...env }, stdio: ["pipe", "pipe", "pipe"] });
    this.child.stderr.on("data", (d) => (this.log = (this.log + d).slice(-20_000)));
    this.child.on("error", (e) => (this.log += e));
    createInterface({ input: this.child.stdout }).on("line", (line) => {
      try {
        this.lines.push(JSON.parse(line));
      } catch {
        this.log += `${line}\n`;
      }
      for (const w of this.waiting) w();
    });
    this.exited = new Promise((done) => this.child.on("close", done));
    this.exited.then(() => {
      for (const w of this.waiting) w();
    });
  }

  /** The first line `test` takes. */
  line(test) {
    return new Promise((done, reject) => {
      const settle = (f, v) => {
        clearTimeout(timer);
        this.waiting.delete(look);
        f(v);
      };
      const look = () => {
        const found = this.lines.find(test);
        if (found) settle(done, found);
        else if (this.child.exitCode !== null || this.child.signalCode !== null) settle(reject, new Error(`${this.name} ended:\n${this.log}`));
      };
      const timer = setTimeout(() => settle(reject, new Error(`${this.name} did not start in time:\n${this.log}`)), START_MOST);
      this.waiting.add(look);
      look();
    });
  }

  async stop() {
    this.child.stdin.end();
    this.child.kill("SIGTERM");
    const timer = setTimeout(() => this.child.kill("SIGKILL"), 5_000);
    await this.exited;
    clearTimeout(timer);
  }
}

async function answers(url, child) {
  const end = Date.now() + START_MOST;
  for (;;) {
    const ok = await fetch(url).then((r) => r.ok, () => false);
    if (ok) return;
    if (child.child.exitCode !== null || Date.now() > end) throw new Error(`${child.name} did not start:\n${child.log}`);
    await new Promise((r) => setTimeout(r, 50));
  }
}

const many = "1000000/1000000";
/** The Rust relay's defaults, but for what counts per address or per minute: a benchmark is one machine. */
const RUST_ENV = {
  PILL_LINK_CLIENT_IP_HEADER: IP_HEADER,
  PILL_LINK_MAX_HUBS_PER_IP: "64",
  PILL_LINK_RATE_HUB_CONNECT: many,
  PILL_LINK_RATE_TUNNEL: many,
  PILL_LINK_RATE_STREAM_OPEN: many,
  RUST_LOG: "warn",
};

export class Stack {
  /**
   * `relay`: `cf` (the Worker and Durable Object, in workerd) or `rust` (pill-link-server). `rttMs`: device to hub and
   * back, half of it on each leg; 0 leaves the proxy out.
   */
  static async start({ relay, rttMs = 0, rateMbps = 0, handshakeRtts = 2, hubs = 1, direct = false, bins }) {
    const stack = new Stack();
    try {
      await stack.up({ relay, rttMs, rateMbps, handshakeRtts, hubs, direct, bins });
      return stack;
    } catch (e) {
      await stack.stop();
      throw e;
    }
  }

  children = [];
  work = mkdtempSync(join(tmpdir(), "pill-link-bench-"));

  run(name, command, args, env) {
    const child = new Child(name, command, args, env);
    this.children.unshift(child);
    return child;
  }

  async up({ relay, rttMs, rateMbps, handshakeRtts, hubs, direct, bins }) {
    const port = await freePort();
    let legs = { device: port, hub: port };
    if (rttMs > 0 || rateMbps > 0) {
      const leg = (name) => ({ name, target: `127.0.0.1:${port}`, rttMs: rttMs / 2, handshakeRtts, rateMbps });
      legs = await this.run("the proxy", process.execPath, [join(LIB, "proxy.mjs"), JSON.stringify([leg("device"), leg("hub")])]).line((l) => l.device);
    }
    // The origin a hub signs is the one it dialed.
    const publicUrl = `http://127.0.0.1:${legs.hub}`;
    if (relay === "cf") {
      const host = { cfDir: join(ROOT, "cf"), port, publicUrl, work: this.work };
      await this.run("workerd", process.execPath, [join(LIB, "workerd-host.mjs"), JSON.stringify(host)]).line((l) => l.ready);
    } else {
      const env = { ...RUST_ENV, PILL_LINK_LISTEN: `127.0.0.1:${port}`, PILL_LINK_PUBLIC_URL: publicUrl };
      await answers(`http://127.0.0.1:${port}/healthz`, this.run("pill-link", bins.relay, [], env));
    }
    this.hub = this.run("the bench hub", bins.hub, [publicUrl, "--hubs", String(hubs), ...(direct ? ["--direct"] : [])]);
    await this.hub.line((l) => l.ready);
    this.hubs = this.hub.lines.filter((l) => l.hub_key);
    const directPort = this.hub.lines.find((l) => l.direct_port)?.direct_port;
    this.directUrl = directPort ? `ws://127.0.0.1:${directPort}/` : null;
    this.deviceOrigin = `ws://127.0.0.1:${legs.device}`;
  }

  /** What a device needs to dial hub `i`. */
  target(i = 0) {
    return { url: `${this.deviceOrigin}/v1/tunnel/${this.hubs[i].hub_id}`, hubKey: this.hubs[i].hub_key };
  }

  /** The same for the first hub, with no relay between. */
  directTarget() {
    return { url: this.directUrl, hubKey: this.hubs[0].hub_key };
  }

  /** The end of every process's log, for a failure. */
  logs() {
    return this.children.map((c) => `--- ${c.name}\n${c.log.slice(-3_000)}`).join("\n");
  }

  async stop() {
    for (const c of this.children) await c.stop();
    rmSync(this.work, { recursive: true, force: true });
  }
}
