// Declared body lengths on the wire, end to end: this Worker under `wrangler dev` (workerd), a hub driven by hand over
// its real WebSocket, and curl as the caller. Only workerd shows what a caller gets: it writes its own framing and
// drops a `Content-Length` it does not trust, which no test in Node sees. scripts/interop-cf.sh runs it (so CI does);
// not in `npm test`. By itself, after `npm ci`, with curl:
//
//   PILL_LINK_DOWNLOAD_E2E=1 node --experimental-strip-types --no-warnings --test test/download_e2e.test.ts
//
// Each curl run prints one `E2E {...}` line: its exit code, the headers and what arrived.

import assert from "node:assert/strict";
import { type ChildProcess, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { connect, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { dataCost } from "../src/frame.ts";
import { type Peer, newHubKeys, rawHub } from "./peers.ts";

const e2e = { timeout: 90_000, skip: process.env.PILL_LINK_DOWNLOAD_E2E === "1" ? false : "set PILL_LINK_DOWNLOAD_E2E=1 (needs wrangler and curl)" };
const TOKEN = "Q2FyZHNBcmVQdWJsaWNMaW5r";
const KIB = 1024;
const MIB = 1024 * KIB;
const FRAME = 64 * KIB;
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const sha = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
const bytesOf = (length: number) => Uint8Array.from({ length }, (_, i) => (i * 31 + (i >> 8)) % 251);

async function until(what: string, holds: () => boolean, ms = 10_000): Promise<number> {
  const started = Date.now();
  while (!holds()) {
    if (Date.now() - started > ms) assert.fail(`${what}: not within ${ms} ms`);
    await sleep(20);
  }
  return Date.now() - started;
}

// ------------------------------------------------------------ the hub

/** One request the relay passed to the hub, answered by hand within the credit the relay grants. */
class Reply {
  readonly name: string;
  readonly method: string;
  sent = 0;
  /** The relay's Close of the stream, if it sent one. */
  closed: { code: number; reason: string } | null = null;
  private credit: number;
  private readonly peer: Peer;
  private readonly stream: number;

  constructor(peer: Peer, stream: number, window: number, head: { method: string; path: string }) {
    this.peer = peer;
    this.stream = stream;
    this.credit = window;
    this.method = head.method;
    this.name = head.path.split("/").at(-1) ?? "";
  }

  granted(credit: number): void {
    this.credit += credit;
  }

  head(headers: [string, string][], status = 200): void {
    this.peer.sendFrame({ kind: "card-head", stream: this.stream, status, head: new TextEncoder().encode(JSON.stringify({ headers })) });
  }

  /** Sends `body` in frames of at most 64 KiB, as credit allows; stops once the relay closed the stream. */
  async body(body: Uint8Array): Promise<void> {
    for (let at = 0; at < body.length; at += FRAME) {
      const payload = body.subarray(at, at + FRAME);
      while (this.credit < dataCost(payload.length) && !this.closed) await sleep(2);
      if (this.closed) return;
      this.credit -= dataCost(payload.length);
      this.peer.sendFrame({ kind: "data", stream: this.stream, payload });
      this.sent += payload.length;
    }
  }

  close(code: number): void {
    this.peer.sendFrame({ kind: "close", stream: this.stream, code, reason: "" });
  }
}

type Answer = (reply: Reply) => Promise<void> | void;
const answers = new Map<string, Answer>();
const replies: Reply[] = [];
const last = (name: string): Reply => {
  const reply = replies.filter((r) => r.name === name).at(-1);
  assert.ok(reply, `the hub was asked for ${name}`);
  return reply;
};

async function connectHub(relay: string): Promise<{ peer: Peer; hubId: string }> {
  const keys = await newHubKeys();
  const { hub: peer, answer } = await rawHub(relay, keys, { query: "?cards=1&downloads=1&mcp=1" });
  assert.equal(answer?.t, "welcome", JSON.stringify(answer));
  const open = new Map<number, Reply>();
  void (async () => {
    for (;;) {
      const frame = await peer.nextFrame(3_600_000);
      if (frame === null) return;
      if (frame.kind === "card-open") {
        const reply = new Reply(peer, frame.stream, frame.window, JSON.parse(new TextDecoder().decode(frame.head)));
        open.set(frame.stream, reply);
        replies.push(reply);
        void answers.get(reply.name)?.(reply);
      } else if (frame.kind === "window") {
        open.get(frame.stream)?.granted(frame.credit);
      } else if (frame.kind === "close") {
        const reply = open.get(frame.stream);
        if (reply) reply.closed = { code: frame.code, reason: frame.reason };
      }
    }
  })();
  return { peer, hubId: keys.hubId };
}

// ------------------------------------------------------------ the relay and curl

let relay = "";
let work = "";
let hubId = "";
let hub: Peer;
let wrangler: ChildProcess | null = null;
let log = "";

async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as { port: number };
  await new Promise((resolve) => server.close(resolve));
  return port;
}

before(async () => {
  if (e2e.skip) return;
  work = await mkdtemp(join(tmpdir(), "pill-link-e2e-"));
  const port = await freePort();
  relay = `http://127.0.0.1:${port}`;
  const args = ["wrangler", "dev", "test/download_e2e_entry.mjs", "--config", "wrangler.test.toml", "--ip", "127.0.0.1", "--port", String(port)];
  args.push("--var", `PILL_LINK_PUBLIC_URL:${relay}`, "--var", "PILL_LINK_MAX_STREAMS:128", "--show-interactive-dev-session=false");
  // Its own storage: scripts/interop-cf.sh has another relay running in this folder.
  args.push("--persist-to", join(work, "state"));
  wrangler = spawn("npx", args, {
    cwd: fileURLToPath(new URL("..", import.meta.url)),
    env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false" },
    stdio: ["ignore", "pipe", "pipe"],
    detached: true,
  });
  wrangler.stdout!.on("data", (chunk) => (log += chunk));
  wrangler.stderr!.on("data", (chunk) => (log += chunk));
  for (let i = 0; ; i++) {
    if (await fetch(`${relay}/healthz`).then((r) => r.ok, () => false)) break;
    if (i === 300) assert.fail(`wrangler dev did not start:\n${log}`);
    await sleep(200);
  }
  ({ peer: hub, hubId } = await connectHub(relay));
});

after(async () => {
  hub?.ws.close(1000);
  if (wrangler?.pid) process.kill(-wrangler.pid, "SIGTERM");
  if (work) await rm(work, { recursive: true, force: true });
});

interface Curled {
  exit: number | null;
  status: string;
  /** Lowercase names. */
  headers: Map<string, string>;
  body: Uint8Array;
  stderr: string;
}

let runs = 0;
function curlArgs(file: string, url: string, extra: string[]): string[] {
  return ["-sS", "-f", "-D", "-", "-o", file, "--max-time", "60", ...extra, url];
}

async function curl(label: string, url: string, extra: string[] = []): Promise<Curled> {
  const file = join(work, `out-${runs++}`);
  const args = curlArgs(file, url, extra);
  const child = spawn("curl", args, { stdio: ["ignore", "pipe", "pipe"] });
  let head = "";
  let stderr = "";
  child.stdout.on("data", (chunk) => (head += chunk));
  child.stderr.on("data", (chunk) => (stderr += chunk));
  const exit = await new Promise<number | null>((resolve) => child.on("close", resolve));
  const [status = "", ...lines] = head.trim().split("\r\n");
  const headers = new Map(lines.map((line) => [line.slice(0, line.indexOf(":")).toLowerCase(), line.slice(line.indexOf(":") + 1).trim()]));
  const body = new Uint8Array(await readFile(file).catch(() => Buffer.alloc(0)));
  const framing = Object.fromEntries(["content-length", "transfer-encoding", "content-encoding"].map((name) => [name, headers.get(name) ?? null]));
  console.log(
    `E2E ${JSON.stringify({ case: label, curl: `curl ${args.filter((a) => a !== url && a !== file).join(" ")}`, exit, status, ...framing, received: body.length, sha256: sha(body).slice(0, 16), stderr: stderr.trim() })}`,
  );
  return { exit, status, headers, body, stderr };
}

const link = (name: string) => `${relay}/d/${hubId}/${TOKEN}/${name}`;
const zip = (length: number): [string, string][] => [["content-type", "application/zip"], ["content-length", String(length)]];

// ------------------------------------------------------------ the cases

const FILE = bytesOf(3 * MIB + 17);

test("1. a download of many frames and windows: its length, its bytes, exit 0", e2e, async () => {
  answers.set("normal.zip", async (reply) => {
    reply.head(zip(FILE.length));
    await reply.body(FILE);
    reply.close(1000);
  });
  const got = await curl("1 normal", link("normal.zip"));
  assert.equal(got.exit, 0, got.stderr);
  assert.equal(got.headers.get("content-length"), String(FILE.length));
  assert.equal(got.headers.get("transfer-encoding"), undefined);
  assert.equal(got.headers.get("x-content-type-options"), "nosniff", "through withSecurityHeaders");
  assert.equal(got.headers.get("x-frame-options"), "DENY");
  assert.equal(sha(got.body), sha(FILE));
  assert.equal(last("normal.zip").closed, null, "the hub ended it, not the relay");
});

test("2. an empty file: content-length 0, exit 0", e2e, async () => {
  answers.set("empty.zip", (reply) => {
    reply.head(zip(0));
    reply.close(1000);
  });
  const got = await curl("2 empty", link("empty.zip"));
  assert.equal(got.exit, 0, got.stderr);
  assert.equal(got.headers.get("content-length"), "0");
  assert.equal(got.body.length, 0);
});

test("3. HEAD: the file's length and no body, exit 0", e2e, async () => {
  answers.set("head.zip", (reply) => reply.head(zip(FILE.length)));
  const got = await curl("3 HEAD", link("head.zip"), ["-I"]);
  assert.equal(got.exit, 0, got.stderr);
  assert.equal(got.headers.get("content-length"), String(FILE.length));
  assert.equal(last("head.zip").method, "HEAD");
});

/**
 * The body was cut off: curl failed, and never held a whole file. `atOnce`: cut off so soon that the 200 may not have
 * gone out yet, and then a 500 goes in its place.
 */
function failed(got: Curled, whole: number, atOnce = false): void {
  if (atOnce && / 500/.test(got.status)) {
    assert.equal(got.exit, 22, "curl -f fails on it");
    assert.equal(got.body.length, 0);
    return;
  }
  assert.match(got.status, / 200/);
  assert.equal(got.headers.get("content-length"), String(whole));
  assert.notEqual(got.exit, 0, "never a truncated file that reads as whole");
  assert.notEqual(got.exit, 28, "cut off, not left hanging until curl gave up");
  assert.ok(got.body.length < whole, `${got.body.length} of ${whole}`);
}

test("4. the hub aborts partway (1011): curl fails", e2e, async () => {
  answers.set("abort.zip", async (reply) => {
    reply.head(zip(MIB));
    await reply.body(FILE.subarray(0, 256 * KIB));
    await sleep(300);
    reply.close(1011);
  });
  failed(await curl("4 Close(1011) partway", link("abort.zip")), MIB);
});

test("5. the hub ends normally (1000), but short: curl fails", e2e, async () => {
  for (const [name, wait] of [["short.zip", 300], ["short-now.zip", 0]] as const) {
    answers.set(name, async (reply) => {
      reply.head(zip(MIB));
      await reply.body(FILE.subarray(0, 256 * KIB));
      if (wait) await sleep(wait);
      reply.close(1000);
    });
    failed(await curl(`5 early Close(1000), ${wait} ms after the last byte`, link(name)), MIB, wait === 0);
  }
  answers.set("nothing.zip", (reply) => {
    reply.head(zip(MIB));
    reply.close(1000);
  });
  failed(await curl("5 early Close(1000), no byte at all", link("nothing.zip")), MIB, true);
});

test("6. the hub sends more than it declared: curl fails, and the hub is told 4000", e2e, async () => {
  const declared = 200 * KIB;
  answers.set("over.zip", async (reply) => {
    reply.head(zip(declared));
    // The fourth 64 KiB frame crosses the declared length.
    await reply.body(FILE.subarray(0, 256 * KIB));
    reply.close(1000);
  });
  failed(await curl("6 overrun", link("over.zip")), declared, true);
  await until("the hub is told", () => last("over.zip").closed !== null);
  assert.deepEqual(last("over.zip").closed, { code: 4000, reason: "download body exceeded content-length" });
});

test("a byte past a body that was already whole: the caller has its file, the hub is told 4000", e2e, async () => {
  for (const [name, size] of [["exact-then-more.zip", 128 * KIB], ["empty-then-more.zip", 0]] as const) {
    answers.set(name, async (reply) => {
      reply.head(zip(size));
      await reply.body(FILE.subarray(0, size));
      await sleep(500);
      await reply.body(new Uint8Array(1));
    });
    // HTTP ends the answer at its declared length, before the relay can know of the extra byte.
    const got = await curl(`extra byte after a whole ${size}-byte body`, link(name));
    assert.equal(got.exit, 0, got.stderr);
    assert.equal(sha(got.body), sha(FILE.subarray(0, size)));
    await until("the hub is told", () => last(name).closed !== null);
    assert.deepEqual(last(name).closed, { code: 4000, reason: "download body exceeded content-length" });
  }
});

test("a body with no declared length still streams, a range keeps its own, and so do cards and MCP answers", e2e, async () => {
  answers.set("unsized.zip", async (reply) => {
    reply.head([["content-type", "application/zip"]]);
    await reply.body(FILE);
    reply.close(1000);
  });
  const unsized = await curl("no declared length", link("unsized.zip"));
  assert.equal(unsized.exit, 0, unsized.stderr);
  assert.equal(unsized.headers.get("content-length"), undefined);
  assert.equal(sha(unsized.body), sha(FILE));

  answers.set("range.zip", async (reply) => {
    reply.head([...zip(100), ["content-range", `bytes 0-99/${FILE.length}`]], 206);
    await reply.body(FILE.subarray(0, 100));
    reply.close(1000);
  });
  const range = await curl("206", link("range.zip"), ["-r", "0-99"]);
  assert.deepEqual([range.exit, range.headers.get("content-length"), range.body.length], [0, "100", 100]);

  answers.set("card.png", async (reply) => {
    reply.head([["content-type", "image/png"], ["content-length", String(MIB)]]);
    await reply.body(FILE.subarray(0, MIB));
    reply.close(1000);
  });
  const card = await curl("card", `${relay}/c/${hubId}/${TOKEN}/assets/card.png`);
  assert.deepEqual([card.exit, card.headers.get("content-length"), sha(card.body)], [0, String(MIB), sha(FILE.subarray(0, MIB))]);

  answers.set("mcp", async (reply) => {
    reply.head([["content-type", "application/json"], ["content-length", String(MIB)]]);
    await reply.body(FILE.subarray(0, 100 * KIB));
    reply.close(1000);
  });
  failed(await curl("MCP answer cut short", `${relay}/mcp/${hubId}`, ["-X", "POST", "-d", "{}"]), MIB, true);
});

// Cloudflare's edge compresses text, and drops its Content-Length, unless told `no-transform`. That cannot be shown here:
// the edge's stand-in in `wrangler dev` (Miniflare) compresses by type alone and never reads Cache-Control, so this
// answer arrives gzipped and unsized whatever the relay says. What can: the edge is told, and compressed or not, a text
// file arrives whole or fails. The length itself is for a live check: curl --compressed on a deployed relay's .txt.
test("text for a caller that takes it compressed: no-transform goes out, and it is whole or fails", e2e, async () => {
  const text = new TextEncoder().encode("a line of a log that compresses well\n".repeat(30_000));
  for (const [name, sent] of [["whole.txt", text.length], ["cut.txt", 256 * KIB]] as const) {
    answers.set(name, async (reply) => {
      reply.head([["content-type", "text/plain; charset=utf-8"], ["content-length", String(text.length)]]);
      await reply.body(text.subarray(0, sent));
      await sleep(300);
      reply.close(1000);
    });
    const got = await curl(`text/plain --compressed, ${sent} of ${text.length} bytes`, link(name), ["--compressed"]);
    assert.match(got.status, / 200/);
    assert.equal(got.headers.get("cache-control"), "private, no-store, no-transform");
    if (sent === text.length) assert.deepEqual([got.exit, sha(got.body)], [0, sha(text)], got.stderr);
    else assert.ok(got.exit !== 0 && got.exit !== 28, `exit ${got.exit}`);
  }
});

test("a caller that leaves partway: the hub, still sending or held back, is told (1001)", e2e, async () => {
  const size = 64 * MIB;
  for (const [name, pace, extra] of [["left-trickle.zip", 100, []], ["left-slow.zip", 0, ["--limit-rate", "100k"]]] as const) {
    answers.set(name, async (reply) => {
      reply.head(zip(size));
      while (reply.sent < size && !reply.closed) {
        await reply.body(FILE.subarray(0, FRAME));
        if (pace) await sleep(pace);
      }
    });
    const child = spawn("curl", curlArgs(join(work, name), link(name), [...extra]), { stdio: "ignore" });
    await until("the hub is asked", () => replies.some((r) => r.name === name));
    await sleep(2_000);
    child.kill("SIGKILL");
    const took = await until("the hub is told", () => last(name).closed !== null, 40_000);
    console.log(`E2E ${JSON.stringify({ case: `caller leaves: ${name}`, sent: last(name).sent, told: last(name).closed, ms: took })}`);
    assert.equal(last(name).closed?.code, 1001);
    assert.ok(took < 5_000, `${took} ms`);
  }
});

test("a caller that reads nothing holds the hub back; read on, it gets the whole file", e2e, async () => {
  const size = 48 * MIB;
  answers.set("slow.zip", async (reply) => {
    reply.head(zip(size));
    for (let at = 0; at < size; at += MIB) await reply.body(FILE.subarray(0, MIB));
    reply.close(1000);
  });
  const url = new URL(link("slow.zip"));
  const socket = connect(Number(url.port), url.hostname);
  socket.write(`GET ${url.pathname} HTTP/1.1\r\nHost: ${url.host}\r\nConnection: close\r\n\r\n`);
  socket.pause();
  await until("the hub is asked", () => replies.some((r) => r.name === "slow.zip"));
  await sleep(5_000);
  const early = last("slow.zip").sent;
  await sleep(2_000);
  const held = last("slow.zip").sent;
  console.log(`E2E ${JSON.stringify({ case: "caller reads nothing", sentAfter5s: early, sentAfter7s: held, of: size })}`);
  assert.equal(held, early, "the hub waits for credit");
  assert.ok(held < size / 2, `${held} of ${size} bytes left the hub`);
  let received = 0;
  let head = "";
  await new Promise<void>((resolve, reject) => {
    socket.on("data", (chunk: Buffer) => {
      if (received === 0) {
        const end = chunk.indexOf("\r\n\r\n");
        head = chunk.subarray(0, end).toString("latin1").toLowerCase();
        chunk = chunk.subarray(end + 4);
      }
      received += chunk.length;
    });
    socket.on("close", () => resolve());
    socket.on("error", reject);
    socket.resume();
  });
  assert.match(head, new RegExp(`content-length: ${size}\\b`));
  assert.equal(received, size);
});

test("the hub's connection drops partway: curl fails", e2e, async () => {
  const other = await connectHub(relay);
  answers.set("drop.zip", async (reply) => {
    reply.head(zip(MIB));
    await reply.body(FILE.subarray(0, 256 * KIB));
    await sleep(300);
    other.peer.ws.close(1000);
  });
  failed(await curl("the hub drops", `${relay}/d/${other.hubId}/${TOKEN}/drop.zip`), MIB);
});

test("nothing was left unhandled in workerd, and the relay still serves", e2e, async () => {
  const got = await curl("after it all", link("normal.zip"));
  assert.equal(got.exit, 0, got.stderr);
  await sleep(500);
  // A body cut off is logged as its request's own `Uncaught Error: <reason>`; a rejection no one handled, by the entry.
  const strays = () => log.match(/STRAY REJECTION: .*/g) ?? [];
  const before = strays();
  await fetch(`${relay}/__stray`);
  await until("the entry's log line for a stray rejection", () => strays().length > before.length);
  console.log(`E2E ${JSON.stringify({ case: "unhandled rejections", inTheRelay: before, control: strays().slice(before.length) })}`);
  assert.deepEqual(before, []);
});
