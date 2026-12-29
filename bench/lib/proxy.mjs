// A TCP proxy that adds distance: a child process of its own, so its clock never waits on a device's or a hub's work.
// The same file in pill-link/bench/lib and pill/pill/bench/pill-link/lib: change both.
//
//   node proxy.mjs '[{"name":"device","target":"127.0.0.1:9000","rttMs":40,"handshakeRtts":2}]'
//
// Prints one JSON line, `{ "<name>": <port>, … }`, and runs until its stdin ends. Each chunk is delivered half a round
// trip after it was read, in order. The first chunk of a connection also waits `handshakeRtts` round trips: a loopback
// connect takes none, but the TCP connect (1) and TLS 1.3 (1) of a real `wss://` dial do. Nothing else of a network is
// modelled: no loss, no slow start, and no bottleneck but `rateMbps`, when given.

import net from "node:net";
import { fileURLToPath } from "node:url";

/** What one direction holds before it stops reading: more than any window under test at 250 ms. */
const HIGH_WATER = 64 * 1024 * 1024;

/** When a chunk read at `now` is delivered: in order, after the link's rate and the one-way delay. */
export class Link {
  constructor({ delayMs = 0, rateMbps = 0, opensAt = 0 }) {
    this.delayMs = delayMs;
    this.rateMbps = rateMbps;
    this.free = opensAt;
  }
  due(now, bytes) {
    const start = Math.max(now, this.free);
    this.free = start + (this.rateMbps > 0 ? (bytes * 8) / (this.rateMbps * 1000) : 0);
    return this.free + this.delayMs;
  }
}

function pipe(from, to, link) {
  let queue = [];
  let held = 0;
  let timer = null;
  let ended = false;
  const flush = () => {
    timer = null;
    const now = performance.now();
    let n = 0;
    while (n < queue.length && queue[n].due <= now + 0.1) {
      held -= queue[n].chunk.length;
      if (!to.destroyed) to.write(queue[n].chunk);
      n++;
    }
    queue = n ? queue.slice(n) : queue;
    if (from.isPaused() && held < HIGH_WATER / 2) from.resume();
    if (queue.length) timer = setTimeout(flush, Math.max(0, queue[0].due - now));
    else if (ended) to.end();
  };
  from.on("data", (chunk) => {
    queue.push({ due: link.due(performance.now(), chunk.length), chunk });
    held += chunk.length;
    if (held > HIGH_WATER) from.pause();
    timer ??= setTimeout(flush, Math.max(0, queue[0].due - performance.now()));
  });
  from.on("end", () => {
    ended = true;
    if (!queue.length) to.end();
  });
}

function listen({ target, rttMs = 0, handshakeRtts = 0, rateMbps = 0 }) {
  const at = target.lastIndexOf(":");
  const server = net.createServer((client) => {
    const far = net.connect(Number(target.slice(at + 1)), target.slice(0, at));
    client.setNoDelay(true);
    far.setNoDelay(true);
    const gone = () => {
      client.destroy();
      far.destroy();
    };
    client.on("error", gone);
    far.on("error", gone);
    pipe(client, far, new Link({ delayMs: rttMs / 2, rateMbps, opensAt: performance.now() + handshakeRtts * rttMs }));
    pipe(far, client, new Link({ delayMs: rttMs / 2, rateMbps }));
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve(server.address().port));
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const ports = {};
  for (const one of JSON.parse(process.argv[2])) ports[one.name] = await listen(one);
  console.log(JSON.stringify(ports));
  process.stdin.on("end", () => process.exit(0)).resume();
}
