// Bulk transfers on a tunnel of their own, in a worker thread: their sealing and opening never sits on the event loop
// that times the pings.

import { Worker, isMainThread, parentPort, workerData } from "node:worker_threads";
import { fileURLToPath } from "node:url";

import { Device } from "./device.mjs";

/**
 * Starts transfers of `bytes` one after another, `direction` `download` or `upload`: `count` of them, or until
 * `stop()`. `flowing` resolves once the first bytes came; `stop()` and `done` give each transfer's measurements.
 */
export function startLoad({ target, direction, bytes, count = Infinity }) {
  const worker = new Worker(fileURLToPath(import.meta.url), { workerData: { target, direction, bytes, count, ip: "198.19.255.1" } });
  let flowed;
  const flowing = new Promise((resolve, reject) => {
    flowed = resolve;
    worker.once("error", reject);
  });
  const done = new Promise((resolve, reject) => {
    worker.once("error", reject);
    worker.on("message", (m) => (m === "flowing" ? flowed() : resolve(m)));
  });
  flowing.catch(() => {});
  done.catch(() => {});
  return {
    flowing,
    done,
    stop() {
      worker.postMessage("stop");
      return done;
    },
  };
}

if (!isMainThread && workerData?.direction) {
  const { target, direction, bytes, count, ip } = workerData;
  let stopped = false;
  parentPort.once("message", () => (stopped = true));
  const device = await Device.open({ ...target, ip });
  const first = () => parentPort.postMessage("flowing");
  const runs = [];
  while (!stopped && runs.length < count) {
    const onFirst = runs.length ? undefined : first;
    // A message is one full frame, as pill's client sends a file's pieces.
    const size = Math.max(device.fragment, 256 * 1024);
    runs.push(direction === "download" ? await device.download(bytes, size, onFirst) : await device.upload(bytes, size, undefined, onFirst));
  }
  device.close();
  parentPort.postMessage({ fragment: device.fragment, runs });
  parentPort.unref();
}
