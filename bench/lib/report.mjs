// Rounds put together, a run's report as Markdown, and two runs side by side. The same file in pill-link/bench/lib and
// pill/pill/bench/pill-link/lib: change both.

import { readFileSync } from "node:fs";

import { percentile, round } from "./stats.mjs";

/**
 * One measured thing: `id`, `unit`, which way is better, its numbers (`stats.summary`), and what explains them. `p50`
 * is the number two runs are compared by, and `p99` where a tail was measured.
 */
export const metric = (id, unit, better, numbers, extra) => ({ id, unit, better, ...numbers, ...(extra ? { extra } : {}) });

const isNumber = (x) => typeof x === "number";
const middle = (xs) => round(percentile(xs.filter(isNumber), 50), 3);

/** The middle of each number in `extras`, however deep; anything else as the first says it. */
function middleOf(extras) {
  return Object.fromEntries(
    Object.entries(extras[0]).map(([key, v]) => {
      const all = extras.map((e) => e[key]);
      if (isNumber(v)) return [key, middle(all)];
      return [key, v !== null && typeof v === "object" ? middleOf(all) : v];
    }),
  );
}

/**
 * The same metrics measured in several rounds, as one: each percentile is the middle one of the rounds' own, so a
 * moment when the machine was busy with something else moves one round and not the result. `over_rounds` holds the
 * lowest and highest round, which is how far apart two runs of the same code can be.
 */
export function combine(rounds) {
  return rounds[0].map((first, i) => {
    const all = rounds.map((r) => r[i]);
    if (all.some((m) => m.id !== first.id)) throw new Error(`the rounds measured different things: ${all.map((m) => m.id)}`);
    const out = { ...first, n: all.reduce((a, m) => a + m.n, 0), over_rounds: {} };
    for (const p of ["p50", "p95", "p99"]) {
      const each = all.map((m) => m[p]).filter(isNumber);
      if (!each.length) continue;
      out[p] = middle(each);
      out.over_rounds[p] = [Math.min(...each), Math.max(...each)];
    }
    if (isNumber(first.min)) out.min = Math.min(...all.map((m) => m.min));
    if (isNumber(first.max)) out.max = Math.max(...all.map((m) => m.max));
    if (first.extra) out.extra = middleOf(all.map((m) => m.extra));
    return out;
  });
}

const num = (x) => (isNumber(x) ? x.toLocaleString("en-US", { maximumFractionDigits: 3 }) : "–");
const range = (r) => (r ? `${num(r[0])} – ${num(r[1])}` : "–");
const RELAY = { cf: "Cloudflare relay (workerd)", rust: "Self-hosted relay (Rust)", direct: "No relay" };

function table(head, rows) {
  return [`| ${head.join(" | ")} |`, `| --- | ${head.slice(1).map(() => "---:").join(" | ")} |`, ...rows.map((r) => `| ${r.join(" | ")} |`)].join("\n");
}

/** What explains a metric, in a few words. */
function notes(extra = {}) {
  return Object.entries(extra)
    .filter(([, v]) => typeof v !== "object")
    .map(([k, v]) => (k === "note" ? v : `${k} ${num(v)}`))
    .join(" · ");
}

export function markdown(report) {
  const { host } = report;
  const out = [
    `# ${report.title}`,
    "",
    `Commit \`${report.commit ?? "unknown"}\`${report.pill_link_commit ? ` · pill-link \`${report.pill_link_commit}\`` : ""} · ${report.started} · ${report.scale} · ${host.cpus} × ${host.cpu} · ${host.memory_gib} GiB · node ${host.node}`,
    "",
    "RTT is device to hub and back, half on each leg. What each number means: [README](../README.md).",
    ...(report.rounds > 1 ? ["", `Each number is the middle one of ${report.rounds} rounds; a range is the lowest and highest round.`] : []),
  ];
  for (const relay of new Set(report.cells.map((c) => c.relay))) {
    out.push("", `## ${RELAY[relay] ?? relay}`);
    for (const rtt of new Set(report.cells.filter((c) => c.relay === relay).map((c) => c.rtt_ms))) {
      const rows = report.cells
        .filter((c) => c.relay === relay && c.rtt_ms === rtt)
        .flatMap((c) => c.metrics)
        .map((m) => [`\`${m.id}\``, m.unit, num(m.p50), range(m.over_rounds?.p50), num(m.p95), num(m.p99), range(m.over_rounds?.p99), num(m.n), notes(m.extra)]);
      out.push("", `### ${rtt} ms`, "", table(["Metric", "Unit", "p50", "p50 range", "p95", "p99", "p99 range", "n", "Notes"], rows));
    }
  }
  return `${out.join("\n")}\n`;
}

const name = (cell, m) => `${cell.relay} ${cell.rtt_ms} ms ${m.id}`;
const numbers = (report) => new Map(report.cells.flatMap((c) => c.metrics.map((m) => [name(c, m), m])));
/** The code a run measured: its commit, and the relay's where that is another repository's. */
const code = (r) => [r.commit, r.pill_link_commit].filter(Boolean).map((c) => c.slice(0, 7)).join(" with pill-link ");
const alike = (a, b) => a.host.cpu === b.host.cpu && a.host.cpus === b.host.cpus && a.scale === b.scale;

/**
 * Runs of the same code on different boxes, as one to compare: each number is the middle of the runs', and its range
 * every round of all of them. Boxes of the same name differ in speed by more than the rounds on one do.
 */
export function pool(runs) {
  const [first, ...rest] = runs;
  if (rest.some((r) => code(r) !== code(first))) throw new Error(`runs of different code are not one side: ${runs.map(code)}`);
  if (rest.some((r) => !alike(first, r))) throw new Error("runs on different machines or scales are not one side");
  const others = runs.map(numbers);
  const metrics = (c) =>
    c.metrics.map((m) => {
      const all = others.map((o) => o.get(name(c, m))).filter(Boolean);
      const out = { ...m, over_rounds: {} };
      for (const p of ["p50", "p99"]) {
        if (!isNumber(m[p])) continue;
        out[p] = middle(all.map((x) => x[p]));
        const ranges = all.map((x) => x.over_rounds?.[p]);
        if (ranges.every(Boolean)) out.over_rounds[p] = [Math.min(...ranges.map((r) => r[0])), Math.max(...ranges.map((r) => r[1]))];
      }
      return out;
    });
  return { ...first, cells: first.cells.map((c) => ({ ...c, metrics: metrics(c) })) };
}

/** `--compare`: each side one report, or several of the same code with commas between them. */
export function compareFiles(sides) {
  if (sides.length !== 2) throw new Error("--compare takes two sides: before.json[,again.json] after.json[,again.json]");
  return compare(...sides.map((side) => pool(side.split(",").map((f) => JSON.parse(readFileSync(f, "utf8"))))));
}

/** Whether no round of one run is among the other's: null where either has no rounds to say so. */
function apart(then, now, p) {
  const [a, b] = [then.over_rounds?.[p], now.over_rounds?.[p]];
  return a && b ? a[1] < b[0] || b[1] < a[0] : null;
}

/** `after` against `before`, metric by metric: how many times better (above 1) or worse each is, and if that is more than noise. */
export function compare(before, after) {
  const was = numbers(before);
  const rows = [];
  for (const [id, now] of numbers(after)) {
    const then = was.get(id);
    if (!then) continue;
    for (const p of ["p50", "p99"]) {
      if (typeof then[p] !== "number" || typeof now[p] !== "number" || (p === "p99" && now.better === "higher")) continue;
      const times = now.better === "lower" ? then[p] / now[p] : now[p] / then[p];
      rows.push([`\`${id}\` ${p}`, now.unit, num(then[p]), num(now[p]), then[p] > 0 && now[p] > 0 ? `${times.toFixed(2)}×` : "–", { true: "yes", false: "no" }[apart(then, now, p)] ?? "–"]);
    }
  }
  const head = `${code(before) || "unknown"} → ${code(after) || "unknown"}. Above 1× is better. A change is real when the two runs' rounds do not overlap.`;
  const warn = alike(before, after) ? [] : ["", "The two ran on different machines or scales: compare ratios within a run, not these numbers."];
  return `${[head, ...warn, "", table(["Metric", "Unit", "Before", "After", "Better by", "Real"], rows)].join("\n")}\n`;
}
