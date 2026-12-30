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
  const { host, vendored_pill_link: vendor } = report;
  const out = [
    `# ${report.title}`,
    "",
    `Commit \`${report.commit ?? "unknown"}\`${report.pill_link_commit || vendor ? ` · Cloudflare relay: pill-link \`${report.pill_link_commit ?? "unknown"}\`` : ""}${vendor ? ` · hub and self-hosted relay: vendor/pill-link \`${vendor}\`` : ""} · ${report.started} · ${report.scale} · ${host.cpus} × ${host.cpu} · ${host.memory_gib} GiB · node ${host.node}`,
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
const short = (commit) => (commit ?? "unknown").slice(0, 7);
/**
 * The code a run measured: its commit, and where the relays are another repository's, theirs. The Cloudflare one is a
 * checkout's, and unknown where that came without its .git and nobody said; the self-hosted one, and the hub's own end of
 * either, are the copy in vendor/pill-link.
 */
const code = (r) =>
  r.pill_link_commit || r.vendored_pill_link ? `${short(r.commit)} (Cloudflare relay: pill-link ${short(r.pill_link_commit)}; hub and self-hosted relay: vendor/pill-link ${r.vendored_pill_link ?? `of ${short(r.commit)}`})` : short(r.commit);
/** What a run was told of the network, which its numbers follow and its metrics' names do not say. */
const NETWORK = { html_delay_ms: "--html-delay-ms", rate_mbps: "--rate-mbps" };
const unlike = (a, b) => Object.entries(NETWORK).filter(([key]) => (a.network?.[key] ?? 0) !== (b.network?.[key] ?? 0));
const oneSuite = (runs) => {
  const suites = new Set(runs.map((r) => r.suite));
  if (suites.size > 1) throw new Error(`not runs of one benchmark: ${[...suites].join(", ")}`);
};
const alike = (a, b) => a.host.cpu === b.host.cpu && a.host.cpus === b.host.cpus && a.scale === b.scale;

/**
 * Runs of the same code on different boxes, as one to compare: each number is the middle of the runs', and its range
 * every round of all of them. Boxes of the same name differ in speed by more than the rounds on one do.
 */
export function pool(runs) {
  const [first, ...rest] = runs;
  oneSuite(runs);
  if (rest.some((r) => code(r) !== code(first))) throw new Error(`runs of different code are not one side: ${runs.map(code)}`);
  if (rest.some((r) => !alike(first, r))) throw new Error("runs on different machines or scales are not one side");
  if (rest.some((r) => unlike(first, r).length)) throw new Error(`runs with a different ${Object.values(NETWORK).join(" or ")} are not one side`);
  const others = runs.map(numbers);
  if (others.some((o) => o.size !== others[0].size || [...o.keys()].some((id) => !others[0].has(id)))) throw new Error("runs that measured different things are not one side");
  const metrics = (c) =>
    c.metrics.map((m) => {
      const all = others.map((o) => o.get(name(c, m)));
      const out = { ...m, over_rounds: {} };
      for (const p of ["p50", "p99"]) {
        if (!isNumber(m[p])) continue;
        out[p] = middle(all.map((x) => x[p]));
        const ranges = all.map((x) => x.over_rounds?.[p]);
        if (ranges.every(Boolean)) out.over_rounds[p] = [Math.min(...ranges.map((r) => r[0])), Math.max(...ranges.map((r) => r[1]))];
      }
      return out;
    });
  return { ...first, rounds: runs.reduce((a, r) => a + r.rounds, 0), cells: first.cells.map((c) => ({ ...c, metrics: metrics(c) })) };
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

/**
 * `after` against `before`, metric by metric: how many times better (above 1) or worse each is, and if that is more than
 * noise, which takes two rounds a side to say. What only one of them measured is named.
 */
export function compare(before, after) {
  oneSuite([before, after]);
  const was = numbers(before);
  const is = numbers(after);
  const enough = before.rounds > 1 && after.rounds > 1;
  const rows = [];
  for (const [id, now] of is) {
    const then = was.get(id);
    if (!then) continue;
    for (const p of ["p50", "p99"]) {
      if (typeof then[p] !== "number" || typeof now[p] !== "number" || (p === "p99" && now.better === "higher")) continue;
      const times = now.better === "lower" ? then[p] / now[p] : now[p] / then[p];
      rows.push([`\`${id}\` ${p}`, now.unit, num(then[p]), num(now[p]), then[p] > 0 && now[p] > 0 ? `${times.toFixed(2)}×` : "–", { true: "yes", false: "no" }[enough ? apart(then, now, p) : null] ?? "–"]);
    }
  }
  const head = `${code(before)} → ${code(after)}. Above 1× is better. A change is real when the two runs' rounds do not overlap.`;
  const warn = [];
  if (!alike(before, after)) warn.push("The two ran on different machines or scales: compare ratios within a run, not these numbers.");
  for (const [key, flag] of unlike(before, after)) warn.push(`The two ran with a different ${flag} (${before.network?.[key] ?? 0} and ${after.network?.[key] ?? 0}): that alone moves these numbers.`);
  if (!enough) warn.push("One round on a side says nothing of noise, so no change here is called real.");
  const only = (side, a, b) => {
    const ids = [...a.keys()].filter((id) => !b.has(id));
    return ids.length ? ["", `Only in ${side}: ${ids.map((id) => `\`${id}\``).join(", ")}.`] : [];
  };
  const text = [head, ...warn.flatMap((w) => ["", w]), "", table(["Metric", "Unit", "Before", "After", "Better by", "Real"], rows), ...only("before", was, is), ...only("after", is, was)];
  return `${text.join("\n")}\n`;
}
