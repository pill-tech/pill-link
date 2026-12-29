// A run's report as Markdown, and two runs side by side. The same file in pill-link/bench/lib and
// pill/pill/bench/pill-link/lib: change both.

/**
 * One measured thing: `id`, `unit`, which way is better, its numbers (`stats.summary`), and what explains them. `p50`
 * is the number two runs are compared by, and `p99` where a tail was measured.
 */
export const metric = (id, unit, better, numbers, extra) => ({ id, unit, better, ...numbers, ...(extra ? { extra } : {}) });

const num = (x) => (typeof x === "number" ? x.toLocaleString("en-US", { maximumFractionDigits: 3 }) : "–");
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
  ];
  for (const relay of new Set(report.cells.map((c) => c.relay))) {
    out.push("", `## ${RELAY[relay] ?? relay}`);
    for (const rtt of new Set(report.cells.filter((c) => c.relay === relay).map((c) => c.rtt_ms))) {
      const rows = report.cells
        .filter((c) => c.relay === relay && c.rtt_ms === rtt)
        .flatMap((c) => c.metrics)
        .map((m) => [`\`${m.id}\``, m.unit, num(m.p50), num(m.p95), num(m.p99), num(m.n), notes(m.extra)]);
      out.push("", `### ${rtt} ms`, "", table(["Metric", "Unit", "p50", "p95", "p99", "n", "Notes"], rows));
    }
  }
  return `${out.join("\n")}\n`;
}

const numbers = (report) => new Map(report.cells.flatMap((c) => c.metrics.map((m) => [`${c.relay} ${c.rtt_ms} ms ${m.id}`, m])));

/** `after` against `before`, metric by metric: how many times better (above 1) or worse each is. */
export function compare(before, after) {
  const was = numbers(before);
  const rows = [];
  for (const [id, now] of numbers(after)) {
    const then = was.get(id);
    if (!then) continue;
    for (const p of ["p50", "p99"]) {
      if (typeof then[p] !== "number" || typeof now[p] !== "number" || (p === "p99" && now.better === "higher")) continue;
      const times = now.better === "lower" ? then[p] / now[p] : now[p] / then[p];
      rows.push([`\`${id}\` ${p}`, now.unit, num(then[p]), num(now[p]), then[p] > 0 && now[p] > 0 ? `${times.toFixed(2)}×` : "–"]);
    }
  }
  const alike = before.host.cpu === after.host.cpu && before.host.cpus === after.host.cpus && before.scale === after.scale;
  const head = `\`${before.commit?.slice(0, 7)}\` → \`${after.commit?.slice(0, 7)}\`. Above 1× is better.`;
  const warn = alike ? [] : ["", "The two ran on different machines or scales: compare ratios within a run, not these numbers."];
  return `${[head, ...warn, "", table(["Metric", "Unit", "Before", "After", "Better by"], rows)].join("\n")}\n`;
}
