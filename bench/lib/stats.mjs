// Samples to numbers. The same file in pill-link/bench/lib and pill/pill/bench/pill-link/lib: change both.

/** The `p`th percentile (0..100), linear between closest ranks; null for no samples. */
export function percentile(xs, p) {
  const v = [...xs].sort((a, b) => a - b);
  if (!v.length) return null;
  const rank = (p / 100) * (v.length - 1);
  const lo = Math.floor(rank);
  return v[lo] + (v[Math.ceil(rank)] - v[lo]) * (rank - lo);
}

export const round = (x, digits = 2) => (Number.isFinite(x) ? Math.round(x * 10 ** digits) / 10 ** digits : null);

/** `{ n, p50, p95, p99, min, max }`, rounded. */
export function summary(xs, digits = 2) {
  const at = (p) => round(percentile(xs, p), digits);
  return { n: xs.length, p50: at(50), p95: at(95), p99: at(99), min: at(0), max: at(100) };
}

/** MB/s (10^6 bytes) of `bytes` in `ms`. */
export const mbps = (bytes, ms) => (ms > 0 ? bytes / 1e3 / ms : null);
