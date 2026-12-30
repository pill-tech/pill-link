// The clock small messages are sent by. The same file in pill-link/bench/lib and pill/pill/bench/pill-link/lib: change
// both.

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * `ask(i)` for each of `count`, one every `everyMs` whether or not the last was answered (a stall is then seen by every
 * one it holds up, not by one): what each gave. The first failure is thrown once all were asked, never left unhandled
 * while others still are: Node would end there, with no log printed and the relay and the hub left running.
 */
export async function openLoop(ask, count, everyMs) {
  const out = [];
  const t0 = performance.now();
  for (let i = 0; i < count; i++) {
    const wait = t0 + i * everyMs - performance.now();
    if (wait > 0) await sleep(wait);
    const answer = ask(i);
    answer.catch(() => {});
    out.push(answer);
  }
  return Promise.all(out);
}
