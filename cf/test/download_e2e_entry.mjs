// The Worker test/download_e2e.test.ts runs: src/index.ts as it is, and a line in the log for every promise rejection
// nothing handled, which workerd itself says nothing of. `/__stray` makes one, so the test knows it would see it.

import worker from "../src/index.ts";

export { HubRelay } from "../src/index.ts";

addEventListener("unhandledrejection", (event) => console.log(`STRAY REJECTION: ${event.reason}`));

export default {
  fetch(request, env, ctx) {
    if (new URL(request.url).pathname !== "/__stray") return worker.fetch(request, env, ctx);
    void Promise.reject(new Error("on purpose"));
    return new Response("rejected");
  },
};
