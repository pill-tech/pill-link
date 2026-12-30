// The relay under test for ../relay-bench.mjs: pill-link/cf's own Worker and Durable Object, whole and unchanged. The
// one addition is in front of them: a device says which address it stands for in `x-bench-ip`, since every device of a
// benchmark dials from loopback and the relay rightly holds one address to 32 tunnels a hub. Local only, never deployed.

import worker from "../../cf/src/index.ts";

export * from "../../cf/src/index.ts";

type Fetch = NonNullable<typeof worker.fetch>;

export default {
  ...worker,
  fetch(request: Parameters<Fetch>[0], env: Parameters<Fetch>[1], ctx: Parameters<Fetch>[2]) {
    const ip = request.headers.get("x-bench-ip");
    if (!ip) return worker.fetch(request, env, ctx);
    const named = new Request(request);
    named.headers.set("CF-Connecting-IP", ip);
    return worker.fetch(named as typeof request, env, ctx);
  },
};
