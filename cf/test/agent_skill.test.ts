// /agent/SKILL.md and /agent/pill-agent.mjs through the Worker, and that the
// bundled copy is the files the Rust relay compiles in.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { test } from "node:test";

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "cloudflare:workers") {
      const source = "export class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }";
      return { url: `data:text/javascript,${encodeURIComponent(source)}`, shortCircuit: true };
    }
    return next(specifier, context);
  },
});

type Worker = { fetch(request: Request, env: Record<string, unknown>, ctx: unknown): Promise<Response> };
const worker = ((await import(new URL("../src/index.ts", import.meta.url).href)) as { default: Worker }).default;

const env = {
  PILL_LINK_PUBLIC_URL: "https://pill.link",
  PILL_LINK_CARDS_ORIGIN: "https://cards.example.org",
  PILL_LINK_DOWNLOADS_ORIGIN: "https://dl.example.net",
};
const ask = (url: string, init?: RequestInit) => worker.fetch(new Request(url, init), env, {});
const FILES = [
  ["SKILL.md", "text/markdown; charset=utf-8"],
  ["pill-agent.mjs", "text/javascript; charset=utf-8"],
] as const;
const bundled = (name: string) => readFileSync(new URL(`../../crates/server/agent-skill/${name}`, import.meta.url), "utf8");

test("the skill is served as the Rust relay's files, readable from anywhere (else: node scripts/sync-agent-skill.mjs)", async () => {
  for (const [name, type] of FILES) {
    for (const method of ["GET", "HEAD"]) {
      const answer = await ask(`https://pill.link/agent/${name}`, { method });
      assert.equal(answer.status, 200, name);
      assert.equal(answer.headers.get("content-type"), type);
      assert.equal(answer.headers.get("access-control-allow-origin"), "*");
      assert.equal(answer.headers.get("cache-control"), "public, max-age=300");
      assert.equal(answer.headers.get("x-content-type-options"), "nosniff");
      if (method === "GET") assert.equal(await answer.text(), bundled(name));
    }
  }
});

test("nothing else under /agent, no other method, and never on the cards or downloads host", async () => {
  for (const path of ["/agent", "/agent/", "/agent/skill.md", "/agent/SKILL.md/", "/agent/../agent/x"]) {
    assert.equal((await ask(`https://pill.link${path}`)).status, 404, path);
  }
  for (const [name] of FILES) {
    assert.equal((await ask(`https://pill.link/agent/${name}`, { method: "POST" })).status, 405);
    for (const host of ["cards.example.org", "dl.example.net"]) {
      assert.equal((await ask(`https://${host}/agent/${name}`)).status, 404, host);
    }
  }
});
