// The skill an external agent with a shell of its own fetches to pair with a
// hub: two static files, the same for everyone, bundled into the Worker
// (src/agent_skill_assets.ts, written by scripts/sync-agent-skill.mjs from the
// files the Rust relay compiles in). As crates/server/src/agent_skill.rs.
//
//   GET /agent/SKILL.md         text/markdown
//   GET /agent/pill-agent.mjs   text/javascript

import { PILL_AGENT_MJS, SKILL_MD } from "./agent_skill_assets.ts";

const FILES: ReadonlyMap<string, readonly [type: string, body: string]> = new Map([
  ["/agent/SKILL.md", ["text/markdown; charset=utf-8", SKILL_MD]],
  ["/agent/pill-agent.mjs", ["text/javascript; charset=utf-8", PILL_AGENT_MJS]],
]);

/** The answer for a skill path, or null when the path is not one. GET and HEAD only (the router checks). */
export function agentSkill(path: string): Response | null {
  const file = FILES.get(path);
  if (!file) return null;
  const [type, body] = file;
  return new Response(body, {
    headers: {
      "Content-Type": type,
      "Access-Control-Allow-Origin": "*",
      "Cache-Control": "public, max-age=300",
      "X-Content-Type-Options": "nosniff",
    },
  });
}
