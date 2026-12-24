#!/usr/bin/env node
// Bundles the external agent skill both relays serve at /agent/. The files are
// crates/server/agent-skill/{SKILL.md,pill-agent.mjs}, which the Rust relay
// compiles in; this writes the Cloudflare relay's copy of them,
// cf/src/agent_skill_assets.ts.
//
//   node scripts/sync-agent-skill.mjs <dir>    first copy both files from <dir>
//                                              (Pill's pill/agent-skill)
//   node scripts/sync-agent-skill.mjs          only rewrite the Cloudflare copy
//
// cf/test/agent_skill.test.ts fails while the two differ.

import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const bundled = join(root, "crates/server/agent-skill");
const FILES = { SKILL_MD: "SKILL.md", PILL_AGENT_MJS: "pill-agent.mjs" };

const from = process.argv[2];
if (from) {
  // Both are read before either is written.
  const files = Object.values(FILES).map((name) => [name, readFileSync(join(from, name), "utf8")]);
  for (const [name, text] of files) writeFileSync(join(bundled, name), text);
}

let out = "// Written by scripts/sync-agent-skill.mjs from crates/server/agent-skill/. Do not edit.\n";
for (const [constant, name] of Object.entries(FILES)) {
  out += `\nexport const ${constant} = ${JSON.stringify(readFileSync(join(bundled, name), "utf8"))};\n`;
}
writeFileSync(join(root, "cf/src/agent_skill_assets.ts"), out);
