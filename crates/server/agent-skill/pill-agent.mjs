#!/usr/bin/env node
// Pill's command-line client for external agents: a placeholder until the
// real one ships at this address. It connects to nothing and stores nothing.

const VERSION = "0.0.0";

if (["--version", "-v", "version"].includes(process.argv[2])) {
  console.log(`pill-agent ${VERSION}`);
} else {
  console.error("pill-agent: the client is not available from this address yet. See SKILL.md beside it.");
  process.exitCode = 1;
}
