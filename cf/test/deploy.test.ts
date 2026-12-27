// The two deployments wrangler.toml holds: a self-hosted relay at the top
// level (what the "Deploy to Cloudflare" button and a bare `wrangler deploy`
// deploy, on the deployer's own workers.dev subdomain) and pill.link in
// [env.production]. A self-hoster must never get the pill.link route, and
// production must keep every binding the top level has, since Wrangler does
// not carry vars, Durable Objects, rate limits or datasets into an
// environment.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { downloadsOrigin, downloadsRedirectRelayOrigin } from "../src/download.ts";
import { redirectBase } from "../src/http.ts";
import { mcpAuthorizeOrigin } from "../src/mcp.ts";
import { androidFingerprints } from "../src/well_known.ts";

type Table = Map<string, string>;
type Toml = { tables: Map<string, Table>; arrays: Map<string, Table[]> };

/** Enough TOML for wrangler.toml: tables, arrays of tables, one-line values; comments left out. */
function parse(file: string): Toml {
  const tables = new Map<string, Table>([["", new Map()]]);
  const arrays = new Map<string, Table[]>();
  let current = tables.get("")!;
  for (const raw of readFileSync(new URL(`../${file}`, import.meta.url), "utf8").split("\n")) {
    const line = raw.replace(/\s+#.*$/, "").trim();
    if (line === "" || line.startsWith("#")) continue;
    const array = /^\[\[([^\]]+)\]\]$/.exec(line);
    if (array) {
      const name = array[1]!.trim();
      current = new Map();
      arrays.set(name, [...(arrays.get(name) ?? []), current]);
      continue;
    }
    const table = /^\[([^\]]+)\]$/.exec(line);
    if (table) {
      const name = table[1]!.trim();
      current = tables.get(name) ?? new Map();
      tables.set(name, current);
      continue;
    }
    const pair = /^([A-Za-z0-9_."-]+)\s*=\s*(.*)$/.exec(line);
    assert.ok(pair, `${file}: unreadable line ${JSON.stringify(raw)}`);
    current.set(pair[1]!.replace(/"/g, ""), pair[2]!.trim());
  }
  return { tables, arrays };
}

const toml = parse("wrangler.toml");
const top = toml.tables.get("")!;
const prod = toml.tables.get("env.production");
const unquote = (v: string | undefined) => v?.replace(/^"(.*)"$/, "$1");
const normal = (blocks: Table[] | undefined) =>
  (blocks ?? []).map((b) => Object.fromEntries([...b].map(([k, v]) => [k, v.replace(/\s+/g, "")])));

test("the top level is a self-hosted relay: workers.dev, no route, no pill.link origin", () => {
  assert.equal(unquote(top.get("name")), "pill-link-relay");
  assert.notEqual(unquote(top.get("name")), "pill-link", "a bare deploy must never replace the pill.link Worker");
  assert.equal(top.get("workers_dev"), "true");
  assert.ok(!top.has("routes") && !top.has("route"), "no route at the top level: it would be every self-hoster's");
  const vars = toml.tables.get("vars")!;
  assert.equal(vars.has("PILL_LINK_PUBLIC_URL"), false, "unset: the relay uses its own workers.dev origin");
  assert.equal(unquote(vars.get("PILL_LINK_APP_URL")), "https://app.pill.link");
  assert.equal(vars.has("ANDROID_APP_LINK_SHA256_FINGERPRINTS"), false, "unset: self-hosted relays serve [] by default");
  assert.equal(toml.arrays.has("analytics_engine_datasets"), false, "self-hosted relays write no metrics by default");
  const source = readFileSync(new URL("../wrangler.toml", import.meta.url), "utf8");
  const uncommented = source.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
  const prodStart = uncommented.indexOf("[env.production]");
  assert.ok(prodStart > 0);
  assert.doesNotMatch(uncommented.slice(0, prodStart), /"pill\.link"|\/\/pill\.link"/, "pill.link appears only under [env.production]");
});

test("[env.production] is pill.link: its custom domain, its origin, its Worker name", () => {
  assert.ok(prod, "[env.production] exists");
  assert.equal(unquote(prod.get("name")), "pill-link");
  assert.equal(prod.get("workers_dev"), "false");
  assert.equal(prod.get("routes")?.replace(/\s+/g, ""), '[{pattern="pill.link",custom_domain=true},{pattern="dl.pillusercontent.com",custom_domain=true}]');
  const vars = toml.tables.get("env.production.vars")!;
  assert.equal(unquote(vars.get("PILL_LINK_PUBLIC_URL")), "https://pill.link");
  assert.equal(unquote(vars.get("PILL_LINK_APP_URL")), "https://app.pill.link");
  assert.equal(unquote(vars.get("PILL_LINK_SECRETS_URL")), "https://secrets.pill.link");
  assert.deepEqual(
    androidFingerprints({ ANDROID_APP_LINK_SHA256_FINGERPRINTS: unquote(vars.get("ANDROID_APP_LINK_SHA256_FINGERPRINTS")) }),
    [
      "99:C3:3B:6A:4E:22:79:B9:46:E4:36:10:CA:B8:95:73:25:EA:5A:EA:7B:9A:73:67:47:BD:12:AE:4A:25:4E:A8",
      "93:22:6D:40:A9:A5:21:18:91:4E:73:02:95:D9:D0:43:03:4D:59:00:39:A4:E0:74:7F:A2:5D:24:4F:BF:0F:6F",
      "EE:90:F9:5A:7E:6C:66:AC:06:C5:E5:E3:01:9E:B5:9F:31:5A:89:2B:8D:39:56:17:87:72:BA:07:43:B3:80:4B",
    ],
  );
  const envs = [...toml.tables.keys(), ...toml.arrays.keys()]
    .filter((k) => k.startsWith("env."))
    .map((k) => k.split(".")[1]);
  assert.deepEqual([...new Set(envs)], ["production"], "one environment only");
});

test("[env.production] repeats every binding the top level has", () => {
  assert.deepEqual(
    normal(toml.arrays.get("env.production.durable_objects.bindings")),
    normal(toml.arrays.get("durable_objects.bindings")),
  );
  assert.deepEqual(normal(toml.arrays.get("durable_objects.bindings")), [{ name: '"HUB_RELAY"', class_name: '"HubRelay"' }]);
  assert.deepEqual(normal(toml.arrays.get("env.production.ratelimits")), normal(toml.arrays.get("ratelimits")));
  assert.equal(toml.arrays.get("ratelimits")?.length, 10);
  assert.ok(
    normal(toml.arrays.get("env.production.ratelimits")).some(
      (r) => r.name === '"PUSH_LIMITER"' && r.namespace_id === '"7105"' && r.simple === "{limit=120,period=60}",
    ),
    "PUSH_LIMITER is bound in production too",
  );
  assert.ok(
    normal(toml.arrays.get("env.production.ratelimits")).some(
      (r) => r.name === '"PUSH_UNCONNECTED_LIMITER"' && r.namespace_id === '"7108"' && r.simple === "{limit=30,period=60}",
    ),
    "and PUSH_UNCONNECTED_LIMITER: without it a hub between connections gets a 503",
  );
  assert.deepEqual(normal(toml.arrays.get("env.production.analytics_engine_datasets")), [
    { binding: '"RELAY_ANALYTICS"', dataset: '"pill_relay_analytics"' },
  ]);
  // Migrations are inherited: one list, at the top level, for both.
  assert.equal(toml.arrays.has("env.production.migrations"), false);
  assert.deepEqual(normal(toml.arrays.get("migrations")), [{ tag: '"v1"', new_sqlite_classes: '["HubRelay"]' }]);
});

test("SECRET_LIMITER is bound in both deployments, in a namespace apart from PAIR_LIMITER", () => {
  for (const key of ["ratelimits", "env.production.ratelimits"]) {
    const limiters = normal(toml.arrays.get(key));
    const secret = limiters.find((r) => r.name === '"SECRET_LIMITER"');
    const pair = limiters.find((r) => r.name === '"PAIR_LIMITER"');
    assert.ok(secret, `${key}: SECRET_LIMITER is bound`);
    assert.ok(pair, `${key}: PAIR_LIMITER is bound`);
    assert.equal(secret.simple, "{limit=60,period=60}", key);
    assert.notEqual(secret.namespace_id, pair.namespace_id, `${key}: secret links spend no pairing allowance`);
    const namespaces = limiters.map((r) => r.namespace_id);
    assert.equal(new Set(namespaces).size, namespaces.length, `${key}: namespace ids are unique`);
  }
});

test("CARD_LIMITER is bound in both deployments: 60 a minute, namespace 7107", () => {
  for (const key of ["ratelimits", "env.production.ratelimits"]) {
    const card = normal(toml.arrays.get(key)).find((r) => r.name === '"CARD_LIMITER"');
    assert.ok(card, `${key}: CARD_LIMITER is bound`);
    assert.equal(card.namespace_id, '"7107"', key);
    assert.equal(card.simple, "{limit=60,period=60}", key);
  }
});

test("both MCP limiters are bound in both deployments: 300 a minute per hub in 7109, 3,000 per address in 7110", () => {
  for (const key of ["ratelimits", "env.production.ratelimits"]) {
    const limiters = normal(toml.arrays.get(key));
    for (const [name, namespace, limit] of [
      ["MCP_LIMITER", "7109", 300],
      ["MCP_ADDRESS_LIMITER", "7110", 3000],
    ]) {
      const bound = limiters.find((r) => r.name === `"${name}"`);
      assert.deepEqual(bound, { name: `"${name}"`, namespace_id: `"${namespace}"`, simple: `{limit=${limit},period=60}` }, key);
    }
    assert.equal(new Set(limiters.map((r) => r.namespace_id)).size, limiters.length, `${key}: namespace ids are unique`);
  }
});

// Green at each step of the checklist in wrangler.toml: neither, the route alone, then the origin too.
test("hubs' authorization pages are never on pill.link: off until auth.pillusercontent.com is routed and set", () => {
  for (const table of ["vars", "env.production.vars"]) {
    assert.equal(toml.tables.get(table)?.has("PILL_LINK_MCP_AUTHORIZE_ALLOW_RELAY_ORIGIN"), false, table);
  }
  assert.equal(varsOf("vars").PILL_LINK_MCP_AUTHORIZE_ORIGIN, undefined, "self-hosted relays: off by default");
  const origin = prodSetting("PILL_LINK_MCP_AUTHORIZE_ORIGIN");
  assert.equal(origin?.value, "https://auth.pillusercontent.com");
  const vars = { ...varsOf("env.production.vars"), PILL_LINK_MCP_AUTHORIZE_ORIGIN: origin.value };
  assert.equal(mcpAuthorizeOrigin(vars), origin.value, "the Worker accepts it beside every other setting");
  if (origin.on) assert.ok(prod!.get("routes")!.includes('"auth.pillusercontent.com"'), "routed before it is set");
});

test("a PILL_LINK_CARDS_ORIGIN set in either deployment is a usable origin", () => {
  for (const table of ["vars", "env.production.vars"]) {
    const value = unquote(toml.tables.get(table)?.get("PILL_LINK_CARDS_ORIGIN"));
    if (value === undefined) continue;
    assert.notEqual(redirectBase(value), null, `${table}.PILL_LINK_CARDS_ORIGIN=${value} would be ignored`);
  }
});

test("cards stay off in both deployments until a cards origin is set: no opt-in for the relay's own origin", () => {
  for (const table of ["vars", "env.production.vars"]) {
    assert.equal(
      toml.tables.get(table)?.get("PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN"),
      undefined,
      `${table}: cards on the relay's own origin (pill.link) is never on by config`,
    );
  }
});

const varsOf = (table: string) =>
  Object.fromEntries([...(toml.tables.get(table) ?? [])].map(([k, v]) => [k, unquote(v)!])) as Record<string, string>;

/** The value of `setting` in [env.production.vars], set or written out in a comment for its deploy step. */
function prodSetting(setting: string): { value: string; on: boolean } | null {
  const source = readFileSync(new URL("../wrangler.toml", import.meta.url), "utf8");
  const vars = source.split("\n[env.production.vars]\n")[1]!.split(/\n\[/)[0]!;
  return findProdSetting(vars, setting);
}

/** `setting = "…"` (or `'…'`) at the start of a line of `varsBlock` or of a comment in it, whatever follows the value. */
function findProdSetting(varsBlock: string, setting: string): { value: string; on: boolean } | null {
  const written = new RegExp(`^[ \\t]*(#[# \\t]*)?${setting}[ \\t]*=[ \\t]*(?:"([^"\\n]*)"|'([^'\\n]*)')`, "gm");
  const lines = [...varsBlock.matchAll(written)];
  assert.ok(lines.length <= 1, `${setting} is written once`);
  return lines[0] ? { value: (lines[0][2] ?? lines[0][3])!, on: lines[0][1] === undefined } : null;
}

test("a production setting is found however it is spaced, quoted or commented, and never in prose", () => {
  const find = (...lines: string[]) => findProdSetting(['OTHER = "x"', ...lines, 'MY_SETTING_TOO = "y"'].join("\n"), "MY_SETTING");
  for (const line of [
    'MY_SETTING = "v"',
    'MY_SETTING="v"',
    '  MY_SETTING\t=  "v"',
    "\tMY_SETTING = 'v'",
    'MY_SETTING = "v" # a note, "quoted"',
    "MY_SETTING='v'# a note",
  ]) {
    assert.deepEqual(find(line), { value: "v", on: true }, line);
    for (const mark of ["#", "# ", "#   ", "  #\t", "## "]) {
      assert.deepEqual(find(mark + line), { value: "v", on: false }, mark + line);
    }
  }
  assert.deepEqual(find('# MY_SETTING = "v" once its route answers'), { value: "v", on: false });
  assert.deepEqual(find(`MY_SETTING = "it's"`), { value: "it's", on: true });
  assert.deepEqual(find('MY_SETTING = ""'), { value: "", on: true });
  for (const line of [
    "# MY_SETTING here: it would send downloads on",
    '# MY_SETTING: "v"',
    '# Never set MY_SETTING = "v"',
    'NOT_MY_SETTING = "v"',
    "# MY_SETTING =",
  ]) {
    assert.equal(find(line), null, line);
  }
  for (const again of ['MY_SETTING = "v"', "#MY_SETTING='w' # later"]) {
    assert.throws(() => find('# MY_SETTING = "v"', again), /MY_SETTING is written once/, again);
  }
});

test("pill.link's downloads are on dl.pillusercontent.com alone: pill.link/d/… is a 404, never a redirect", () => {
  for (const table of ["vars", "env.production.vars"]) {
    assert.equal(toml.tables.get(table)?.has("PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN"), false, table);
  }
  assert.equal(prodSetting("PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN"), null, "not written out for a deploy step either");
  const vars = varsOf("env.production.vars");
  assert.equal(downloadsOrigin(vars), "https://dl.pillusercontent.com", "set, and the Worker accepts it");
  assert.equal(downloadsRedirectRelayOrigin(vars), false);
  assert.ok(prod!.get("routes")!.includes('"dl.pillusercontent.com"'), "its host is routed to this Worker");
  assert.equal(vars.PILL_LINK_PUBLIC_URL, "https://pill.link", "hubs still sign the relay's own origin");
});

test("the top level sets no downloads origin, and never names pill.link's downloads domain", () => {
  const vars = varsOf("vars");
  assert.equal(vars.PILL_LINK_DOWNLOADS_ORIGIN, undefined);
  assert.equal(vars.PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN, undefined);
  const source = readFileSync(new URL("../wrangler.toml", import.meta.url), "utf8");
  const head = source.slice(0, source.indexOf("\n[env.production]"));
  assert.ok(head.length > 0 && head.length < source.length);
  assert.doesNotMatch(head, /pillusercontent/, "comments included");
  for (const setting of ["PILL_LINK_DOWNLOADS_ORIGIN", "PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN"]) {
    assert.match(head, new RegExp(`^#   ${setting} = `, "m"), `${setting} is documented`);
  }
});

test("a PILL_LINK_SECRETS_URL set in either deployment is a usable redirect base", () => {
  for (const table of ["vars", "env.production.vars"]) {
    const value = unquote(toml.tables.get(table)?.get("PILL_LINK_SECRETS_URL"));
    if (value === undefined) continue;
    assert.notEqual(redirectBase(value), null, `${table}.PILL_LINK_SECRETS_URL=${value} would be ignored`);
  }
});

test("push secrets are never committed: no APNs or FCM credentials in wrangler.toml", () => {
  for (const table of ["vars", "env.production.vars"]) {
    const vars = toml.tables.get(table)!;
    for (const secret of ["APNS_KEY_P8", "APNS_KEY_ID", "APNS_TEAM_ID", "FCM_CLIENT_EMAIL", "FCM_PRIVATE_KEY", "FCM_PROJECT_ID"]) {
      assert.equal(vars.has(secret), false, `${table}.${secret} is a secret`);
    }
  }
  const source = readFileSync(new URL("../wrangler.toml", import.meta.url), "utf8");
  assert.doesNotMatch(source, /BEGIN [A-Z ]*PRIVATE KEY/);
});

test("both deployments keep Workers Logs, invocation logs and traces off", () => {
  for (const prefix of ["", "env.production."]) {
    assert.equal(toml.tables.get(`${prefix}observability`)?.get("enabled"), "false", prefix);
    assert.equal(toml.tables.get(`${prefix}observability.logs`)?.get("enabled"), "false", prefix);
    assert.equal(toml.tables.get(`${prefix}observability.logs`)?.get("invocation_logs"), "false", prefix);
    // A push's APNs subrequest URL holds the device token: no traces.
    assert.equal(toml.tables.get(`${prefix}observability.traces`)?.get("enabled"), "false", prefix);
  }
});

test("package.json: the button's default deploy is the self-hosted one; production is named", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as {
    scripts: Record<string, string>;
  };
  // The Deploy to Cloudflare button runs `deploy` when there is one, else
  // `npx wrangler deploy`: either way the top level, never production.
  assert.ok(!(pkg.scripts.deploy ?? "").includes("production"));
  assert.equal(pkg.scripts["deploy:production"], "wrangler deploy --env production");
});
