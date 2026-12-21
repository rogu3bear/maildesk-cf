import { describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "./cf-fixture";
import { cfFixture, profileEnv, zone } from "./cf-fixture";

const root = resolve(import.meta.dir, "../..");

interface Scenario {
  zoneFound?: boolean;
  enabled?: boolean;
  existingRuleAddresses?: string[];
  mxContent?: string;
  catchAllEnabled?: boolean;
  ruleReadFails?: boolean;
  ruleDisabled?: boolean;
  ruleProjection?: unknown;
}

describe("governed email-routing provisioning reconciler", () => {
  test("a complete multi-page projection reconciles hashed aliases across three cf pages", () => {
    const addresses = ["founders@example.com", "support@example.com",
      ...Array.from({ length: 100 }, (_, index) => `extra${index}@example.com`)];
    const { cf, state, logPath } = fixture({ zoneFound: true, enabled: true, existingRuleAddresses: addresses });
    const result = run(["--desired-state", state, "--cf", cf, "--json"]);
    expect(result.status, result.stderr).toBe(0);
    const domain = JSON.parse(result.stdout).domains[0];
    expect(domain.pending).toEqual([]);
    expect(domain.failed).toEqual([]);
    expect(domain.already).toContain("rule:founders@example.com");
    const call = readFileSync(logPath, "utf8").split("\n").filter(line => line.startsWith("email-routing rules list-account"));
    expect(call).toHaveLength(3);
    expect(call[2]).toContain("--page 3 --per-page 50");
  });

  test("incomplete, malformed and raw rule inventories never manufacture missing aliases", () => {
    for (const ruleProjection of [[],
      { schema_version: 1, complete: false, page_size: 50, pages: 1, rule_count: 0, rules: [] },
      { schema_version: 1, complete: true, page_size: 50, pages: 1, rule_count: 1, rules: [] },
      { schema_version: 1, complete: true, page_size: 100, pages: 1, rule_count: 0, rules: [] },
      { schema_version: 1, complete: true, page_size: 50, pages: 2, rule_count: 1, rules: [{ enabled: true }] },
    ]) {
      const { cf, state } = fixture({ zoneFound: true, enabled: true, ruleProjection });
      const result = run(["--desired-state", state, "--cf", cf, "--json"]);
      expect(result.status).toBe(1);
      const domain = JSON.parse(result.stdout).domains[0];
      expect(domain.pending).toEqual([]);
      expect(domain.failed).toContainEqual({ item: "read:rules", reason: "routing rule inventory unavailable, malformed or incomplete" });
    }
  });

  test("duplicate projected rules are drift, not convergence", () => {
    const { cf, state } = fixture({ zoneFound: true, enabled: true,
      existingRuleAddresses: ["founders@example.com", "founders@example.com", "support@example.com"] });
    const result = run(["--desired-state", state, "--cf", cf, "--json"]);
    expect(result.status).toBe(1);
    expect(JSON.parse(result.stdout).domains[0].already).not.toContain("rule:founders@example.com");
  });

  test("catch-all enable and disable emit concrete requests without executing", () => {
    for (const desiredEnabled of [true, false]) {
      const { cf, state } = fixture({ zoneFound: true, enabled: true, catchAllEnabled: !desiredEnabled });
      const desired = JSON.parse(readFileSync(state, "utf8"));
      desired.domains[0].catch_all = desiredEnabled;
      writeFileSync(state, JSON.stringify(desired));
      const result = run(["--desired-state", state, "--cf", cf, "--json"]);
      expect(result.status).toBe(0);
      const pending = JSON.parse(result.stdout).domains[0].pending.find((item: any) => item.item === "catch-all");
      expect(pending.request).toEqual({ capability_id: "email-routing rules catch-all update",
        selectors: { zone_id: zone }, body: { name: "maildesk:catch-all", enabled: desiredEnabled,
          matchers: [{ type: "all" }], actions: desiredEnabled ? [{ type: "worker", value: ["maildesk-cf-router"] }] : [{ type: "drop" }] } });
    }
  });

  test("failed rule reads do not manufacture create requests; disabled rules fail closed", () => {
    for (const scenario of [{ ruleReadFails: true }, { existingRuleAddresses: ["founders@example.com"], ruleDisabled: true }]) {
      const { cf, state } = fixture({ zoneFound: true, enabled: true, ...scenario });
      const result = run(["--desired-state", state, "--cf", cf, "--json"]);
      expect(result.status).toBe(1);
      const domain = JSON.parse(result.stdout).domains[0];
      expect(domain.failed.length).toBeGreaterThan(0);
      if ("ruleReadFails" in scenario) expect(domain.pending).toEqual([]);
      expect(domain.already).not.toContain("rule:founders@example.com (drift)");
    }
  });

  test("third-party root MX and unknown domain filters cannot produce successful convergence", () => {
    const { cf, state } = fixture({ zoneFound: true, enabled: true, mxContent: "aspmx.l.google.com" });
    expect(run(["--desired-state", state, "--cf", cf, "--json"]).status).toBe(1);
    const unknown = run(["--desired-state", state, "--cf", cf, "--domain", "absent.example.com", "--json"]);
    expect(unknown.status).toBe(1);
    expect(unknown.stderr).toContain("absent from desired state");
  });

  test("plan mode drafts nothing and lists the deltas as pending", () => {
    const { cf, logPath, state } = fixture({ zoneFound: true, enabled: false, existingRuleAddresses: [] });
    const out = run(["--plan", "--desired-state", state, "--cf", cf, "--json"]);
    expect(out.status).toBe(0);
    const s = JSON.parse(out.stdout);
    expect(s.mode).toBe("plan");
    const d = s.domains[0];
    expect(d.applied).toEqual([]);
    // enable + two aliases are pending, nothing already-satisfied.
    expect(d.pending.map((p: { item: string }) => p.item).sort()).toEqual([
      "enable-routing",
      "rule:founders@example.com",
      "rule:support@example.com",
    ]);
    // plan mode never approves or runs a plan.
    const log = existsSync(logPath) ? readFileSync(logPath, "utf8") : "";
    expect(log).not.toContain("rules create");
    expect(log).not.toContain("catch-all update");
  });

  test("the tracked canonical desired state resolves the relay router", () => {
    const { cf } = fixture({ zoneFound: true, enabled: true, existingRuleAddresses: [] });
    const out = run([
      "--plan",
      "--desired-state",
      "config/desired-state.example.json",
      "--domain",
      "example.com",
      "--cf",
      cf,
      "--json",
    ]);
    expect(out.status).toBe(0);
    const summary = JSON.parse(out.stdout);
    expect(summary.worker_script).toBe("maildesk-cf-router");
    expect(summary.failed_count).toBe(0);
  });

  test("idempotent: already-enabled zone with all rules present plans nothing", () => {
    const { cf, state } = fixture({
      zoneFound: true,
      enabled: true,
      existingRuleAddresses: ["founders@example.com", "support@example.com"],
    });
    const out = run(["--plan", "--desired-state", state, "--cf", cf, "--json"]);
    expect(out.status).toBe(0);
    const d = JSON.parse(out.stdout).domains[0];
    expect(d.applied).toEqual([]);
    expect(d.already.sort()).toEqual(["catch-all", "enable-routing", "rule:founders@example.com", "rule:support@example.com"]);
    expect(d.failed).toEqual([]);
  });

  test("non-cloudflare domains are skipped, never mutated", () => {
    const { cf, state } = fixture({ zoneFound: true, enabled: false, existingRuleAddresses: [] }, /*withGoogle*/ true);
    const out = run(["--plan", "--desired-state", state, "--cf", cf, "--json"]);
    const s = JSON.parse(out.stdout);
    expect(s.skipped_non_cloudflare).toEqual([{ domain: "legacy.example.net", provider: "google_workspace" }]);
    expect(s.domains.map((d: { domain: string }) => d.domain)).toEqual(["example.com"]);
  });

  test("rejects direct apply before invoking cf", () => {
    const { cf, logPath, state } = fixture({ zoneFound: true, enabled: false, existingRuleAddresses: ["founders@example.com"] });
    const out = run(["--apply", "--desired-state", state, "--cf", cf, "--json"]);
    expect(out.status).toBe(1);
    expect(out.stderr).toContain("direct --apply mode is retired");
    expect(existsSync(logPath)).toBe(false);
  });

  test("unresolvable zone fails closed with a non-zero exit", () => {
    const { cf, state } = fixture({ zoneFound: false });
    const out = run(["--plan", "--desired-state", state, "--cf", cf, "--json"]);
    expect(out.status).toBe(1);
    const d = JSON.parse(out.stdout).domains[0];
    expect(d.zone_error).toContain("CF_ZONE_MISMATCH");
  });

  test("binds every governed read to the explicit profile and its account", () => {
    const { cf, logPath, state } = fixture({ zoneFound: true, enabled: true, existingRuleAddresses: [] });
    const out = run(["--plan", "--desired-state", state, "--cf", cf, "--json"]);
    expect(out.status, out.stderr).toBe(0);
    const log = readFileSync(logPath, "utf8");
    for (const line of log.trim().split("\n").filter((line) => line.length > 0)) {
      expect(line).toContain("--profile profile-example");
    }
    expect(log).not.toContain("rules create");
    expect(log).not.toContain("catch-all update");
  });
});

function run(scriptArgs: string[]) {
  return spawnSync("bun", [
    "run",
    "scripts/provision-email-routing.ts",
    "--",
    ...scriptArgs,
    "--profile",
    "profile-example",
  ], {
    cwd: root,
    encoding: "utf8",
    env: profileEnv("/missing/cf"),
  });
}

function fixture(scenario: Scenario, withGoogle = false) {
  const dir = mkdtempSync(join(tmpdir(), "maildesk-provision-"));
  const logPath = join(dir, "cf.log");
  const cf = fakeCf(dir, logPath, scenario);
  const state = join(dir, "desired-state.json");
  const domains: unknown[] = [
    {
      name: "example.com",
      inbound_mx_provider: "cloudflare_email_routing",
      role_aliases: ["founders", "support"],
      personal_aliases: [],
    },
  ];
  if (withGoogle) {
    domains.push({
      name: "legacy.example.net",
      inbound_mx_provider: "google_workspace",
      role_aliases: ["info"],
      personal_aliases: [],
    });
  }
  writeFileSync(state, JSON.stringify({
    domains,
    workers: {
      relay_router: { script_name: "maildesk-cf-router", config: "wrangler.mail-router.toml" },
      relay_outbound: { script_name: "maildesk-cf-relay-outbound", config: "wrangler.mail-outbound.toml" },
      routing_health: { script_name: "maildesk-cf-routing-health", config: "wrangler.routing-health.toml" },
    },
    storage: {
      d1_database: "maildesk-cf-relay-db",
      r2_policy_bucket: "maildesk-cf-policy",
      r2_spool_bucket: "maildesk-cf-relay-spool",
      queue: "maildesk-cf-relay-jobs",
      dead_letter_queue: "maildesk-cf-relay-dlq",
    },
  }));
  return { cf, logPath, state };
}

function fakeCf(dir: string, logPath: string, s: Scenario): string {
  return cfFixture(`
const s = ${JSON.stringify(s)};
if (!s.zoneFound && cmd.startsWith("zones list ")) page([]);
if (flag("--zone") === zone) {
  if (cmd.startsWith("email-routing settings get ")) output({enabled: !!s.enabled});
  if (cmd.startsWith("email-routing rules list-account ")) {
    if (s.ruleReadFails) process.exit(1);
    if (s.ruleProjection) output(s.ruleProjection);
    page((s.existingRuleAddresses || []).map(value => ({enabled: !s.ruleDisabled,
      matchers:[{type:"literal",field:"to",value}], actions:[{type:"worker",value:["maildesk-cf-router"]}]})));
  }
  if (cmd.startsWith("email-routing rules catch-all get ")) output({enabled:!!s.catchAllEnabled, actions:[{type:"worker",value:["maildesk-cf-router"]}]});
  if (s.mxContent && cmd.startsWith("dns records list ")) page([{name:flag("--name"),type:"MX",content:s.mxContent}]);
}`, dir, logPath).bin;
}

test("a different account returned by cf stops routing before the first zone read", () => {
  const fake = cfFixture('if (cmd.startsWith("accounts get ")) output({id:zone});');
  const result = run(["--desired-state", "config/desired-state.example.json", "--cf", fake.bin, "--json"]);
  expect(result.status).toBe(1);
  expect(result.stderr).toContain("CF_ACCOUNT_MISMATCH");
  expect(fake.log().trim()).toBe("accounts get --profile profile-example");
});
