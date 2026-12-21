import { checkedAccount, cfExecutable, cfProfile, cfError, cfJson, exactZone, listPages, type CfContext } from "./cf-profile-contract";
import { decodeEmailRoutingRuleSet, readRoutingRules, projectedRuleRoutesToWorker, routingRuleHasAlias } from "./cf-email-routing";
// Inspect an explicit account and return per-zone setup deltas for review.
// This command never applies a routing or DNS change.
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

import { CanonicalDesiredTopology, requireCanonicalDesiredTopology } from "./desired-topology";

type InboundMxProvider = "cloudflare_email_routing" | "google_workspace" | "external";

interface DesiredDomain {
  name: string;
  inbound_mx_provider: InboundMxProvider;
  role_aliases: string[];
  personal_aliases: string[];
  catch_all?: boolean;
  zone_id?: string; // optional pin; otherwise resolved by name (edge case 4)
}

interface DesiredState extends CanonicalDesiredTopology {
  project?: { account_id?: string; account_id_env?: string };
  domains: DesiredDomain[];
}

// The Email Routing MX hostnames Cloudflare publishes for inbound routing.
const CF_EMAIL_ROUTING_MX = ["route1.mx.cloudflare.net", "route2.mx.cloudflare.net", "route3.mx.cloudflare.net"];

async function main(): Promise<void> {
const root = resolve(import.meta.dir, "..");
const args = process.argv.slice(2);
const jsonOutput = args.includes("--json");
const cfBin = cfExecutable(argValue("--cf"));
const profileId = cfProfile(argValue("--profile"));
const domainFilter = argValue("--domain");
const desiredStatePath = resolve(root, argValue("--desired-state") ?? defaultDesiredStatePath());

if (args.includes("--apply")) {
  console.error("direct --apply mode is retired; review each Cloudflare CLI dry run separately");
  process.exit(1);
}
if (!profileId) {
  console.error("select MAILDESK_CF_PROFILE, --profile, or explicit token authentication");
  process.exit(1);
}
const state = readDesiredState(desiredStatePath);
let context: CfContext;
try { context = checkedAccount(cfBin, profileId, state.project); }
catch (error) { console.error(cfError(error)); process.exit(1); }
const workerScript = state.workers?.relay_router?.script_name;

// Inspect only selected Cloudflare domains. Leave external MX ownership intact.
const targets = state.domains.filter(
  (d) => d.inbound_mx_provider === "cloudflare_email_routing" && (!domainFilter || d.name === domainFilter),
);
const skippedNonCf = state.domains
  .filter((d) => d.inbound_mx_provider !== "cloudflare_email_routing")
  .map((d) => ({ domain: d.name, provider: d.inbound_mx_provider }));

const domainResults = targets.map(reconcileDomain);
if (domainFilter && !state.domains.some((domain) => domain.name === domainFilter)) {
  console.error("requested domain is absent from desired state");
  process.exit(1);
}

const summary = {
  mode: "plan",
  desired_state: relativePath(desiredStatePath),
  profile_bound: true,
  account_bound: true,
  worker_script: workerScript ?? null,
  requested_domain: domainFilter ?? null,
  skipped_non_cloudflare: skippedNonCf,
  domains: domainResults,
  failed_count: domainResults.reduce((n, d) => n + d.failed.length + (d.zone_error ? 1 : 0), 0),
  pending_count: domainResults.reduce((n, d) => n + d.pending.length, 0),
};

if (jsonOutput) {
  console.log(JSON.stringify(summary, null, 2));
} else {
  for (const d of domainResults) {
    if (d.zone_error) {
      console.log(`fail ${d.domain}: ${d.zone_error}`);
      continue;
    }
    console.log(
      `${d.domain} [${d.zone}] enabled=${d.routing_enabled} mx_converged=${d.mx_converged} ` +
        `applied=${d.applied.length} already=${d.already.length} pending=${d.pending.length} failed=${d.failed.length}`,
    );
    for (const w of d.warnings) console.log(`  warn: ${w}`);
    for (const f of d.failed) console.log(`  fail: ${f.item} — ${f.reason}`);
  }
  console.log(`mode ${summary.mode}  failed ${summary.failed_count}  pending ${summary.pending_count}`);
}

// Fail closed if anything failed or a zone could not be resolved.
process.exit(summary.failed_count > 0 ? 1 : 0);

// --------------------------------------------------------------------------

function reconcileDomain(domain: DesiredDomain) {
  const warnings: string[] = [];
  const applied: Array<{ item: string; operation_id: string }> = [];
  const already: string[] = [];
  const pending: Array<{ item: string; reason: string; request: { capability_id: string; selectors: { zone_id: string }; body: unknown } }> = [];
  const failed: Array<{ item: string; reason: string }> = [];

  // Edge case 4: resolve domain -> exactly one active zone (or an explicit pin).
  const zone = resolveZone(domain);
  if (!zone.zone_id) {
    return {
      domain: domain.name,
      zone: null,
      zone_error: zone.error,
      routing_enabled: null,
      mx_converged: null,
      applied,
      already,
      pending,
      failed,
      warnings,
    };
  }
  const zoneId = zone.zone_id;

  // Edge case 3: the relay_router Worker must exist before a worker-action rule.
  if (!workerScript) {
    failed.push({ item: "preflight:worker", reason: "desired-state has no workers.relay_router.script_name" });
  }

  // Observe current state (edge cases 1, 2, 8 hinge on this).
  const settings = cfRead("email-routing settings get", { zone_id: zoneId });
  const observedEnabled = settings.ok && typeof settings.result?.enabled === "boolean" ? settings.result.enabled : null;
  if (observedEnabled === null) failed.push({ item: "read:settings", reason: "routing settings unavailable or malformed" });
  const rulesRead = cfRead("email-routing rules list-account", { zone_id: zoneId });
  const projection = rulesRead.ok ? decodeEmailRoutingRuleSet(rulesRead.result) : null;
  const observedRules = projection?.rules ?? [];
  const rulesKnown = projection !== null;
  if (!rulesKnown) failed.push({ item: "read:rules", reason: "routing rule inventory unavailable, malformed or incomplete" });
  const catchAllRead = cfRead("email-routing rules catch-all get", { zone_id: zoneId });
  const catchAllKnown = catchAllRead.ok && typeof catchAllRead.result?.enabled === "boolean";
  if (!catchAllKnown) failed.push({ item: "read:catch-all", reason: "catch-all rule unavailable or malformed" });

  // Edge case 10: enabled(setting) != mx_converged(delivery). Read both.
  const mx = readMx(zoneId, domain.name);
  const mxConverged = mx.records.length > 0 && mx.records.every((r) => CF_EMAIL_ROUTING_MX.includes(r.toLowerCase()));
  if (!mxConverged) failed.push({ item: "delivery:mx", reason: "root-domain MX delivery does not converge to Cloudflare" });
  if (mx.records.length > 0 && !mxConverged) {
    warnings.push(
      `zone MX points elsewhere (${mx.records.join(", ")}); Email Routing will not deliver until MX targets Cloudflare. ` +
        "This tool never overwrites MX — repoint it deliberately.",
    );
  }

  // ---- Diff ----
  const deltas: Delta[] = [];

  // Edge case 1: draft enable only when observed enabled === false.
  if (observedEnabled === false) {
    deltas.push({ item: "enable-routing", capability: "email-routing enable", body: undefined });
  } else if (observedEnabled === null) {
    warnings.push("could not read Email Routing settings; skipping enable (re-run to reconcile)");
  } else {
    already.push("enable-routing");
  }

  // Edge case 2: dedupe aliases, key desired rules by matcher identity, create
  // only the missing ones. Edge case 5: worker action -> no destination address.
  const aliases = [...new Set([...(domain.role_aliases ?? []), ...(domain.personal_aliases ?? [])])];
  for (const alias of rulesKnown && workerScript ? aliases : []) {
    const address = `${alias}@${domain.name}`;
    const desired = desiredRule(address, workerScript ?? "");
    const existing = observedRules.filter((rule) => routingRuleHasAlias(rule, address));
    if (existing.length === 0) {
      deltas.push({ item: `rule:${address}`, capability: "email-routing rules create", body: desired });
    } else if (existing.length !== 1 || existing[0]!.matchers.length !== 1 ||
        !projectedRuleRoutesToWorker(existing[0]!, workerScript ?? "")) {
      // Matcher exists but action drifted (e.g. points at a different worker).
      warnings.push(`rule for ${address} exists but does not route to ${workerScript}; leaving it (manual review)`);
      failed.push({ item: `rule:${address}`, reason: "existing rule is disabled or has a different action; review before replacement" });
    } else {
      already.push(`rule:${address}`);
    }
  }

  if (catchAllKnown) {
    const desiredEnabled = domain.catch_all === true;
    if (catchAllRead.result.enabled === desiredEnabled &&
        (!desiredEnabled || ruleMatchesDesired(catchAllRead.result, workerScript ?? ""))) {
      already.push("catch-all");
    } else if (!desiredEnabled || workerScript) {
      deltas.push({
        item: "catch-all", capability: "email-routing rules catch-all update",
        body: { name: "maildesk:catch-all", enabled: desiredEnabled, matchers: [{ type: "all" }],
          actions: desiredEnabled ? [{ type: "worker", value: [workerScript] }] : [{ type: "drop" }] },
      });
    }
  }

  if (deltas.length === 0) {
    // Nothing to do — fully converged (or blocked by an unreadable observation).
  } else {
    for (const d of deltas) {
      pending.push({
        item: d.item,
        reason: `Review cf ${d.capability} --dry-run for this zone before applying`,
        request: { capability_id: d.capability, selectors: { zone_id: zoneId }, body: d.body ?? null },
      });
    }
  }

  // ---- Verify (re-read; report setting vs delivery honestly) ----
  const routingEnabled = settings.ok ? Boolean(settings.result?.enabled) : observedEnabled;

  return {
    domain: domain.name,
    zone: zoneId,
    zone_error: null,
    routing_enabled: routingEnabled,
    mx_converged: mxConverged,
    applied,
    already,
    pending,
    failed,
    warnings,
  };
}

// Edge case 4: exactly-one-active-zone, or an explicit per-domain pin.
function resolveZone(domain: DesiredDomain): { zone_id?: string; error?: string } {
  try { return { zone_id: exactZone(context, domain.name, domain.zone_id) }; }
  catch (error) { return { error: cfError(error) }; }
}

// A per-alias literal rule routing to the relay_router Worker (edge case 5).
function desiredRule(address: string, worker: string): unknown {
  return {
    name: `maildesk:${address}`, // stable identity for reconciliation
    enabled: true,
    matchers: [{ type: "literal", field: "to", value: address }],
    actions: [{ type: "worker", value: [worker] }],
    priority: 0,
  };
}

function ruleMatchesDesired(rule: EmailRule, worker: string): boolean {
  const a = (rule.actions ?? []).find((x) => x.type === "worker");
  return rule.enabled === true && rule.actions?.length === 1 &&
    Boolean(a && Array.isArray(a.value) && a.value.length === 1 && a.value[0] === worker);
}

// Edge case 10: read the zone's MX so we can report delivery convergence and
// warn on third-party MX — without ever mutating DNS.
function readMx(zoneId: string, domainName: string): { records: string[] } {
  const res = cfRead("dns records list", { zone_id: zoneId }, { type: "MX", name: domainName });
  if (!res.ok || !Array.isArray(res.result)) return { records: [] };
  return { records: res.result.map((r: { content?: string }) => (r.content ?? "").trim()).filter(Boolean) };
}

// --------------------------------------------------------------------------
function cfRead(command: string, selectors: { zone_id: string }, query?: { name: string; type: string }): CfResult {
  const zone = selectors.zone_id;
  const argv = [...command.split(" "), "--zone", zone];
  try {
    if (command === "email-routing rules list-account") return { ok: true, result: readRoutingRules(context, zone) };
    if (query) {
      const { records } = listPages(context, [...argv, "--name", query.name, "--type", query.type], 100);
      if (records.some(r => r.type !== query.type || r.name !== query.name || typeof r.content !== "string")) {
        throw new Error("CF_DNS_INVALID");
      }
      return { ok: true, result: records };
    }
    return { ok: true, result: cfJson(cfBin, argv, context).value };
  } catch (error) { return { ok: false, error: cfError(error) }; }
}

function readDesiredState(path: string): DesiredState {
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, "utf8"));
    requireCanonicalDesiredTopology(parsed);
    if (!("domains" in parsed) || !Array.isArray(parsed.domains)) throw new Error("domains must be an array");
    return parsed as DesiredState;
  } catch (error) {
    console.error(`invalid desired-state at ${relativePath(path)}: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  }
}

function defaultDesiredStatePath(): string {
  return existsSync(resolve(root, "config/desired-state.local.json"))
    ? "config/desired-state.local.json"
    : "config/desired-state.example.json";
}

function argValue(name: string): string | undefined {
  const index = args.indexOf(name);
  return index === -1 ? undefined : args[index + 1];
}

function relativePath(path: string): string {
  return path.startsWith(`${root}/`) ? path.slice(root.length + 1) : path;
}

// --------------------------------------------------------------------------
// types

interface EmailRule {
  id?: string;
  name?: string;
  enabled?: boolean;
  matchers?: Array<{ type?: string; field?: string; value?: string }>;
  actions?: Array<{ type?: string; value?: string[] }>;
}

interface Delta {
  item: string;
  capability: string;
  body: unknown;
}

interface CfResult {
  ok: boolean;
  result?: any;
  error?: string;
}

}

if (import.meta.main) await main();
