import { createHash } from "node:crypto";
import { collectGitCandidate } from "./git-candidate";
import { chmodSync, readFileSync, writeFileSync, readdirSync } from "node:fs";
import { relative, resolve } from "node:path";
import { cfExecutable, cfAccountTarget, cfJson, record as cfRecord, type Project } from "./cf-profile-contract";
import { accessRequirements, discoverMaildeskAccess, bootstrapCommands } from "./cf-schema";
import { isRepositoryRelativePath } from "./wrangler-config";

interface DesiredState {
  project: Project & { name: string };
  workers: Record<"relay_router" | "relay_outbound" | "routing_health", { script_name: string; config: string }>;
  access: DesiredAccess;
  storage: {
    d1_database: string;
    d1_preview_database: string;
    r2_policy_bucket: string;
    r2_spool_bucket: string;
    queue: string;
    dead_letter_queue: string;
  };
  operator_delivery: {
    processing_mode?: string;
    inbound_processing_mode?: string;
    reply_processing_mode?: string;
    reply_domain: string;
  };
  sender?: { mode?: string };
}

interface DesiredAccess {
  routing_health: {
    worker_role: "routing_health";
    application_name: string;
    hostname: string;
    application_type: "self_hosted";
    path_scope: "all_routes";
    policy: { policy_name: string; decision: "allow"; operator_group_id_env: string };
  };
}

async function main(): Promise<void> {
const root = resolve(import.meta.dir, "..");
const desiredPath = assertDesiredStatePath(arg("--desired-state") ?? "config/desired-state.example.json");
const outputPath = arg("--out");
const desired = json<DesiredState>(desiredPath);
assertExactObjectKeys(desired as unknown as Record<string, unknown>, "desired state", [
  "project", "domains", "workers", "access", "storage", "operator_delivery", "sender", "verification",
]);
assertAccessDesiredState(desired.access);
assertDarkActivation(desired.operator_delivery);
assertDarkWorkerConfigs(desired);
const { head, tree, dirty } = collectGitCandidate(root).candidate;
const bin = cfExecutable(arg("--cf"));
const accessSchemas = discoverMaildeskAccess(process.argv.includes("--installed-access"), bin);
const previewBootstrap = process.argv.includes("--preview-bootstrap");
const previewAccount = cfAccountTarget(desired.project);
if (previewBootstrap && !previewAccount) throw new Error("an explicit matching Cloudflare account is required to preview bootstrap");
const accessContract = { id: "cf-access-schema", status: accessSchemas.status, ...accessRequirements(accessSchemas) };
const externalDependencies = accessSchemas.status === "compatible" ? [] : [accessContract];

const migrations = readdirSync(resolve(root, "migrations")).filter(file => file.endsWith(".sql")).sort().map(file => "migrations/" + file);
const packs = Bun.TOML.parse(readFileSync(resolve(root, "ops/cloudflare/d1-migrations.toml"), "utf8")) as {
  operation: { id: string; migration: { path: string; sha256: string }[] }[];
};
if (packs.operation.length !== 2 || !migrations.length || packs.operation.some((op, i) =>
    op.id !== ["maildesk-cf.d1-migrations-apply", "maildesk-cf.d1-preview-migrations-apply"][i] ||
    op.migration.length !== migrations.length || op.migration.some((m, index) =>
      m.path !== migrations[index] || m.sha256 !== "sha256:" + shaFile(m.path).replace(/^sha256:/, "")))) {
  throw new Error("D1 migration inventory or digest drift");
}

const sourceFiles = [
  "scripts/compile-dark-plan.ts",
  "scripts/cf-schema.ts",
  "scripts/cf-profile-contract.ts",
  ...migrations,
  desiredPath,
  "ops/cloudflare/d1-migrations.toml",
  "ops/cloudflare/d1-policy-projections.toml",
  "ops/cloudflare/relay-spool-lifecycle.example.json",
  "wrangler.d1-preview.toml",
  ...Object.values(desired.workers).map((worker) => worker.config),
];

const plan = {
  schema_version: 1,
  kind: "maildesk_dark_plan_blueprint",
  performed: false,
  plan_ready: false,
  bootstrap_preview_requested: previewBootstrap,
  operation_ids_created: false,
  repository: {
    head,
    tree,
    dirty,
    source_files: Object.fromEntries(sourceFiles.sort().map((path) => [path, shaFile(path)])),
  },
  activation: {
    inbound_processing_mode: desired.operator_delivery.inbound_processing_mode,
    reply_processing_mode: desired.operator_delivery.reply_processing_mode,
    required_dark_state: "disabled/disabled",
  },
  router_recovery_trigger: {
    cron: "*/10 * * * *",
    worker_role: "relay_router",
    execution_gate: "inbound_processing_mode_enabled",
    status: "configured_in_candidate_not_deployed",
  },
  access_requirement: {
    worker_role: desired.access.routing_health.worker_role,
    hostname_source: "access.routing_health.hostname",
    application_identity_source: "access.routing_health.application_name",
    application_type: desired.access.routing_health.application_type,
    path_scope: desired.access.routing_health.path_scope,
    managed_policy_identity_source: "access.routing_health.policy.policy_name",
    policy_decision: desired.access.routing_health.policy.decision,
    operator_group_source: "access.routing_health.policy.operator_group_id_env",
    runtime_jwt_validation: "required",
  },
  access_capability_contract: accessContract,
  external_dependencies: externalDependencies,
  plan_sets: [
    {
      name: "bootstrap-resources",
      purpose: "Create isolated resources whose returned identifiers are required by later exact Worker configs.",
      children: [
        step("d1", "d1 create", desired.storage.d1_database, "delete only the newly created database in a separate plan"),
        step("d1-preview", "d1 create", desired.storage.d1_preview_database, "delete only the newly created preview database in a separate plan"),
        step("policy-r2", "r2 buckets create", desired.storage.r2_policy_bucket, "delete only the empty newly created bucket in a separate plan"),
        step("spool-r2", "r2 buckets create", desired.storage.r2_spool_bucket, "delete only the empty newly created bucket in a separate plan"),
        step("queue", "queues create", desired.storage.queue, "delete only the newly created queue in a separate plan"),
        step("dlq", "queues create", desired.storage.dead_letter_queue, "delete only the newly created dead-letter queue in a separate plan"),
      ],
    },
    {
      name: "dark-deployment",
      purpose: "Compile only after bootstrap identifiers and fresh provider snapshots are verified.",
      children: [
        step("spool-lifecycle", "r2 buckets lifecycle replace", desired.storage.r2_spool_bucket, "restore the complete prior lifecycle snapshot; expired objects are unrecoverable"),
        step("d1-preview-migrations", "maildesk-cf.d1-preview-migrations-apply", desired.storage.d1_preview_database, "restore the exact fresh pre-migration preview bookmark in a separate plan"),
        step("d1-migrations", "maildesk-cf.d1-migrations-apply", desired.storage.d1_database, "restore the exact fresh pre-migration bookmark in a separate plan"),
        step("policy-upload", "r2 objects put", `${desired.storage.r2_policy_bucket}/config/policy/<sha256>.json`, "delete only the newly created immutable object in a separate plan"),
        step("policy-projection", "maildesk-cf.d1-policy-project", desired.storage.d1_database, "restore the exact fresh pre-projection bookmark in a separate plan"),
        ...Object.values(desired.workers).map((worker) =>
          blockedStep(`deploy-${worker.script_name}`, "exact Worker artifact upload and deployment require qualification", worker.config, "redeploy the exact prior Worker version in a separate plan"),
        ),
        step("queue-consumer", "queues consumers create", `${desired.storage.queue} -> ${desired.workers.relay_outbound.script_name}`, "delete the exact new consumer in a separate plan"),
        readStep("ui-access-application", "zero-trust access applications get", "desired access.routing_health whole-host application"),
        readStep("ui-access-policies", "zero-trust access policies list", "desired access.routing_health approved operator policy"),
        blockedStep("ui-custom-domain", "no qualified Worker custom-domain attachment command", "access.routing_health.hostname", "restore the exact prior Worker custom-domain attachment in a separate plan"),
        step("reply-routing", "email-routing enable", desired.operator_delivery.reply_domain, "remove only the reply-subdomain routing and restore its prior DNS snapshot"),
        step("reply-catch-all", "email-routing rules catch-all update", desired.workers.relay_router.script_name, "restore the exact prior subdomain catch-all rule in a separate plan"),
      ],
    },
  ],
  required_fresh_reads: [
    "Workers, versions, bindings, routes, custom domains",
    "D1 databases, bookmarks, migration ledger, schema",
    "R2 buckets, lifecycle, immutable policy object metadata",
    "Queue consumers, backlog, and DLQ",
    "Access application, audience, group, policy, and full-host coverage",
    "Email Routing settings and rules for the canary and reply subdomain",
    "Email Sending entitlement, domains, preview preference, and DNS status",
    "DNS and legacy rollback route for every in-scope zone",
  ],
  explicit_exclusions: [
    "approval or execution of any child operation",
    "credential minting or import",
    "sender-domain onboarding",
    "website alias or MX changes",
    "live inbound or outbound email probes",
    "domains retained on an external mail authority",
    "separately reviewed future domain migrations",
  ],
  stop_conditions: [
    "dirty or drifting source checkout",
    "missing fresh provider snapshot or recovery target",
    "placeholder bootstrap identifier in a downstream Worker config",
    "credential, profile, command schema, policy, source, config, or provider drift",
    "either relay activation switch is enabled",
    "Cloudflare Access ownership or schema remains unresolved",
  ],
};

const encoded = `${JSON.stringify(plan, null, 2)}\n`;
if (outputPath) {
  const absolute = resolve(outputPath);
  writeFileSync(absolute, encoded, { mode: 0o600, flag: "wx" });
  chmodSync(absolute, 0o600);
} else {
  process.stdout.write(encoded);
}

function step(id: string, capability: string, target: string, rollback: string) {
  const contract = bootstrapCommands.find(row => row.id === capability);
  const base = { id, capability, target, effect: "mutation", operation_id: null, plan_hash: null, rollback };
  if (!contract) return base;
  if (!/^[a-z0-9][a-z0-9_-]{0,62}$/.test(target)) throw new Error("invalid bootstrap resource name");
  const queue = capability === "queues create";
  const argv = [...capability.split(" "), queue ? "--queue-name" : "--name", target, "--dry-run"];
  const request = { ...base, preview_argv: ["cf", ...argv] };
  if (!previewBootstrap || !previewAccount) return request;
  const { value } = cfJson(bin, argv, undefined, previewAccount);
  const url = "https://api.cloudflare.com/client/v4" + contract.path.replace("{account_id}", previewAccount);
  const body: Record<string, string> = queue ? { queue_name: target } : { name: target };
  if (capability === "r2 buckets create") body.storageClass = "Standard";
  if (!cfRecord(value) || value.command !== `cf ${capability}` || value.method !== contract.method ||
      value.url !== url || value.query || value.bodyKind !== "json" || !cfRecord(value.body) ||
      Object.keys(value.body).length !== Object.keys(body).length ||
      !Object.entries(body).every(([k,v]) => value.body[k] === v)) throw new Error("cf bootstrap preview drift");
  return { ...request, preview_sha256: createHash("sha256").update(JSON.stringify(value)).digest("hex") };
}

function blockedStep(id: string, reason: string, target: string, rollback: string) {
  return { id, capability: null, target, effect: "mutation", operation_id: null, plan_hash: null, blocked_reason: reason, rollback };
}

function readStep(id: string, capability: string, target: string) {
  return { id, capability, target, effect: "read_only", operation_id: null, plan_hash: null, rollback: "not applicable" };
}

function arg(name: string): string | undefined {
  const index = process.argv.indexOf(name);
  return index >= 0 ? process.argv[index + 1] : undefined;
}

function json<T>(path: string): T {
  return JSON.parse(readFileSync(resolve(root, path), "utf8")) as T;
}

function assertDarkActivation(operatorDelivery: DesiredState["operator_delivery"] | undefined): void {
  if (operatorDelivery && "processing_mode" in operatorDelivery) {
    throw new Error(
      "dark deployment desired state must not combine the legacy operator_delivery.processing_mode field with split activation fields",
    );
  }
  if (
    operatorDelivery?.inbound_processing_mode !== "disabled" ||
    operatorDelivery.reply_processing_mode !== "disabled"
  ) {
    throw new Error(
      "dark deployment requires operator_delivery.inbound_processing_mode and operator_delivery.reply_processing_mode to both equal disabled",
    );
  }
}

function assertDarkWorkerConfigs(desired: DesiredState): void {
  if (desired.storage.d1_database === desired.storage.d1_preview_database) {
    throw new Error("storage.d1_preview_database must differ from storage.d1_database");
  }
  const expectedRoles = ["relay_outbound", "relay_router", "routing_health"];
  const observedRoles = Object.keys(desired.workers).sort();
  if (observedRoles.length !== expectedRoles.length ||
      expectedRoles.some((role, index) => observedRoles[index] !== role)) {
    throw new Error(`workers must contain exactly the canonical roles: ${expectedRoles.join(", ")}`);
  }
  const routerPath = assertWorkerConfigPath("relay_router", desired.workers.relay_router.config, "mail-router");
  const healthPath = assertWorkerConfigPath("routing_health", desired.workers.routing_health.config, "routing-health");
  assertWorkerConfigPath("relay_outbound", desired.workers.relay_outbound.config, "mail-outbound");

  const router = wranglerConfig(routerPath);
  assertExactTopLevelKeys(router, routerPath, [
    "name", "main", "compatibility_date", "workers_dev", "send_email", "build", "vars",
    "d1_databases", "r2_buckets", "queues", "triggers",
  ]);
  const routerTriggers = record(router.triggers, `${routerPath} [triggers]`);
  if (Object.keys(routerTriggers).length !== 1 || !Array.isArray(routerTriggers.crons) ||
      routerTriggers.crons.length !== 1 || routerTriggers.crons[0] !== "*/10 * * * *") {
    throw new Error(`${routerPath} must contain exactly the delivery recovery cron`);
  }
  requireWorkersDevOff(router, routerPath);
  requireExactEmailBinding(router, routerPath);
  assertConfigName(router, routerPath, desired.workers.relay_router.script_name);
  requireConfigValue(router, routerPath, "main", "generated/mail-workers/mail-router/index.js");
  const routerVars = record(router.vars, `${routerPath} [vars]`);
  if ("MAILDESK_RELAY_PROCESSING_MODE" in routerVars) {
    throw new Error(`${routerPath} must not combine the legacy relay processing switch with split activation switches`);
  }
  for (const [key, desiredValue] of [
    ["MAILDESK_INBOUND_RELAY_MODE", desired.operator_delivery.inbound_processing_mode],
    ["MAILDESK_REPLY_RELAY_MODE", desired.operator_delivery.reply_processing_mode],
  ] as const) {
    if (routerVars[key] !== "disabled" || routerVars[key] !== desiredValue) {
      throw new Error(`${routerPath} ${key} must exist, equal disabled, and match desired state`);
    }
  }
  requireConfigValue(routerVars, routerPath, "MAILDESK_REPLY_DOMAIN", desired.operator_delivery.reply_domain);
  assertStorageBindings(router, routerPath, desired);
  requireArrayValue(router, routerPath, "queues.producers", "queue", desired.storage.queue);
  requireExactArrayLength(router, routerPath, "queues.producers", 1);

  const outboundPath = desired.workers.relay_outbound.config;
  const outbound = wranglerConfig(outboundPath);
  assertExactTopLevelKeys(outbound, outboundPath, [
    "name", "main", "compatibility_date", "workers_dev", "upload_source_maps", "send_email",
    "build", "vars", "d1_databases", "r2_buckets", "queues",
  ]);
  requireWorkersDevOff(outbound, outboundPath);
  requireExactEmailBinding(outbound, outboundPath);
  assertConfigName(outbound, outboundPath, desired.workers.relay_outbound.script_name);
  requireConfigValue(outbound, outboundPath, "main", "generated/mail-workers/mail-outbound/index.js");
  assertStorageBindings(outbound, outboundPath, desired);
  requireArrayValue(outbound, outboundPath, "queues.consumers", "queue", desired.storage.queue);
  requireArrayValue(outbound, outboundPath, "queues.consumers", "dead_letter_queue", desired.storage.dead_letter_queue);
  requireExactArrayLength(outbound, outboundPath, "queues.consumers", 1);
  if (desired.sender?.mode !== undefined) {
    requireConfigValue(record(outbound.vars, `${outboundPath} [vars]`), outboundPath, "MAILDESK_OUTBOUND_MODE", desired.sender.mode);
  }

  const health = wranglerConfig(healthPath);
  assertExactTopLevelKeys(health, healthPath, [
    "name", "main", "compatibility_date", "workers_dev", "upload_source_maps", "build", "assets", "vars", "d1_databases",
  ]);
  requireWorkersDevOff(health, healthPath);
  assertConfigName(health, healthPath, desired.workers.routing_health.script_name);
  requireConfigValue(health, healthPath, "main", "build/_worker.js");
  const healthAssets = record(health.assets, `${healthPath} [assets]`);
  if (healthAssets.run_worker_first !== true) {
    throw new Error(`${healthPath} [assets] must set run_worker_first = true so Access runs before every asset response`);
  }
  requireArrayValue(health, healthPath, "d1_databases", "database_name", desired.storage.d1_database);
  requireExactArrayLength(health, healthPath, "d1_databases", 1);
  forbidPreviewD1Binding(health, healthPath);
  const healthVars = record(health.vars, `${healthPath} [vars]`);
  if (healthVars.MAILDESK_UI_AUTH_MODE !== "access" ||
      healthVars.MAILDESK_UI_ACCESS_SCOPE !== desired.access.routing_health.path_scope) {
    throw new Error(`${healthPath} must require Cloudflare Access for all_routes`);
  }
}

function assertAccessDesiredState(access: DesiredAccess | undefined): void {
  if (access === undefined) throw new Error("access is required");
  assertExactObjectKeys(access as unknown as Record<string, unknown>, "access", ["routing_health"]);
  const routingHealth = record(access.routing_health, "access.routing_health");
  assertExactObjectKeys(routingHealth, "access.routing_health", [
    "worker_role", "application_name", "hostname", "application_type", "path_scope", "policy",
  ]);
  if (routingHealth.worker_role !== "routing_health") {
    throw new Error("access.routing_health.worker_role must equal routing_health");
  }
  if (typeof routingHealth.application_name !== "string" || !validOwnedName(routingHealth.application_name)) {
    throw new Error("access.routing_health.application_name is required and must be a stable lowercase owned name");
  }
  if (typeof routingHealth.hostname !== "string" || !validHostname(routingHealth.hostname)) {
    throw new Error("access.routing_health.hostname is required and must be a valid domain");
  }
  if (routingHealth.application_type !== "self_hosted") {
    throw new Error("access.routing_health.application_type must equal self_hosted");
  }
  if (routingHealth.path_scope !== "all_routes") {
    throw new Error("access.routing_health.path_scope must equal all_routes");
  }
  const policy = record(routingHealth.policy, "access.routing_health.policy");
  assertExactObjectKeys(policy, "access.routing_health.policy", ["policy_name", "decision", "operator_group_id_env"]);
  if (typeof policy.policy_name !== "string" || !validOwnedName(policy.policy_name)) {
    throw new Error("access.routing_health.policy.policy_name is required and must be a stable lowercase owned name");
  }
  if (policy.decision !== "allow") throw new Error("access.routing_health.policy.decision must equal allow");
  if (typeof policy.operator_group_id_env !== "string" || !/^[A-Z][A-Z0-9_]*$/.test(policy.operator_group_id_env)) {
    throw new Error("access.routing_health.policy.operator_group_id_env must name an uppercase environment variable");
  }
}

function assertExactObjectKeys(value: Record<string, unknown>, path: string, allowed: string[]): void {
  const unexpected = Object.keys(value).filter((key) => !allowed.includes(key)).sort();
  if (unexpected.length > 0) throw new Error(`${path} contains unmodeled fields: ${unexpected.join(", ")}`);
}

function validHostname(value: string): boolean {
  return /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/.test(value);
}

function validOwnedName(value: string): boolean {
  return /^[a-z0-9][a-z0-9._-]{0,127}$/.test(value);
}

function assertExactTopLevelKeys(config: Record<string, unknown>, path: string, allowed: string[]): void {
  const unexpected = Object.keys(config).filter((key) => !allowed.includes(key)).sort();
  if (unexpected.length > 0) {
    throw new Error(`${path} contains unexpected top-level authority: ${unexpected.join(", ")}`);
  }
}

function requireExactEmailBinding(config: Record<string, unknown>, path: string): void {
  const bindings = config.send_email;
  if (!Array.isArray(bindings) || bindings.length !== 1 ||
      bindings[0] === null || typeof bindings[0] !== "object" || Array.isArray(bindings[0]) ||
      (bindings[0] as Record<string, unknown>).name !== "EMAIL" ||
      Object.keys(bindings[0] as Record<string, unknown>).length !== 1) {
    throw new Error(`${path} send_email must contain exactly the EMAIL binding`);
  }
}

function assertDesiredStatePath(path: string): string {
  const absolute = resolve(root, path);
  const repositoryPath = relative(root, absolute);
  if (!isRepositoryRelativePath(repositoryPath) || !repositoryPath.startsWith("config/") || !repositoryPath.endsWith(".json")) {
    throw new Error("desired state must be a repository-relative config/*.json path contained in the source checkout");
  }
  return repositoryPath;
}

function assertConfigName(config: Record<string, unknown>, path: string, expected: string): void {
  requireConfigValue(config, path, "name", expected);
}

function requireWorkersDevOff(config: Record<string, unknown>, path: string): void {
  if (config.workers_dev !== false) throw new Error(`${path} must set workers_dev = false`);
}

function assertStorageBindings(config: Record<string, unknown>, path: string, desired: DesiredState): void {
  requireArrayBindingValue(config, path, "d1_databases", "binding", "DB", "database_name", desired.storage.d1_database);
  requireArrayBindingValue(config, path, "r2_buckets", "binding", "POLICY_STORE", "bucket_name", desired.storage.r2_policy_bucket);
  requireArrayBindingValue(config, path, "r2_buckets", "binding", "RELAY_SPOOL", "bucket_name", desired.storage.r2_spool_bucket);
  requireExactArrayLength(config, path, "d1_databases", 1);
  requireExactArrayLength(config, path, "r2_buckets", 2);
  forbidPreviewD1Binding(config, path);
}

function forbidPreviewD1Binding(config: Record<string, unknown>, path: string): void {
  const bindings = config.d1_databases;
  if (Array.isArray(bindings) && bindings.some((binding) =>
    binding !== null && typeof binding === "object" && !Array.isArray(binding) &&
    "preview_database_id" in binding)) {
    throw new Error(`${path} must not bind preview_database_id in a production Worker config`);
  }
}

function requireExactArrayLength(
  config: Record<string, unknown>,
  path: string,
  section: string,
  expected: number,
): void {
  const value = section.split(".").reduce<unknown>((current, part) =>
    current !== null && typeof current === "object" && !Array.isArray(current)
      ? (current as Record<string, unknown>)[part]
      : undefined, config);
  if (!Array.isArray(value) || value.length !== expected) {
    throw new Error(`${path} ${section} must contain exactly ${expected} entries`);
  }
}

function requireArrayBindingValue(
  config: Record<string, unknown>,
  path: string,
  section: string,
  bindingKey: string,
  binding: string,
  valueKey: string,
  expected: string,
): void {
  const value = section.split(".").reduce<unknown>((current, part) =>
    current !== null && typeof current === "object" && !Array.isArray(current)
      ? (current as Record<string, unknown>)[part]
      : undefined, config);
  if (!Array.isArray(value) || !value.some((entry) =>
    entry !== null && typeof entry === "object" && !Array.isArray(entry) &&
    (entry as Record<string, unknown>)[bindingKey] === binding &&
    (entry as Record<string, unknown>)[valueKey] === expected)) {
    throw new Error(`${path} ${section} must bind ${binding} to desired ${valueKey} ${expected}`);
  }
}

function requireConfigValue(config: Record<string, unknown>, path: string, key: string, expected: string): void {
  if (config[key] !== expected) throw new Error(`${path} ${key} must equal desired value ${expected}`);
}

function requireArrayValue(
  config: Record<string, unknown>,
  path: string,
  section: string,
  key: string,
  expected: string,
): void {
  const value = section.split(".").reduce<unknown>((current, part) =>
    current !== null && typeof current === "object" && !Array.isArray(current)
      ? (current as Record<string, unknown>)[part]
      : undefined, config);
  if (!Array.isArray(value) || !value.some((entry) =>
    entry !== null && typeof entry === "object" && !Array.isArray(entry) &&
    (entry as Record<string, unknown>)[key] === expected)) {
    throw new Error(`${path} ${section}.${key} must include desired value ${expected}`);
  }
}

function assertWorkerConfigPath(role: string, path: string, directory: string): string {
  const pattern = new RegExp(`^wrangler\\.${directory}(?:\\.[a-z0-9-]+)?\\.toml$`);
  if (!isRepositoryRelativePath(path) || !pattern.test(path)) {
    throw new Error(`${role} config must be a repository-relative canonical wrangler.${directory}*.toml path`);
  }
  return path;
}

function wranglerConfig(path: string): Record<string, unknown> {
  try {
    return record(Bun.TOML.parse(readFileSync(resolve(root, path), "utf8")), path);
  } catch (error) {
    throw new Error(`${path} must be readable valid TOML: ${detail(error)}`);
  }
}

function record(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`${label} must be an object`);
  }
  return value as Record<string, unknown>;
}

function shaFile(path: string): string {
  return createHash("sha256").update(readFileSync(resolve(root, path))).digest("hex");
}

function detail(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

}

if (import.meta.main) await main();
