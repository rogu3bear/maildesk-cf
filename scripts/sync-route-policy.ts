import { projectPolicy, type RouterPolicy } from "../workers/shared/router";
import { createHash } from "node:crypto";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";

export type InboundProvider = "cloudflare_email_routing" | "google_workspace" | "external" | "excluded";
export type DecisionKind = "role_alias" | "personal_alias" | "catch_all" | "sink";

export interface RouteProjectionDesiredState {
  storage: { d1_database: string; d1_preview_database?: string };
  domains: Array<{
    name: string;
    inbound_mx_provider: InboundProvider;
    role_aliases: string[];
    personal_aliases: string[];
    catch_all?: boolean;
  }>;
}

export type RouteProjectionPolicy = RouterPolicy;

export interface ProjectedRoute {
  domain: string;
  localPart: string;
  decisionKind: DecisionKind;
  storageKind: "role" | "personal";
  desiredProvider: InboundProvider;
  operators: string[];
  replyIdentity: string;
  operatorReplyIdentities?: Record<string, string>;
  deliveryOnly?: boolean;
  initialStatus: "local_policy_valid" | "declared" | "intentionally_excluded";
}

export function projectRoutes(
  policy: RouteProjectionPolicy,
  desired: RouteProjectionDesiredState,
): ProjectedRoute[] {
  if (!policy.domains || Object.keys(policy.domains).length === 0) fail("policy must contain domains");
  if (!Array.isArray(desired.domains) || desired.domains.length === 0) fail("desired state must contain domains");
  const desiredByDomain = new Map(desired.domains.map((domain) => [normalizeDomain(domain.name), domain]));
  const routes: ProjectedRoute[] = [];

  for (const [rawDomain, domainPolicy] of Object.entries(policy.domains)) {
    const domain = normalizeDomain(rawDomain);
    const desiredDomain = desiredByDomain.get(domain);
    if (!desiredDomain) fail(`policy domain is missing from desired state: ${domain}`);
    const desiredRoles = new Set(desiredDomain.role_aliases.map(normalizeLocalPart));
    const desiredPersonal = new Set(desiredDomain.personal_aliases.map(normalizeLocalPart));
    const policyRoles = new Set(Object.keys(domainPolicy.role_aliases).map(normalizeLocalPart));
    const policyPersonal = new Set(Object.keys(domainPolicy.personal_aliases).map(normalizeLocalPart));
    requireSameSet(desiredRoles, policyRoles, `${domain} role aliases`);
    requireSameSet(desiredPersonal, policyPersonal, `${domain} personal aliases`);
    if (Boolean(desiredDomain.catch_all) !== Boolean(domainPolicy.catch_all)) {
      fail(`${domain} catch_all must match between desired state and private policy`);
    }

  }
  const projection = projectPolicy(policy);
  if (!projection.ok) fail(`Rust policy projection rejected: ${projection.error.kind}`);
  for (const route of projection.value.routes) {
    const desiredDomain = desiredByDomain.get(route.domain);
    if (!desiredDomain) fail(`policy domain is missing from desired state: ${route.domain}`);
    const projected = projectedRoute(
      route.domain, route.localPart, route.routeKind,
      route.routeKind === "personal_alias" ? "personal" : "role",
      desiredDomain.inbound_mx_provider, route.operators, route.defaultReplyIdentity,
    );
    if (route.deliveryOnly) projected.deliveryOnly = true;
    if (route.operatorReplyIdentities) {
      projected.operatorReplyIdentities = Object.fromEntries(Object.entries(route.operatorReplyIdentities)
        .map(([operator, binding]) => [operator, binding.publicAddress]));
    }
    routes.push(projected);
  }

  for (const desiredDomain of desired.domains) {
    const domain = normalizeDomain(desiredDomain.name);
    if (policy.domains[domain]) continue;
    const aliasCount = desiredDomain.role_aliases.length + desiredDomain.personal_aliases.length + Number(Boolean(desiredDomain.catch_all));
    if (aliasCount > 0 && desiredDomain.inbound_mx_provider !== "excluded") {
      fail(`desired-state routes are missing from private policy: ${domain}`);
    }
  }
  return routes.sort((a, b) => `${a.domain}\0${a.localPart}`.localeCompare(`${b.domain}\0${b.localPart}`));
}

function projectedRoute(
  domain: string,
  localPart: string,
  decisionKind: DecisionKind,
  storageKind: "role" | "personal",
  provider: InboundProvider,
  rawOperators: string[],
  rawReplyIdentity: string,
): ProjectedRoute {
  const operators = rawOperators;
  const replyIdentity = rawReplyIdentity;
  if (decisionKind !== "sink" && operators.length === 0) fail(`${localPart}@${domain} has no operator destination`);
  const initialStatus = decisionKind === "sink" || provider === "excluded"
    ? "intentionally_excluded"
    : provider === "cloudflare_email_routing"
      ? "local_policy_valid"
      : "declared";
  return { domain, localPart, decisionKind, storageKind, desiredProvider: provider, operators, replyIdentity, initialStatus };
}

export function projectionSql(
  routes: ProjectedRoute[],
  policySha256: string,
  policyR2Key: string,
  desiredStateSha256: string,
): { sql: string; projectionSha256: string } {
  const domainCount = new Set(routes.map((route) => route.domain)).size;
  const personalIdentities = new Set(routes.filter((route) => route.storageKind === "personal").map((route) => route.replyIdentity));
  const statements: string[] = [
    `INSERT INTO policy_revisions (policy_sha256, r2_object_key, expected_domain_count, expected_route_count) VALUES (${sql(policySha256)}, ${sql(policyR2Key)}, ${domainCount}, ${routes.length}) ON CONFLICT(policy_sha256) DO UPDATE SET r2_object_key = excluded.r2_object_key, expected_domain_count = excluded.expected_domain_count, expected_route_count = excluded.expected_route_count;`,
    "UPDATE alias_routes SET enabled = 0;",
  ];
  for (const route of routes) {
    const domainId = stableId("domain", route.domain);
    const identityId = stableId("identity", route.replyIdentity);
    const identityKind = personalIdentities.has(route.replyIdentity) ? "personal" : "role";
    const routeId = stableId("route", route.domain, route.localPart);
    const proofAuthorityChanged = "route_health.policy_sha256 IS NOT excluded.policy_sha256 OR route_health.desired_provider <> excluded.desired_provider OR excluded.inbound_status = 'intentionally_excluded'";
    const routeStatements = [
      `INSERT OR IGNORE INTO domains (id, domain) VALUES (${sql(domainId)}, ${sql(route.domain)});`,
      `INSERT INTO identities (id, domain_id, address, kind) VALUES (${sql(identityId)}, ${sql(domainId)}, ${sql(route.replyIdentity)}, ${sql(identityKind)}) ON CONFLICT(id) DO UPDATE SET address = excluded.address, kind = excluded.kind;`,
      `INSERT INTO alias_routes (id, domain_id, local_part, kind, default_reply_identity_id, decision_kind, enabled, policy_sha256) VALUES (${sql(routeId)}, ${sql(domainId)}, ${sql(route.localPart)}, ${sql(route.storageKind)}, ${sql(identityId)}, ${sql(route.decisionKind)}, 1, ${sql(policySha256)}) ON CONFLICT(id) DO UPDATE SET kind = excluded.kind, default_reply_identity_id = excluded.default_reply_identity_id, decision_kind = excluded.decision_kind, enabled = 1, policy_sha256 = excluded.policy_sha256;`,
      `DELETE FROM alias_route_operators WHERE route_id = ${sql(routeId)};`,
    ];
    for (const operator of route.operators) {
      const operatorId = stableId("operator", operator);
      routeStatements.push(
        `INSERT INTO operators (id, email) VALUES (${sql(operatorId)}, ${sql(operator)}) ON CONFLICT(id) DO UPDATE SET email = excluded.email;`,
        `INSERT OR IGNORE INTO alias_route_operators (route_id, operator_id) VALUES (${sql(routeId)}, ${sql(operatorId)});`,
      );
    }
    routeStatements.push(
      `INSERT INTO route_health (route_id, route_address, decision_kind, desired_provider, operator_count, reply_identity, inbound_status, reply_status, policy_sha256, updated_at) VALUES (${sql(routeId)}, ${sql(`${route.localPart}@${route.domain}`)}, ${sql(route.decisionKind)}, ${sql(route.desiredProvider)}, ${route.operators.length}, ${sql(route.replyIdentity)}, ${sql(route.initialStatus)}, ${sql(route.initialStatus)}, ${sql(policySha256)}, CURRENT_TIMESTAMP) ON CONFLICT(route_id) DO UPDATE SET route_address = excluded.route_address, decision_kind = excluded.decision_kind, desired_provider = excluded.desired_provider, operator_count = excluded.operator_count, reply_identity = excluded.reply_identity, inbound_status = CASE WHEN ${proofAuthorityChanged} THEN excluded.inbound_status ELSE route_health.inbound_status END, reply_status = CASE WHEN ${proofAuthorityChanged} THEN excluded.reply_status ELSE route_health.reply_status END, last_inbound_at = CASE WHEN ${proofAuthorityChanged} THEN NULL ELSE route_health.last_inbound_at END, last_reply_at = CASE WHEN ${proofAuthorityChanged} THEN NULL ELSE route_health.last_reply_at END, last_inbound_provider_accepted_at = CASE WHEN ${proofAuthorityChanged} THEN NULL ELSE route_health.last_inbound_provider_accepted_at END, last_inbound_provider_message_ids_json = CASE WHEN ${proofAuthorityChanged} THEN '[]' ELSE route_health.last_inbound_provider_message_ids_json END, last_inbox_verified_at = CASE WHEN ${proofAuthorityChanged} THEN NULL ELSE route_health.last_inbox_verified_at END, last_reply_provider_accepted_at = CASE WHEN ${proofAuthorityChanged} THEN NULL ELSE route_health.last_reply_provider_accepted_at END, last_reply_provider_message_id = CASE WHEN ${proofAuthorityChanged} THEN NULL ELSE route_health.last_reply_provider_message_id END, last_reply_verified_at = CASE WHEN ${proofAuthorityChanged} THEN NULL ELSE route_health.last_reply_verified_at END, last_error_code = CASE WHEN ${proofAuthorityChanged} THEN NULL ELSE route_health.last_error_code END, policy_sha256 = excluded.policy_sha256, updated_at = CURRENT_TIMESTAMP;`,
    );
    statements.push(...routeStatements);
  }
  // Personal aliases and memberships must all exist before cross-route reply
  // bindings are inserted. Ordering aliases alphabetically cannot provide that.
  for (const route of routes) {
    if (route.operatorReplyIdentities && JSON.stringify(Object.keys(route.operatorReplyIdentities).sort()) !== JSON.stringify([...route.operators].sort())) {
      fail("operator reply identity membership differs from Rust projection");
    }
    const routeId = stableId("route", route.domain, route.localPart);
    for (const operator of route.deliveryOnly ? [] : route.operators) {
      const identity = route.operatorReplyIdentities?.[operator] ?? route.replyIdentity;
      statements.push(`INSERT INTO alias_route_reply_identities (route_id, operator_id, public_identity_id, policy_sha256, reply_mode) VALUES (${sql(routeId)}, ${sql(stableId("operator", operator))}, ${sql(stableId("identity", identity))}, ${sql(policySha256)}, ${sql(route.operatorReplyIdentities ? "personal_first" : "role_first")});`);
    }
  }
  const projectionSha256 = sha256(d1ImportSql(statements));
  statements.push(
    `UPDATE policy_revisions SET superseded_at = CURRENT_TIMESTAMP WHERE activated_at IS NOT NULL AND policy_sha256 <> ${sql(policySha256)} AND superseded_at IS NULL;`,
    `UPDATE policy_revisions SET activated_at = COALESCE(activated_at, CURRENT_TIMESTAMP), superseded_at = NULL WHERE policy_sha256 = ${sql(policySha256)};`,
    `INSERT INTO runtime_state (singleton, active_policy_sha256, active_policy_r2_key, activated_at) VALUES (1, ${sql(policySha256)}, ${sql(policyR2Key)}, CURRENT_TIMESTAMP) ON CONFLICT(singleton) DO UPDATE SET active_policy_sha256 = excluded.active_policy_sha256, active_policy_r2_key = excluded.active_policy_r2_key, activated_at = excluded.activated_at;`,
    `INSERT INTO policy_projection_state (key, value, updated_at) VALUES ('active_policy_sha256', ${sql(policySha256)}, CURRENT_TIMESTAMP), ('active_desired_state_sha256', ${sql(desiredStateSha256)}, CURRENT_TIMESTAMP), ('active_projection_sha256', ${sql(projectionSha256)}, CURRENT_TIMESTAMP) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at;`,
  );
  return { sql: d1ImportSql(statements), projectionSha256 };
}

function d1ImportSql(statements: string[]): string {
  // Wrangler's D1 file-import path supplies the transaction boundary. Explicit
  // BEGIN/COMMIT statements would nest that transaction and remote D1 rejects them.
  return ["PRAGMA foreign_keys = ON;", ...statements, ""].join("\n");
}

function executeLocalProjection(sqlText: string, database: string, config: string) {
  if (!/^[a-zA-Z0-9._-]+$/.test(database)) fail("D1 database name is invalid");
  if (!/^[a-zA-Z0-9._/-]+$/.test(config) || config.includes("..")) fail("Wrangler config path is invalid");
  const directory = mkdtempSync(join(tmpdir(), "maildesk-policy-sync-"));
  try {
    const file = join(directory, "projection.sql");
    writeFileSync(file, sqlText, { encoding: "utf8", mode: 0o600 });
    const result = spawnSync(
      "bunx",
      ["wrangler", "d1", "execute", database, "--local", "--config", config, "--file", file],
      { cwd: resolve(import.meta.dir, ".."), encoding: "utf8", env: process.env },
    );
    if (result.status !== 0) {
      fail(`local D1 policy sync failed: ${boundedError(result.stderr || result.stdout)}`);
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

function requireSameSet(left: Set<string>, right: Set<string>, label: string) {
  const missing = [...left].filter((value) => !right.has(value));
  const extra = [...right].filter((value) => !left.has(value));
  if (missing.length > 0 || extra.length > 0) fail(`${label} differ between desired state and private policy`);
}

function normalizeDomain(value: string): string {
  const domain = value.trim().toLowerCase();
  if (!validDomain(domain)) fail("domain is invalid");
  return domain;
}

function validDomain(domain: string): boolean {
  return /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/.test(domain);
}

function normalizeLocalPart(value: string): string {
  const localPart = value.trim().toLowerCase();
  if (localPart !== "*" && !/^[a-z0-9][a-z0-9._+-]*$/.test(localPart)) fail("alias local part is invalid");
  return localPart;
}

function stableId(prefix: string, ...parts: string[]): string {
  return [prefix, ...parts.map((value) => encodeURIComponent(value.trim().toLowerCase()))].join(":");
}

export function routeReference(route: Pick<ProjectedRoute, "domain" | "localPart">): string {
  return stableId("route", route.domain, route.localPart);
}

function sql(value: string): string {
  return `'${value.replaceAll("'", "''")}'`;
}

function readFile(path: string, label: string): Buffer {
  try {
    return readFileSync(path);
  } catch {
    fail(`${label} is missing`);
  }
}

function parseJson<T>(bytes: Buffer, label: string): T {
  try {
    return JSON.parse(bytes.toString("utf8")) as T;
  } catch {
    fail(`${label} is invalid JSON`);
  }
}

function sha256(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

function defaultPath(root: string, local: string, example: string): string {
  try {
    readFileSync(resolve(root, local));
    return local;
  } catch {
    return example;
  }
}

function argValue(args: string[], name: string): string | undefined {
  const index = args.indexOf(name);
  return index >= 0 ? args[index + 1] : undefined;
}

function boundedError(value: string): string {
  return value.replace(/[\r\n]+/g, " ").trim().slice(0, 500) || "unknown error";
}

function fail(message: string): never {
  throw new Error(message);
}

function main(): void {
  const root = resolve(import.meta.dir, "..");
  const args = process.argv.slice(2);
  try {
    const policyPath = resolve(
      root,
      argValue(args, "--policy") ??
        defaultPath(root, "config/policy.local.json", "config/policy.example.json"),
    );
    const desiredStatePath = resolve(
      root,
      argValue(args, "--desired-state") ??
        defaultPath(root, "config/desired-state.local.json", "config/desired-state.example.json"),
    );
    const executeLocal = args.includes("--local");
    if (args.includes("--remote")) {
      fail("remote policy sync is a protected action; use a reviewed Cloudflare CLI operation");
    }

    const policyBytes = readFile(policyPath, "policy");
    const desiredStateBytes = readFile(desiredStatePath, "desired state");
    const policy = parseJson<RouteProjectionPolicy>(policyBytes, "policy");
    const desired = parseJson<RouteProjectionDesiredState>(desiredStateBytes, "desired state");
    const routes = projectRoutes(policy, desired);
    const policySha256 = sha256(policyBytes);
    const desiredStateSha256 = sha256(desiredStateBytes);
    const policyR2Key = `config/policy/${policySha256}.json`;
    const { sql: projection, projectionSha256 } = projectionSql(
      routes,
      policySha256,
      policyR2Key,
      desiredStateSha256,
    );

    const outputPath = argValue(args, "--out");
    if (outputPath) {
      writeFileSync(resolve(outputPath), projection, { encoding: "utf8", mode: 0o600 });
      chmodSync(resolve(outputPath), 0o600);
    }
    if (executeLocal) {
      executeLocalProjection(
        projection,
        argValue(args, "--database") ?? desired.storage.d1_database,
        argValue(args, "--config") ?? "wrangler.mail-router.toml",
      );
    }

    console.log(JSON.stringify({
      ok: true,
      mode: executeLocal ? "local" : "dry_run",
      domains: new Set(routes.map((route) => route.domain)).size,
      routes: routes.length,
      role_routes: routes.filter((route) => route.decisionKind === "role_alias").length,
      personal_routes: routes.filter((route) => route.decisionKind === "personal_alias").length,
      catch_all_routes: routes.filter((route) => route.decisionKind === "catch_all").length,
      sink_routes: routes.filter((route) => route.decisionKind === "sink").length,
      policy_sha256: policySha256,
      desired_state_sha256: desiredStateSha256,
      policy_r2_key: policyR2Key,
      projection_sha256: projectionSha256,
      projection_bytes: Buffer.byteLength(projection, "utf8"),
    }, null, 2));
  } catch (error) {
    console.error(`fail: ${error instanceof Error ? error.message : "unknown error"}`);
    process.exit(1);
  }
}

if (import.meta.main) main();
