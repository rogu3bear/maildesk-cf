import { isDeepStrictEqual } from "node:util";
import { buildWorkerUploadManifest } from "./worker-upload-manifest";
import { WORKER_MODULE_DIGEST_CAPABILITY, qualifyCfModules, type WorkerModuleProof } from "./worker-module-proof";
import { decodeCfQuery, POLICY_INVENTORY_SQL } from "./cf-d1-evidence";
import { checkedAccount, cfExecutable, cfProfile as selectedProfile, cfJson, listPages, cfError, providerId, type CfContext } from "./cf-profile-contract";
import { readRoutingRules, projectedRuleRoutesToWorker, type EmailRoutingRule } from "./cf-email-routing";
import { maildeskReadContracts } from "./cf-schema";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, relative, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { senderModeOrDefault } from "./sender-mode";
import { roleInboundTarget, type RoleProofAlias } from "./mail-proof-target";
import { collectGitCandidate } from "./git-candidate";
import { CanonicalDesiredTopology, requireCanonicalDesiredTopology } from "./desired-topology";
import {
  activeWorkerVersionId,
  deploymentArtifactSha256,
  projectWorkerRuntimeProvenance,
  type WorkerRuntimeProvenance,
} from "./worker-runtime-provenance";
import {
  type CfAcceptanceProfile,
  type CfCoverageBlocker,
  type CfReadbackCoverage,
  type CfReadbackMode,
  type DarkAcceptanceSurface,
  DARK_ACCEPTANCE_CAPABILITY_IDS,
  DARK_ACCEPTANCE_SURFACES,
  coverageDomainSha256,
} from "./live-evidence-coverage";

interface DesiredState extends CanonicalDesiredTopology {
  access?: { routing_health: {
    application_name: string; hostname: string; application_type: string; path_scope: string;
    policy: { policy_name: string; decision: string; operator_group_id_env: string };
  } };
  operator_delivery?: { spool_retention_days?: number };
  project?: { account_id?: string; account_id_env?: string };
  domains: Array<{
    name: string;
    inbound_mx_provider?: string;
    role_aliases?: string[];
    personal_aliases?: string[];
    catch_all?: boolean;
  }>;
  sender?: {
    mode?: string;
    candidate_domains?: string[];
  };
}

interface Evidence {
  generated_at: string;
  zones?: string[];
  email_routing?: Record<string, { role_aliases: string[]; personal_aliases: string[] }>;
  dns_mx?: Record<string, string[]>;
  active_policy?: ActivePolicyEvidence;
  readyz?: ReadyzEvidence;
  d1?: {
    tables?: string[];
    audit_event_counts?: Record<string, number>;
  };
  sender_domains?: Record<string, string>;
  inbound_proofs?: Record<string, InboundProof>;
  google_workspace_groups?: Record<string, GoogleWorkspaceGroupObservation>;
  outbound_proofs?: Record<string, OutboundProof>;
  cf_maildesk?: CfMaildeskEvidence;
  cf_readback?: CfReadbackEvidence;
}

interface ReadyzEvidence {
  ok: boolean;
  checks: Array<{ name: string; ok: boolean; detail?: string }>;
}

interface ActivePolicyEvidence {
  active_policy_sha256: string;
  active_policy_r2_key: string;
  revision_r2_key: string;
  object_key: string;
  object_sha256: string;
  expected_domain_count: number;
  expected_route_count: number;
  projected_domain_count: number;
  projected_route_count: number;
  active_desired_state_sha256: string;
  active_projection_sha256: string;
  projection_policy_sha256: string;
}

type Status = "ok" | "drift" | "missing" | "not_checked" | "not_applicable";

interface CfMaildeskEvidence {
  dark_inventory?: {
    application: "matched" | "drift";
    policy_attachment: "matched" | "drift" | "not_checked";
    spool_lifecycle: "matched" | "drift";
  };
  edge_ready?: boolean;
  mail_ready?: boolean;
  domains?: Record<string, CfMaildeskDomainEvidence>;
  workers?: Record<string, Status>;
  worker_deployments?: Record<string, WorkerRuntimeProvenance>;
  worker_module_proofs?: Record<string, WorkerModuleProof>;
  storage?: Record<string, Status>;
  policy_object_digest?: "unavailable_metadata_only";
  sender_domains?: Record<string, Status>;
}

interface CfMaildeskDomainEvidence {
  email_routing?: Status;
  catch_all?: Status;
  aliases?: Record<string, Status>;
  dns_authentication?: Record<string, Status>;
}

interface CfReadbackEvidence {
  required: boolean;
  attempted: boolean;
  transaction_complete: boolean;
  coverage: CfReadbackCoverage;
  complete: boolean;
  profile_id?: string;
  account_id?: string;
  receipts: CfReadReceipt[];
}

interface ReadScopeManifestV1 {
  schema_version: 1;
  mode: "canary";
  profile: CfAcceptanceProfile;
  domains: string[];
}

interface ReadScope {
  mode: CfReadbackMode;
  profile: CfAcceptanceProfile;
  selected_domains: string[];
  manifest_sha256?: string;
}

interface CfReadReceipt {
  capability_id: string;
  ok: boolean;
  performed: boolean;
  verification_state: string;
  evidence_hashes: string[];
  error_code?: string;
  pagination?: {
    kind: "page" | "cursor" | "page_probe";
    page?: number;
    per_page?: number;
    total_pages?: number;
    total_count?: number;
    cursor_present?: boolean;
    item_count?: number;
    terminal?: boolean;
  };
}

type PaginationContract =
  | { kind: "page"; per_page: number }
  | { kind: "cursor" }
  | null;

interface CfCallResult {
  ok: boolean;
  result?: unknown;
  receipt: CfReadReceipt;
}

interface ExpectedWorkerBinding {
  name: string;
  type: "d1" | "r2_bucket" | "queue" | "send_email" | "assets";
  resource?: string;
}

interface ExpectedQueueConsumer {
  script_name: string;
  queue_name: string;
  dead_letter_queue: string;
  batch_size: number;
  max_concurrency: number;
  max_retries: number;
}

interface InboundProof {
  status: "ok";
  envelope_to: string;
  route_kind?: "role_alias" | "personal_alias" | "catch_all" | "sink";
  operator_count?: number;
  policy_sha256?: string;
  provider_message_ids?: string[];
  provider_accepted_at?: string;
  inbox_verified_at?: string;
  forward_errors?: Array<{ recipient?: string; error?: string }>;
  default_reply_identity?: string;
  raw_r2_key?: string;
  provider?: string;
  operator_set_sha256?: string;
  external_receipt_path?: string;
  external_receipt_sha256?: string;
  audit_event_at?: string;
}

interface GoogleWorkspaceGroupObservation {
  evidence_kind: "google_workspace_group_configuration";
  envelope_to: string;
  operator_count: number;
  operator_set_sha256: string;
  observed_at?: string;
  external_receipt_path?: string;
  external_receipt_sha256: string;
}

interface OutboundProof {
  status: "delivered";
  from_identity: string;
  provider?: string;
  provider_message_id?: string;
  audit_event_at?: string;
}

async function main(): Promise<void> {
const root = resolve(import.meta.dir, "..");
const args = process.argv.slice(2);
const desiredStatePath = resolve(root, argValue("--desired-state") ?? defaultDesiredStatePath());
const policyPath = resolve(root, argValue("--policy") ?? defaultPolicyPath());
const outputPath = resolve(root, argValue("--out") ?? "var/maildesk-live-evidence.json");
const cfBin = cfExecutable(argValue("--cf"));
const readyzUrl = process.env.MAILDESK_READYZ_URL ?? argValue("--readyz-url");
const googleAdminBin = process.env.GOOGLE_ADMIN_BIN ?? argValue("--google-admin");
const desiredStateText = readFileSync(desiredStatePath, "utf8");
const desiredState = JSON.parse(desiredStateText) as DesiredState;
requireCanonicalDesiredTopology(desiredState);
const desiredStateSha256 = sha256(desiredStateText);
const readScope = loadReadScope();
const senderMode = senderModeOrDefault(desiredState.sender?.mode);
const useResend = senderMode === "resend" && !args.includes("--no-resend");
if (useResend && readScope.mode === "canary") {
  throw new Error("Resend domain listing is account-global and cannot run under a domain-bounded canary scope");
}
const routerService = desiredState.workers.relay_router.script_name;
const cfProfile = selectedProfile(argValue("--profile"));
const evidence: Evidence = {
  generated_at: new Date().toISOString(),
};

const cfResult = await collectGovernedCfEvidence(cfProfile);
evidence.cf_readback = cfResult.readback;
if (cfResult.evidence) {
  evidence.active_policy = cfResult.evidence.active_policy;
  evidence.d1 = cfResult.evidence.d1;
  evidence.cf_maildesk = cfResult.evidence.cf_maildesk;
  evidence.zones = cfResult.evidence.zones;
  evidence.email_routing = cfResult.evidence.email_routing;
  evidence.dns_mx = cfResult.evidence.dns_mx;
}
if (cfResult.readback.required && !cfResult.readback.transaction_complete) {
  writeEvidenceAndExit(1);
}

if (readyzUrl) {
  const readyz = fetchJson(["-fsS", readyzUrl]);
  if (readyz.ok && validReadyzEvidence(readyz.value)) evidence.readyz = readyz.value;
}

if (useResend) {
  const senderDomains = collectResendDomains();
  if (Object.keys(senderDomains).length > 0) {
    evidence.sender_domains = senderDomains;
  }
}

if (googleAdminBin) {
  const groups = collectGoogleWorkspaceGroups(googleAdminBin);
  if (Object.keys(groups).length > 0) evidence.google_workspace_groups = groups;
}

writeEvidenceAndExit(0);

function writeEvidenceAndExit(status: number): never {
  mkdirSync(dirname(outputPath), { recursive: true });
  writeFileSync(outputPath, `${JSON.stringify(evidence, null, 2)}\n`, { mode: 0o600 });
  chmodSync(outputPath, 0o600);
  console.log(`wrote ${relativePath(outputPath)}`);
  process.exit(status);
}

function defaultPolicyPath(): string {
  return existsSync(resolve(root, "config/policy.local.json"))
    ? "config/policy.local.json"
    : "config/policy.example.json";
}

function defaultDesiredStatePath(): string {
  return existsSync(resolve(root, "config/desired-state.local.json"))
    ? "config/desired-state.local.json"
    : "config/desired-state.example.json";
}

function argValue(name: string): string | undefined {
  const index = args.indexOf(name);
  if (index === -1) return undefined;
  return args[index + 1];
}

function loadReadScope(): ReadScope {
  const manifestFlagPresent = args.includes("--scope-manifest");
  const manifestArgument = argValue("--scope-manifest");
  if (manifestFlagPresent && (!manifestArgument || manifestArgument.startsWith("--"))) {
    throw new Error("--scope-manifest requires a repository-local JSON file");
  }

  if (manifestArgument) {
    if (args.includes("--acceptance-profile")) {
      throw new Error("--acceptance-profile cannot override a scope manifest");
    }
    const path = guardedRepoLocalFile(manifestArgument, "scope manifest");
    const raw = readFileSync(path, "utf8");
    const parsed = parseJson<Partial<ReadScopeManifestV1>>(raw);
    if (
      parsed?.schema_version !== 1 ||
      parsed.mode !== "canary" ||
      !validAcceptanceProfile(parsed.profile) ||
      !Array.isArray(parsed.domains) ||
      parsed.domains.length === 0 ||
      !parsed.domains.every((domain) => typeof domain === "string" && domain === normalizeName(domain))
    ) {
      throw new Error("scope manifest must be schema v1 canary JSON with a typed profile and normalized domains");
    }
    const selectedDomains = unique(parsed.domains).sort();
    if (selectedDomains.length !== parsed.domains.length) {
      throw new Error("scope manifest domains must be unique");
    }
    const desiredDomains = new Set(desiredState.domains.map((domain) => domain.name));
    const unknown = selectedDomains.find((domain) => !desiredDomains.has(domain));
    if (unknown) throw new Error("scope manifest contains a domain outside the selected desired state");
    if (selectedDomains.length >= desiredState.domains.length) {
      throw new Error("canary scope must select fewer domains than the full desired state");
    }
    return {
      mode: "canary",
      profile: parsed.profile,
      selected_domains: selectedDomains,
      manifest_sha256: sha256(raw),
    };
  }

  const profileFlagPresent = args.includes("--acceptance-profile");
  const profileArgument = argValue("--acceptance-profile");
  if (profileFlagPresent && (!profileArgument || profileArgument.startsWith("--"))) {
    throw new Error("--acceptance-profile requires inventory_v1 or dark_acceptance_v1");
  }
  const profile = profileArgument ?? "inventory_v1";
  if (!validAcceptanceProfile(profile)) {
    throw new Error("--acceptance-profile must be inventory_v1 or dark_acceptance_v1");
  }
  return {
    mode: "full_desired_state",
    profile,
    selected_domains: desiredState.domains.map((domain) => domain.name).sort(),
  };
}

function guardedRepoLocalFile(argument: string, label: string): string {
  const path = resolve(root, argument);
  const repoRelativePath = relative(root, path);
  const insideRepository = Boolean(repoRelativePath) &&
    !repoRelativePath.startsWith("..") &&
    !isAbsolute(repoRelativePath);
  const alongsideDesiredState = dirname(path) === dirname(desiredStatePath);
  if (!insideRepository && !alongsideDesiredState) {
    throw new Error(`${label} must be inside the repository or beside the selected desired state`);
  }
  let stat;
  try {
    stat = lstatSync(path);
  } catch {
    throw new Error(`${label} does not exist`);
  }
  if (!stat.isFile() || stat.isSymbolicLink()) {
    throw new Error(`${label} must be a regular file, not a symlink`);
  }
  return path;
}

function validAcceptanceProfile(value: unknown): value is CfAcceptanceProfile {
  return value === "inventory_v1" || value === "dark_acceptance_v1";
}

async function collectGovernedCfEvidence(profileId: string | undefined): Promise<{
  readback: CfReadbackEvidence;
  evidence?: Pick<Evidence, "zones" | "email_routing" | "dns_mx" | "cf_maildesk" | "active_policy" | "d1">;
}> {
  if (!profileId) {
    return {
      readback: buildCfReadback(true, false, false, undefined, undefined, [failureReceipt("explicit-profile", false, "MAILDESK_CF_PROFILE_REQUIRED")], []),
    };
  }
  if (desiredState.domains.length > 100) {
    const receipts = [failureReceipt("desired-state-domain-limit", false, "DOMAIN_LIMIT_EXCEEDED")];
    return {
      readback: buildCfReadback(true, false, false, profileId, undefined, receipts, []),
    };
  }

  const profileResult = cfProfileAccount(profileId);
  const receipts: CfReadReceipt[] = [profileResult.receipt];
  if (!profileResult.ok || !profileResult.account_id) {
    return {
      readback: buildCfReadback(true, true, false, profileId, undefined, receipts, []),
    };
  }
  const accountId = profileResult.account_id;

  const localUploads: Record<string, Awaited<ReturnType<typeof buildWorkerUploadManifest>>> = {};
  if (args.includes("--verify-worker-modules")) {
    try {
      for (const [role, worker] of Object.entries(desiredState.workers)) {
        localUploads[role] = await buildWorkerUploadManifest(root, worker.config);
      }
    } catch {
      return { readback: buildCfReadback(true, false, false, profileId, accountId,
        [...receipts, failureReceipt("worker-upload-dry-run", false, "LOCAL_WORKER_UPLOAD_UNAVAILABLE")], []) };
    }
  }

  const zones: string[] = [];
  const emailRouting: NonNullable<Evidence["email_routing"]> = {};
  const dnsMx: NonNullable<Evidence["dns_mx"]> = {};
  const domains: Record<string, CfMaildeskDomainEvidence> = {};
  const senderDomains: Record<string, Status> = {};

  const selectedDomainNames = new Set(readScope.selected_domains);
  for (const desiredDomain of desiredState.domains
    .filter((domain) => selectedDomainNames.has(domain.name))
    .sort((left, right) => left.name.localeCompare(right.name))) {
    const zoneCall = cfCall(
      "zones list",
      profileId,
      accountId,
      [],
      [["name", desiredDomain.name], ["account.id", accountId], ["page", "1"], ["per_page", "5"]],
      { kind: "page", per_page: 5 },
    );
    receipts.push(zoneCall.receipt);
    if (!zoneCall.ok) return incompleteReadback(profileId, accountId, receipts);
    const zoneRecords = decodePageRecords(zoneCall, validZoneRecord);
    if (!zoneRecords) return malformedReadback(profileId, accountId, receipts, zoneCall.receipt);
    const zone = zoneRecords.length === 1 && zoneRecords.find((entry) =>
      isRecord(entry.account) && entry.account.id === accountId &&
      normalizeName(stringField(entry, ["name"])) === desiredDomain.name &&
      stringField(entry, ["status"]) === "active"
    );
    const zoneId = zone && stringField(zone, ["id"]);
    if (!providerId(zoneId)) {
      receipts.push(failureReceipt("zones list:expected-zone", true, "EXPECTED_ZONE_MISSING"));
      return incompleteReadback(profileId, accountId, receipts);
    }
    zones.push(desiredDomain.name);

    const expectedAliases = [
      ...(desiredDomain.role_aliases ?? []),
      ...(desiredDomain.personal_aliases ?? []),
    ];
    let aliases: string[] = [];
    if (desiredDomain.inbound_mx_provider === "cloudflare_email_routing") {
      const routingProjection = collectEmailRoutingRules(
        "email-routing rules list-account",
        profileId,
        accountId,
        [["zone_id", zoneId]],
      );
      receipts.push(...routingProjection.receipts);
      if (!routingProjection.ok || !routingProjection.records) {
        return incompleteReadback(profileId, accountId, receipts);
      }
      const expectedAliasByHash = new Map(expectedAliases.map((alias) => [
        sha256Identity(`${alias}@${desiredDomain.name}`),
        alias,
      ]));
      const aliasRules = routingProjection.records.filter(rule => rule.matchers.some(m => m.value_sha256 && expectedAliasByHash.has(m.value_sha256)));
      const identities = aliasRules.flatMap(rule => rule.matchers.map(m => m.value_sha256));
      if (new Set(identities).size !== identities.length || aliasRules.some(rule => rule.matchers.length !== 1)) {
        receipts.push(failureReceipt("email-routing rules list-account", true, "CF_RULE_AMBIGUOUS"));
        return incompleteReadback(profileId, accountId, receipts);
      }
      aliases = aliasRules
        .filter((rule) => rule.enabled && projectedRuleRoutesToWorker(rule, routerService))
        .flatMap((rule) => rule.matchers
          .filter((matcher) => matcher.matcher_type === "literal" && matcher.field === "to")
          .map((matcher) => matcher.value_sha256))
        .map((identity) => identity ? expectedAliasByHash.get(identity) : undefined)
        .filter((alias): alias is string => Boolean(alias))
        .sort();
      emailRouting[desiredDomain.name] = {
        role_aliases: unique(aliases),
        personal_aliases: unique(aliases),
      };
    }

    const dnsCall = cfCall(
      "dns records list",
      profileId,
      accountId,
      [["zone_id", zoneId]],
      [["name", desiredDomain.name], ["type", "MX"], ["page", "1"], ["per_page", "100"]],
      { kind: "page", per_page: 100 },
    );
    receipts.push(dnsCall.receipt);
    if (!dnsCall.ok) return incompleteReadback(profileId, accountId, receipts);
    const dnsRecords = decodePageRecords(dnsCall, validDnsRecord);
    if (!dnsRecords) return malformedReadback(profileId, accountId, receipts, dnsCall.receipt);
    dnsMx[desiredDomain.name] = dnsRecords
      .filter((record) => stringField(record, ["type"]) === "MX" &&
        normalizeName(stringField(record, ["name"])) === desiredDomain.name)
      .map((record) => stringField(record, ["content"]))
      .filter((content): content is string => Boolean(content))
      .sort();

    if (desiredDomain.inbound_mx_provider === "cloudflare_email_routing") {
      const settingsCall = cfCall(
        "email-routing settings get",
        profileId,
        accountId,
        [["zone_id", zoneId]],
      );
      receipts.push(settingsCall.receipt);
      if (!settingsCall.ok) return incompleteReadback(profileId, accountId, receipts);
      const settings = decodeSettings(settingsCall.result);
      if (!settings) return malformedReadback(profileId, accountId, receipts, settingsCall.receipt);
      const catchAllCall = cfCall(
        "email-routing rules catch-all get",
        profileId,
        accountId,
        [["zone_id", zoneId]],
      );
      receipts.push(catchAllCall.receipt);
      if (!catchAllCall.ok) return incompleteReadback(profileId, accountId, receipts);
      const catchAllRule = decodeCatchAllRule(catchAllCall.result);
      if (!catchAllRule) return malformedReadback(profileId, accountId, receipts, catchAllCall.receipt);
      domains[desiredDomain.name] = {
        email_routing: settings.enabled === true ? "ok" : "drift",
        catch_all: desiredDomain.catch_all === true
          ? catchAllRule.enabled && routesToMaildesk(catchAllRule, routerService) ? "ok" : "missing"
          : catchAllRule.enabled ? "drift" : "ok",
        aliases: Object.fromEntries(expectedAliases.map((alias) => [
          `${alias}@${desiredDomain.name}`,
          aliases.includes(alias) ? "ok" : "missing",
        ])),
      };
    } else {
      domains[desiredDomain.name] = {
        email_routing: "not_applicable",
        catch_all: desiredDomain.catch_all === true ? "not_checked" : "not_applicable",
      };
    }

    if (
      senderMode === "cloudflare_email_service" &&
      (desiredState.sender?.candidate_domains ?? []).includes(desiredDomain.name)
    ) {
      const senderCall = cfCall(
        "email-sending subdomains list",
        profileId,
        accountId,
        [["zone_id", zoneId]],
      );
      receipts.push(senderCall.receipt);
      if (!senderCall.ok) return incompleteReadback(profileId, accountId, receipts);
      const senderRecords = decodePlainRecords(senderCall.result, validSenderDomainRecord);
      if (!senderRecords) return malformedReadback(profileId, accountId, receipts, senderCall.receipt);
      const sender = senderRecords
        .find((entry) => normalizeName(stringField(entry, ["name", "hostname", "subdomain"])) === desiredDomain.name);
      senderDomains[desiredDomain.name] = sender
        ? verifiedSenderStatus(stringField(sender, ["status", "dns_status"]))
        : "missing";
    }
  }

  const workersCall = cfCall(
    "workers list",
    profileId,
    accountId,
    [["account_id", accountId]],
    [["page", "1"], ["per_page", "100"]],
    { kind: "page", per_page: 100 },
  );
  receipts.push(workersCall.receipt);
  if (!workersCall.ok) return incompleteReadback(profileId, accountId, receipts);
  const workerRecords = decodePageRecords(workersCall, validWorkerRecord);
  if (!workerRecords) return malformedReadback(profileId, accountId, receipts, workersCall.receipt);
  const workerNames = workerRecords
    .map((entry) => stringField(entry, ["name", "id", "script_name"]))
    .filter((name): name is string => Boolean(name));

  const d1Call = cfCall(
    "d1 list",
    profileId,
    accountId,
    [["account_id", accountId]],
    [["page", "1"], ["per_page", "100"]],
    { kind: "page", per_page: 100 },
  );
  receipts.push(d1Call.receipt);
  if (!d1Call.ok) return incompleteReadback(profileId, accountId, receipts);
  const d1Records = decodePageRecords(d1Call, validD1Record);
  if (!d1Records) return malformedReadback(profileId, accountId, receipts, d1Call.receipt);
  const d1Names = resourceNames(d1Records);
  const d1Ids = resourceIdentityMap(d1Records, ["uuid", "id"]);

  const r2Call = cfCall(
    "r2 buckets list",
    profileId,
    accountId,
    [["account_id", accountId]],
    [["per_page", "1000"]],
    { kind: "cursor" },
  );
  receipts.push(r2Call.receipt);
  if (!r2Call.ok) return incompleteReadback(profileId, accountId, receipts);
  const r2Records = decodeCursorRecords(r2Call, "buckets", validNamedResourceRecord);
  if (!r2Records) return malformedReadback(profileId, accountId, receipts, r2Call.receipt);
  const r2Names = resourceNames(r2Records);

  const queueCall = cfCall("queues list", profileId, accountId, [["account_id", accountId]]);
  receipts.push(queueCall.receipt);
  if (!queueCall.ok) return incompleteReadback(profileId, accountId, receipts);
  const queueRecords = decodePlainRecords(queueCall.result, validQueueRecord);
  if (!queueRecords) return malformedReadback(profileId, accountId, receipts, queueCall.receipt);
  const queueNames = queueRecords
    .map((entry) => stringField(entry, ["queue_name", "name"]))
    .filter((name): name is string => Boolean(name));
  const queueIds = resourceIdentityMap(queueRecords, ["queue_id", "id"], ["queue_name", "name"]);

  const expectedConsumer = expectedQueueConsumer();
  if (!expectedConsumer) {
    receipts.push(failureReceipt("wrangler-queue-consumer-contract", false, "LOCAL_CONTRACT_MALFORMED"));
    return incompleteReadback(profileId, accountId, receipts);
  }
  const queueId = queueIds.get(expectedConsumer.queue_name);
  if (!queueId) {
    receipts.push(failureReceipt("queues list:expected-queue", true, "EXPECTED_QUEUE_MISSING"));
    return incompleteReadback(profileId, accountId, receipts);
  }
  const consumersCall = cfCall(
    "queues consumers list",
    profileId,
    accountId,
    [["queue_id", queueId], ["account_id", accountId]],
  );
  receipts.push(consumersCall.receipt);
  if (!consumersCall.ok) return incompleteReadback(profileId, accountId, receipts);
  const consumerRecords = decodePlainRecords(consumersCall.result, validQueueConsumerRecord);
  if (!consumerRecords) return malformedReadback(profileId, accountId, receipts, consumersCall.receipt);
  const consumerStatus = consumerRecords.some((consumer) =>
    queueConsumerMatches(consumer, expectedConsumer, queueIds)
  ) ? "ok" : "missing";

  const expectedBindings = expectedWorkerBindings();
  if (!expectedBindings) {
    receipts.push(failureReceipt("wrangler-worker-binding-contract", false, "LOCAL_CONTRACT_MALFORMED"));
    return incompleteReadback(profileId, accountId, receipts);
  }
  const workers: Record<string, Status> = {};
  const workerDeployments: Record<string, WorkerRuntimeProvenance> = {};
  const moduleProofs: Record<string, WorkerModuleProof> = {};
  const candidateHead = collectGitCandidate(root).candidate.head;
  for (const [role, worker] of Object.entries(desiredState.workers)) {
    const deploymentsCall = cfCall(
      "workers deployments list",
      profileId,
      accountId,
      [["account_id", accountId], ["script_name", worker.script_name]],
    );
    receipts.push(deploymentsCall.receipt);
    if (!deploymentsCall.ok) return incompleteReadback(profileId, accountId, receipts);
    let activeVersionId: string;
    try {
      activeVersionId = activeWorkerVersionId(deploymentsCall.result);
    } catch {
      deploymentsCall.receipt.ok = false;
      deploymentsCall.receipt.error_code = "WORKER_RUNTIME_PROVENANCE_MALFORMED";
      return incompleteReadback(profileId, accountId, receipts);
    }
    let expectedArtifactSha256: string;
    try {
      expectedArtifactSha256 = deploymentArtifactSha256(root, worker.config);
      if (localUploads[role] && (localUploads[role].artifact_sha256 !== expectedArtifactSha256 ||
          localUploads[role].config_sha256 !== `sha256:${createHash("sha256").update(readFileSync(resolve(root, worker.config))).digest("hex")}`)) {
        throw new Error("Worker upload inputs changed");
      }
    } catch {
      receipts.push(failureReceipt(
        `worker-artifact:${role}`,
        false,
        "LOCAL_WORKER_ARTIFACT_UNAVAILABLE",
      ));
      return incompleteReadback(profileId, accountId, receipts);
    }
    const versionCall = cfCall(
      "workers versions get",
      profileId,
      accountId,
      [
        ["account_id", accountId],
        ["script_name", worker.script_name],
        ["version_id", activeVersionId],
      ],
    );
    receipts.push(versionCall.receipt);
    if (!versionCall.ok) return incompleteReadback(profileId, accountId, receipts);
    const bindings = decodeWorkerBindings(versionCall.result);
    if (!bindings) return malformedReadback(profileId, accountId, receipts, versionCall.receipt);
    try {
      workerDeployments[role] = projectWorkerRuntimeProvenance({
        scriptName: worker.script_name,
        candidateHead,
        expectedArtifactSha256,
        deployments: deploymentsCall.result,
        versionDetail: versionCall.result,
      });
    } catch {
      versionCall.receipt.ok = false;
      versionCall.receipt.error_code = "WORKER_RUNTIME_PROVENANCE_MALFORMED";
      return incompleteReadback(profileId, accountId, receipts);
    }
    if (localUploads[role]) {
      const modulesCall = cfCall(WORKER_MODULE_DIGEST_CAPABILITY, profileId, accountId, [
        ["account_id", accountId], ["worker_id", worker.script_name], ["version_id", activeVersionId],
      ]);
      receipts.push(modulesCall.receipt);
      if (!modulesCall.ok) return incompleteReadback(profileId, accountId, receipts);
      const activeAfter = cfCall("workers deployments list", profileId, accountId,
        [["account_id", accountId], ["script_name", worker.script_name]]);
      receipts.push(activeAfter.receipt);
      if (!activeAfter.ok) return incompleteReadback(profileId, accountId, receipts);
      try {
        if (deploymentArtifactSha256(root, worker.config) !== localUploads[role].artifact_sha256 ||
            `sha256:${createHash("sha256").update(readFileSync(resolve(root, worker.config))).digest("hex")}` !== localUploads[role].config_sha256) {
          throw new Error("Worker upload inputs changed during readback");
        }
        moduleProofs[role] = qualifyCfModules(localUploads[role], modulesCall.result,
          activeVersionId, activeWorkerVersionId(activeAfter.result));
      } catch {
        modulesCall.receipt.ok = false;
        modulesCall.receipt.error_code = "WORKER_MODULE_PROOF_MISMATCH";
        return incompleteReadback(profileId, accountId, receipts);
      }
    }
    // Annotation provenance stays separate even when a module join succeeds.
    workers[role] = !workerNames.includes(worker.script_name) ? "missing"
      : workerDeployments[role].status === "drift" ||
        !workerBindingsMatch(bindings, expectedBindings[role] ?? [], d1Ids, queueIds)
      ? "drift" : moduleProofs[role]?.artifact_bytes_verified === true ? "ok" : "not_checked";
  }

  const storage: Record<string, Status> = {
    d1_database: includesStatus(d1Names, desiredState.storage.d1_database),
    r2_policy_bucket: includesStatus(r2Names, desiredState.storage.r2_policy_bucket),
    r2_spool_bucket: includesStatus(r2Names, desiredState.storage.r2_spool_bucket),
    queue: includesStatus(queueNames, desiredState.storage.queue) === "ok" ? consumerStatus : "missing",
    dead_letter_queue: includesStatus(queueNames, desiredState.storage.dead_letter_queue),
  };
  const maildeskEvidence: CfMaildeskEvidence = {
    edge_ready: false,
    mail_ready: false,
    domains,
    workers,
    worker_deployments: workerDeployments,
    ...(Object.keys(moduleProofs).length ? { worker_module_proofs: moduleProofs } : {}),
    storage,
    ...(senderMode === "cloudflare_email_service" ? { sender_domains: senderDomains } : {}),
  };

  const admitted: DarkAcceptanceSurface[] = [];
  if (Object.keys(desiredState.workers).every(role => workers[role] === "ok" &&
      moduleProofs[role]?.artifact_bytes_verified === true)) admitted.push("worker_deployment_identity");
  let privateEvidence: ReturnType<typeof decodeCfQuery> = null;
  if (readScope.mode !== "canary") {
    const databaseId = d1Ids.get(desiredState.storage.d1_database);
    if (!databaseId || !/^[a-f0-9-]{36}$/.test(databaseId)) {
      receipts.push(failureReceipt("d1 query", false, "CF_DATABASE_UNRESOLVED"));
      return incompleteReadback(profileId, accountId, receipts);
    }
    const d1 = cfCall("d1 query", profileId, accountId, [["database_id", databaseId]]);
    receipts.push(d1.receipt);
    if (!d1.ok) return incompleteReadback(profileId, accountId, receipts);
    privateEvidence = decodeCfQuery(d1.result, databaseId);
    if (!privateEvidence) return malformedReadback(profileId, accountId, receipts, d1.receipt);
    const key = privateEvidence.active_policy.active_policy_r2_key;
    const metadata = cfCall("r2 objects list", profileId, accountId,
      [["bucket_name", desiredState.storage.r2_policy_bucket], ["object_key", key]]);
    receipts.push(metadata.receipt);
    if (!metadata.ok) return incompleteReadback(profileId, accountId, receipts);
    if (!Array.isArray(metadata.result) || metadata.result.length !== 1 || metadata.result[0]?.key !== key) {
      return malformedReadback(profileId, accountId, receipts, metadata.receipt);
    }
    // Neither the key nor an ETag proves the object SHA-256. Keep the
    // active-policy proof absent until independently bound bytes are available.
    maildeskEvidence.policy_object_digest = "unavailable_metadata_only";
    if (readScope.profile === "dark_acceptance_v1") {
      const inventory = readDarkInventory({ bin: cfBin, profile: profileId, account: accountId }, receipts);
      if (!inventory) return incompleteReadback(profileId, accountId, receipts);
      maildeskEvidence.dark_inventory = inventory;
      if (inventory.spool_lifecycle === "matched") admitted.push("r2_spool_lifecycle");
      // Discovered Access IDs cannot establish continuity with a prior approved operation.
    }
  }

  return {
    readback: buildCfReadback(
      true,
      true,
      true,
      profileId,
      accountId,
      receipts,
      zones,
      admitted,
    ),
    evidence: {
      zones: zones.sort(),
      email_routing: emailRouting,
      dns_mx: dnsMx,
      cf_maildesk: maildeskEvidence,
      ...(privateEvidence ? { d1: privateEvidence.d1 } : {}),
    },
  };
}

function readDarkInventory(ctx: CfContext, receipts: CfReadReceipt[]): CfMaildeskEvidence["dark_inventory"] {
  const desired = desiredState.access?.routing_health;
  const bucket = desiredState.storage.r2_spool_bucket;
  if (!desired?.application_name || !desired.hostname || !desired.policy?.policy_name ||
      !/^[a-z0-9][a-z0-9-]{1,62}$/.test(bucket)) {
    receipts.push(failureReceipt("dark-inventory", false, "LOCAL_CONTRACT_MALFORMED"));
    return;
  }
  let command = "";
  const exact = (resource: "applications" | "policies", name: string, hostname?: string) => {
    command = `zero-trust access ${resource} list`;
    const { records, pages } = listPages(ctx, command.split(" "));
    const candidates = records.filter(row => row.name === name || (hostname && row.domain === hostname));
    const id = candidates[0]?.id;
    if (candidates.length !== 1 || candidates[0]?.name !== name ||
        typeof id !== "string" || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(id)) {
      throw new Error("CF_ACCESS_IDENTITY_UNRESOLVED");
    }
    const receipt = observed(command, { id });
    receipt.pagination = { kind: "page", total_pages: pages, total_count: records.length, terminal: true };
    receipts.push(receipt);
    command = `zero-trust access ${resource} get`;
    const { value } = cfJson(ctx.bin, [...command.split(" "), id], ctx);
    if (!isRecord(value) || value.id !== id || value.name !== name) throw new Error("CF_ACCESS_IDENTITY_MISMATCH");
    receipts.push(observed(command, value));
    return value;
  };
  try {
    const app = exact("applications", desired.application_name, desired.hostname);
    const policy = exact("policies", desired.policy.policy_name);
    const appMatches = desired.application_type === "self_hosted" && desired.path_scope === "all_routes" &&
      app.type === desired.application_type && app.domain === desired.hostname &&
      (app.destinations === undefined || isDeepStrictEqual(app.destinations, [{ type: "public", uri: desired.hostname }]));
    const groupKey = desired.policy.operator_group_id_env;
    const group = /^MAILDESK_[A-Z0-9_]+$/.test(groupKey) ? process.env[groupKey] : undefined;
    const attached = Array.isArray(app.policies) && app.policies.length === 1 &&
      isRecord(app.policies[0]) && app.policies[0].id === policy.id;
    const policyMatches = appMatches && attached && desired.policy.decision === "allow" &&
      policy.decision === "allow" && isDeepStrictEqual(policy.include, [{ group: { id: group } }]) &&
      isDeepStrictEqual(policy.exclude, []) && isDeepStrictEqual(policy.require, []);

    command = "r2 buckets lifecycle get";
    const { value } = cfJson(ctx.bin, [...command.split(" "), bucket], ctx);
    if (!isRecord(value) || !Array.isArray(value.rules) || !value.rules.every(isRecord)) {
      throw new Error("CF_LIFECYCLE_INVALID");
    }
    const expected = JSON.parse(readFileSync(resolve(root, "ops/cloudflare/relay-spool-lifecycle.example.json"), "utf8"));
    const matches = desiredState.operator_delivery?.spool_retention_days === 7 && isDeepStrictEqual(value, expected);
    receipts.push(observed(command, value));
    return {
      application: appMatches ? "matched" : "drift",
      policy_attachment: !group ? "not_checked" : policyMatches ? "matched" : "drift",
      spool_lifecycle: matches ? "matched" : "drift",
    };
  } catch (error) {
    receipts.push(failureReceipt(command, true, cfError(error)));
    return undefined;
  }
}

function buildCfReadback(
  required: boolean,
  attempted: boolean,
  transactionComplete: boolean,
  profileId: string | undefined,
  accountId: string | undefined,
  receipts: CfReadReceipt[],
  observedDomains: string[],
  successfulAcceptanceSurfaces: DarkAcceptanceSurface[] = [],
): CfReadbackEvidence {
  const requiredCapabilityIds = requiredInventoryCapabilityIds();
  const failedCapabilityIds = unique(receipts
    .filter((receipt) =>
      receipt.performed && !receipt.ok && requiredCapabilityIds.includes(receipt.capability_id)
    )
    .map((receipt) => receipt.capability_id))
    .sort();
  const successfulCapabilityIds = unique(receipts
    .filter((receipt) =>
      receipt.performed &&
      receipt.ok &&
      requiredCapabilityIds.includes(receipt.capability_id) &&
      !failedCapabilityIds.includes(receipt.capability_id)
    )
    .map((receipt) => receipt.capability_id))
    .sort();
  const missingCapabilityIds = requiredCapabilityIds
    .filter((capabilityId) =>
      !successfulCapabilityIds.includes(capabilityId) && !failedCapabilityIds.includes(capabilityId)
    );
  const selectedDomainSha256s = readScope.selected_domains.map(coverageDomainSha256).sort();
  const observedDomainSha256s = unique(observedDomains.map(coverageDomainSha256)).sort();
  const selectedScopeComplete = transactionComplete &&
    observedDomainSha256s.length === selectedDomainSha256s.length &&
    failedCapabilityIds.length === 0 &&
    missingCapabilityIds.length === 0;
  const desiredScopeComplete = readScope.mode === "full_desired_state" &&
    selectedScopeComplete &&
    selectedDomainSha256s.length === desiredState.domains.length &&
    observedDomainSha256s.length === desiredState.domains.length;
  const requiredAcceptanceSurfaces = readScope.profile === "dark_acceptance_v1"
    ? [...DARK_ACCEPTANCE_SURFACES]
    : [];
  const admittedAcceptanceSurfaces = successfulAcceptanceSurfaces
    .filter((surface) => requiredAcceptanceSurfaces.includes(surface));
  const missingAcceptanceSurfaces = requiredAcceptanceSurfaces
    .filter((surface) => !admittedAcceptanceSurfaces.includes(surface));
  const blockers: CfCoverageBlocker[] = [];
  if (readScope.mode === "canary") blockers.push({ code: "PARTIAL_DESIRED_SCOPE" });
  if (readScope.profile === "inventory_v1") {
    blockers.push({ code: "ACCEPTANCE_PROFILE_INVENTORY_ONLY" });
  } else {
    blockers.push(...missingCapabilityIds
      .filter((capabilityId) => DARK_ACCEPTANCE_CAPABILITY_IDS.includes(
        capabilityId as typeof DARK_ACCEPTANCE_CAPABILITY_IDS[number],
      ))
      .map((capability_id) => ({
        code: "ACCEPTANCE_SURFACE_UNIMPLEMENTED" as const,
        capability_id,
      })));
    blockers.push(...missingAcceptanceSurfaces.map((surface) => ({
      code: "ACCEPTANCE_SURFACE_UNIMPLEMENTED" as const,
      surface,
    })));
  }
  blockers.push(...failedCapabilityIds.map((capability_id) => ({
    code: "PROVIDER_READ_FAILED" as const,
    capability_id,
  })));

  const coverage: CfReadbackCoverage = {
    mode: readScope.mode,
    profile: readScope.profile,
    desired_state_sha256: desiredStateSha256,
    ...(readScope.manifest_sha256 ? { scope_manifest_sha256: readScope.manifest_sha256 } : {}),
    expected_domain_count: desiredState.domains.length,
    selected_domain_count: selectedDomainSha256s.length,
    observed_domain_count: observedDomainSha256s.length,
    selected_domain_sha256s: selectedDomainSha256s,
    observed_domain_sha256s: observedDomainSha256s,
    required_capability_ids: requiredCapabilityIds,
    successful_capability_ids: successfulCapabilityIds,
    failed_capability_ids: failedCapabilityIds,
    missing_capability_ids: missingCapabilityIds,
    required_acceptance_surfaces: requiredAcceptanceSurfaces,
    successful_acceptance_surfaces: admittedAcceptanceSurfaces,
    missing_acceptance_surfaces: missingAcceptanceSurfaces,
    selected_scope_complete: selectedScopeComplete,
    desired_scope_complete: desiredScopeComplete,
    acceptance_complete: false,
    blockers,
  };

  return {
    required,
    attempted,
    transaction_complete: transactionComplete,
    coverage,
    complete: false,
    ...(profileId ? { profile_id: profileId } : {}),
    ...(accountId ? { account_id: accountId } : {}),
    receipts,
  };
}

function requiredInventoryCapabilityIds(): string[] {
  const selected = desiredState.domains.filter((domain) => readScope.selected_domains.includes(domain.name));
  return maildeskReadContracts({
    emailRouting: selected.some((domain) => domain.inbound_mx_provider === "cloudflare_email_routing"),
    senderDomains: senderMode === "cloudflare_email_service" &&
      selected.some((domain) => (desiredState.sender?.candidate_domains ?? []).includes(domain.name)),
    darkAcceptance: readScope.profile === "dark_acceptance_v1",
  }).filter(c => readScope.mode !== "canary" || !["d1 query", "r2 objects list"].includes(c.id)).map((contract) => contract.id).concat(args.includes("--verify-worker-modules")
    ? [WORKER_MODULE_DIGEST_CAPABILITY] : []);
}

function incompleteReadback(
  profileId: string,
  accountId: string,
  receipts: CfReadReceipt[],
): { readback: CfReadbackEvidence } {
  return {
    readback: buildCfReadback(true, true, false, profileId, accountId, receipts, []),
  };
}

function malformedReadback(
  profileId: string,
  accountId: string,
  receipts: CfReadReceipt[],
  receipt: CfReadReceipt,
): { readback: CfReadbackEvidence } {
  receipt.ok = false;
  receipt.error_code = "CF_RESULT_SHAPE_MALFORMED";
  return incompleteReadback(profileId, accountId, receipts);
}

function observed(command: string, value: unknown): CfReadReceipt {
  return { capability_id: command, ok: true, performed: true, verification_state: "observed",
    evidence_hashes: [`sha256:${sha256(JSON.stringify(value))}`] };
}

function cfProfileAccount(profileId: string): { ok: boolean; account_id?: string; receipt: CfReadReceipt } {
  try {
    const context = checkedAccount(cfBin, profileId, desiredState.project);
    return { ok: true, account_id: context.account, receipt: observed("accounts get", { id: context.account }) };
  } catch (error) {
    return { ok: false, receipt: failureReceipt("accounts get", false, cfError(error)) };
  }
}

function cfCall(command: string, profile: string, account: string, selectors: Array<[string, string]>,
                query: Array<[string, string]> = [], pagination: PaginationContract = null): CfCallResult {
  const ctx: CfContext = { bin: cfBin, profile, account };
  const s = Object.fromEntries(selectors);
  const q = Object.fromEntries(query);
  try {
    const args = command.split(" ");
    if (s.account_id && s.account_id !== account) throw new Error("CF_ACCOUNT_MISMATCH");
    if (s.zone_id) args.push("--zone", s.zone_id);
    if (command === "zones list") args.push("--name", q.name!, "--account-id", account);
    if (command === "dns records list") args.push("--name", q.name!, "--type", "MX");
    if (pagination?.kind === "page" || command === "queues list") {
      const perPage = pagination?.kind === "page" ? pagination.per_page : 50;
      const { records, pages } = listPages(ctx, args, perPage);
      const receipt = observed(command, records);
      receipt.pagination = { kind: "page", total_pages: pages, per_page: perPage, total_count: records.length, terminal: true };
      return { ok: true, receipt, result: { result: records } };
    }
    if (command === "r2 buckets list") {
      const { value, info } = cfJson(cfBin, [...args, "--per-page", "1000"], ctx);
      const buckets = Array.isArray(value) ? value : isRecord(value) ? value.buckets : null;
      if (!Array.isArray(buckets) || !info || info.cursor || info.is_truncated || buckets.length >= 1000 ||
          (info.count !== undefined && info.count !== buckets.length)) throw new Error("CF_PAGINATION_INVALID");
      const receipt = observed(command, buckets);
      receipt.pagination = { kind: "cursor", cursor_present: false, terminal: true, item_count: buckets.length };
      return { ok: true, receipt, result: { result: { buckets } } };
    }
    if (command === "queues consumers list") args.push("--queue-id", s.queue_id!);
    else if (command === "workers deployments list") args.push("--worker", s.script_name!);
    else if (command === "workers versions get" || command === WORKER_MODULE_DIGEST_CAPABILITY) {
      args.splice(3, 0, s.version_id!);
      args.push("--worker", s.worker_id ?? s.script_name!);
    } else if (command === "d1 query") args.push(s.database_id!, "--sql", POLICY_INVENTORY_SQL);
    else if (command === "r2 objects list") args.push("--bucket-name", s.bucket_name!, "--prefix", s.object_key!, "--per-page", "2");
    else if (!["email-sending subdomains list", "email-routing settings get", "email-routing rules catch-all get"].includes(command)) {
      throw new Error("CF_UNSUPPORTED_READ");
    }
    const { value, info } = cfJson(cfBin, args, ctx);
    if (info?.cursor || info?.is_truncated || (Array.isArray(value) && info?.total_count !== undefined &&
        info.total_count !== value.length)) throw new Error("CF_PAGINATION_INVALID");
    const direct = ["d1 query", "r2 objects list", WORKER_MODULE_DIGEST_CAPABILITY].includes(command);
    const data = command === "workers deployments list" && Array.isArray(value) ? { deployments: value } : value;
    return { ok: true, receipt: observed(command, value), result: direct ? data : { result: data } };
  } catch (error) {
    return { ok: false, receipt: failureReceipt(command, true, cfError(error)) };
  }
}

function collectEmailRoutingRules(command: string, profile: string, account: string, selectors: Array<[string, string]>):
    { ok: boolean; records?: EmailRoutingRule[]; receipts: CfReadReceipt[] } {
  try {
    const projection = readRoutingRules({ bin: cfBin, profile, account }, Object.fromEntries(selectors).zone_id!);
    const receipt = observed(command, projection);
    receipt.pagination = { kind: "page", total_pages: projection.pages, total_count: projection.rule_count, terminal: true };
    return { ok: true, receipts: [receipt], records: projection.rules };
  } catch (error) {
    return { ok: false, receipts: [failureReceipt(command, true, cfError(error))] };
  }
}

function failureReceipt(
  capabilityId: string,
  performed: boolean,
  errorCode: string,
): CfReadReceipt {
  return {
    capability_id: capabilityId,
    ok: false,
    performed,
    verification_state: "failed",
    evidence_hashes: [],
    error_code: errorCode,
  };
}

function decodePageRecords(
  call: CfCallResult,
  validate: (value: Record<string, unknown>) => boolean,
): Array<Record<string, unknown>> | null {
  if (!isRecord(call.result) || !Array.isArray(call.result.result)) return null;
  const records = call.result.result.filter(isRecord);
  if (records.length !== call.result.result.length || !records.every(validate)) return null;
  const pagination = call.receipt.pagination;
  if (
    pagination?.kind !== "page" ||
    pagination.total_count !== records.length
  ) return null;
  return records;
}

function decodeCursorRecords(
  call: CfCallResult,
  collectionKey: string,
  validate: (value: Record<string, unknown>) => boolean,
): Array<Record<string, unknown>> | null {
  if (!isRecord(call.result) || !isRecord(call.result.result)) return null;
  const collection = call.result.result[collectionKey];
  if (!Array.isArray(collection)) return null;
  const records = collection.filter(isRecord);
  if (records.length !== collection.length || !records.every(validate)) return null;
  return call.receipt.pagination?.kind === "cursor" ? records : null;
}

function decodePlainRecords(
  value: unknown,
  validate: (entry: Record<string, unknown>) => boolean,
): Array<Record<string, unknown>> | null {
  if (!isRecord(value) || !Array.isArray(value.result)) return null;
  const records = value.result.filter(isRecord);
  return records.length === value.result.length && records.every(validate) ? records : null;
}

function decodeSettings(value: unknown): { enabled: boolean } | null {
  if (!isRecord(value) || !isRecord(value.result) || typeof value.result.enabled !== "boolean") {
    return null;
  }
  return { enabled: value.result.enabled };
}

function decodeCatchAllRule(value: unknown): RoutingRule | null {
  if (!isRecord(value) || !isRecord(value.result)) return null;
  const rule = value.result;
  if (typeof rule.enabled !== "boolean" || !Array.isArray(rule.actions)) return null;
  if (!rule.actions.every((action) =>
    isRecord(action) &&
    typeof action.type === "string" &&
    (action.value === undefined ||
      (Array.isArray(action.value) && action.value.every((entry) => typeof entry === "string")))
  )) return null;
  return rule as RoutingRule;
}

function resourceNames(records: Array<Record<string, unknown>>): string[] {
  return records
    .map((entry) => stringField(entry, ["name", "database_name", "bucket_name"]))
    .filter((name): name is string => Boolean(name));
}

function resourceIdentityMap(
  records: Array<Record<string, unknown>>,
  idFields: string[],
  nameFields: string[] = ["name", "database_name", "bucket_name"],
): Map<string, string> {
  const result = new Map<string, string>();
  for (const record of records) {
    const name = stringField(record, nameFields);
    const id = stringField(record, idFields);
    if (name && id) result.set(name, id);
  }
  return result;
}

function validZoneRecord(value: Record<string, unknown>): boolean {
  return typeof value.id === "string" &&
    typeof value.name === "string" &&
    typeof value.status === "string";
}

function validDnsRecord(value: Record<string, unknown>): boolean {
  return typeof value.type === "string" &&
    typeof value.name === "string" &&
    typeof value.content === "string";
}

function validWorkerRecord(value: Record<string, unknown>): boolean {
  return Boolean(stringField(value, ["name", "id", "script_name"]));
}

function validNamedResourceRecord(value: Record<string, unknown>): boolean {
  return Boolean(stringField(value, ["name", "database_name", "bucket_name"]));
}

function validD1Record(value: Record<string, unknown>): boolean {
  return validNamedResourceRecord(value) && Boolean(stringField(value, ["uuid", "id"]));
}

function validQueueRecord(value: Record<string, unknown>): boolean {
  return Boolean(stringField(value, ["queue_name", "name"])) &&
    Boolean(stringField(value, ["queue_id", "id"]));
}

function validSenderDomainRecord(value: Record<string, unknown>): boolean {
  return Boolean(stringField(value, ["name", "hostname", "subdomain"])) &&
    Boolean(stringField(value, ["status", "dns_status"]));
}

// Current cf exposes script and dead_letter_queue at the top level.
// Older records can carry aliases. Conflicting identities are malformed.
function consumerField(primary: unknown, alternate: unknown): string | undefined {
  const value = primary === undefined ? alternate : primary;
  return typeof value === "string" && value.length > 0 &&
    (alternate === undefined || alternate === value) ? value : undefined;
}

function validQueueConsumerRecord(value: Record<string, unknown>): boolean {
  if (
    typeof value.type !== "string" ||
    !consumerField(value.script, value.script_name) ||
    !isRecord(value.settings)
  ) return false;
  const settings = value.settings;
  return ["batch_size", "max_concurrency", "max_retries"].every((field) =>
    typeof settings[field] === "number" && Number.isInteger(settings[field])
  ) && Boolean(consumerField(value.dead_letter_queue, settings.dead_letter_queue));
}

function queueConsumerMatches(
  value: Record<string, unknown>,
  expected: ExpectedQueueConsumer,
  queueIds: Map<string, string>,
): boolean {
  if (!isRecord(value.settings)) return false;
  const expectedDlqId = queueIds.get(expected.dead_letter_queue);
  const dlq = consumerField(value.dead_letter_queue, value.settings.dead_letter_queue);
  return value.type === "worker" &&
    consumerField(value.script, value.script_name) === expected.script_name &&
    value.settings.batch_size === expected.batch_size &&
    value.settings.max_concurrency === expected.max_concurrency &&
    value.settings.max_retries === expected.max_retries &&
    (dlq === expected.dead_letter_queue || (expectedDlqId !== undefined && dlq === expectedDlqId));
}

function decodeWorkerBindings(value: unknown): Array<Record<string, unknown>> | null {
  if (!isRecord(value) || !isRecord(value.result) || !Array.isArray(value.result.bindings)) {
    return null;
  }
  const bindings = value.result.bindings.filter(isRecord);
  if (
    bindings.length !== value.result.bindings.length ||
    bindings.some((binding) => typeof binding.name !== "string" || typeof binding.type !== "string")
  ) return null;
  return bindings;
}

function workerBindingsMatch(
  actual: Array<Record<string, unknown>>,
  expected: ExpectedWorkerBinding[],
  d1Ids: Map<string, string>,
  queueIds: Map<string, string>,
): boolean {
  return expected.every((expectedBinding) => actual.some((binding) => {
    if (binding.name !== expectedBinding.name || binding.type !== expectedBinding.type) return false;
    if (expectedBinding.type === "d1") {
      const id = d1Ids.get(expectedBinding.resource ?? "");
      return Boolean(id) && (binding.id ?? binding.database_id) === id &&
        (binding.database_id === undefined || binding.database_id === id);
    }
    if (expectedBinding.type === "r2_bucket") {
      return binding.bucket_name === expectedBinding.resource;
    }
    if (expectedBinding.type === "queue") {
      const name = expectedBinding.resource;
      const id = name && queueIds.get(name);
      return Boolean(name && id) && (binding.queue_name !== undefined || binding.queue_id !== undefined) &&
        (binding.queue_name === undefined || binding.queue_name === name) &&
        (binding.queue_id === undefined || binding.queue_id === id);
    }
    return true;
  }));
}

function expectedWorkerBindings(): Record<string, ExpectedWorkerBinding[]> | null {
  const result: Record<string, ExpectedWorkerBinding[]> = {};
  for (const [role, worker] of Object.entries(desiredState.workers)) {
    const config = readWranglerConfig(worker.config);
    if (!config) return null;
    const bindings: ExpectedWorkerBinding[] = [];
    for (const entry of Array.isArray(config.d1_databases) ? config.d1_databases : []) {
      if (!isRecord(entry) || typeof entry.binding !== "string" || typeof entry.database_name !== "string") {
        return null;
      }
      bindings.push({ name: entry.binding, type: "d1", resource: entry.database_name });
    }
    for (const entry of Array.isArray(config.r2_buckets) ? config.r2_buckets : []) {
      if (!isRecord(entry) || typeof entry.binding !== "string" || typeof entry.bucket_name !== "string") {
        return null;
      }
      bindings.push({ name: entry.binding, type: "r2_bucket", resource: entry.bucket_name });
    }
    const queues = isRecord(config.queues) ? config.queues : {};
    for (const entry of Array.isArray(queues.producers) ? queues.producers : []) {
      if (!isRecord(entry) || typeof entry.binding !== "string" || typeof entry.queue !== "string") {
        return null;
      }
      bindings.push({ name: entry.binding, type: "queue", resource: entry.queue });
    }
    for (const entry of Array.isArray(config.send_email) ? config.send_email : []) {
      if (!isRecord(entry) || typeof entry.name !== "string") return null;
      bindings.push({ name: entry.name, type: "send_email" });
    }
    if (isRecord(config.assets) && typeof config.assets.binding === "string") {
      bindings.push({ name: config.assets.binding, type: "assets" });
    }
    result[role] = bindings;
  }
  return result;
}

function expectedQueueConsumer(): ExpectedQueueConsumer | null {
  const config = readWranglerConfig(desiredState.workers.relay_outbound.config);
  if (!config || !isRecord(config.queues) || !Array.isArray(config.queues.consumers)) return null;
  const [consumer] = config.queues.consumers;
  if (
    !isRecord(consumer) ||
    typeof consumer.queue !== "string" ||
    typeof consumer.dead_letter_queue !== "string" ||
    !Number.isInteger(consumer.max_batch_size) ||
    !Number.isInteger(consumer.max_concurrency) ||
    !Number.isInteger(consumer.max_retries)
  ) return null;
  return {
    script_name: desiredState.workers.relay_outbound.script_name,
    queue_name: consumer.queue,
    dead_letter_queue: consumer.dead_letter_queue,
    batch_size: consumer.max_batch_size as number,
    max_concurrency: consumer.max_concurrency as number,
    max_retries: consumer.max_retries as number,
  };
}

function readWranglerConfig(path: string): Record<string, unknown> | null {
  const absolutePath = resolve(root, path);
  if (!absolutePath.startsWith(`${root}/`) || !existsSync(absolutePath)) return null;
  try {
    const parsed = Bun.TOML.parse(readFileSync(absolutePath, "utf8"));
    return isRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

function stringField(
  value: Record<string, unknown> | undefined,
  names: string[],
): string | undefined {
  if (!value) return undefined;
  for (const name of names) {
    if (typeof value[name] === "string") return value[name] as string;
  }
  return undefined;
}

function includesStatus(values: string[], expected: string): Status {
  return values.includes(expected) ? "ok" : "missing";
}

function verifiedSenderStatus(value: string | undefined): Status {
  return value === "verified" || value === "active" || value === "ready" || value === "ok"
    ? "ok"
    : "drift";
}

function fetchJson(fetchArgs: string[]): { ok: true; value: unknown } | { ok: false } {
  const result = spawnSync("curl", fetchArgs, { cwd: root, encoding: "utf8" });
  if (result.status !== 0) return { ok: false };
  try {
    return { ok: true, value: JSON.parse(result.stdout) };
  } catch {
    return { ok: false };
  }
}

function validReadyzEvidence(value: unknown): value is ReadyzEvidence {
  if (!isRecord(value) || typeof value.ok !== "boolean" || !Array.isArray(value.checks)) {
    return false;
  }
  return value.checks.length > 0 && value.checks.every((check) =>
    isRecord(check) &&
    typeof check.name === "string" &&
    check.name.length > 0 &&
    typeof check.ok === "boolean" &&
    (check.detail === undefined || typeof check.detail === "string")
  );
}

function collectResendDomains(): Record<string, string> {
  const result = spawnSync("resend", ["domains", "list", "--json", "--limit", "100"], {
    cwd: root,
    encoding: "utf8",
  });
  if (result.status !== 0) return {};
  try {
    const parsed = JSON.parse(result.stdout) as { data?: Array<{ name?: string; status?: string }> };
    return Object.fromEntries(
      (parsed.data ?? [])
        .filter((domain) => domain.name && domain.status)
        .map((domain) => [domain.name as string, domain.status as string]),
    );
  } catch {
    return {};
  }
}

function collectGoogleWorkspaceGroups(bin: string): Record<string, GoogleWorkspaceGroupObservation> {
  const proofs: Record<string, GoogleWorkspaceGroupObservation> = {};
  const policy = JSON.parse(readFileSync(policyPath, "utf8")) as {
    domains: Record<string, { role_aliases: Record<string, RoleProofAlias> }>;
  };
  const selected = new Set(readScope.selected_domains);
  for (const domain of desiredState.domains.filter((entry) =>
    selected.has(entry.name) && entry.inbound_mx_provider === "google_workspace"
  )) {
    const target = roleInboundTarget(domain.name, policy.domains[domain.name]?.role_aliases ?? {}, domain.role_aliases ?? []);
    if (!target) continue;
    const result = spawnSync(bin, ["resource", "search", "--json", target], {
      cwd: root,
      encoding: "utf8",
    });
    if (result.status !== 0) continue;
    const parsed = parseJson<GoogleResourceSearch>(result.stdout);
    const resources = parsed?.resources ?? [];
    const group = resources.find((resource) => resource.id === `workspace:group:${target}`);
    const members = resources
      .filter((resource) => resource.type === "workspace.group_membership")
      .map((resource) => resource.record?.email)
      .filter((email): email is string => typeof email === "string")
      .map((email) => email.trim().toLowerCase())
      .sort();
    if (!group || members.length === 0) continue;
    proofs[domain.name] = {
      evidence_kind: "google_workspace_group_configuration",
      envelope_to: target,
      operator_count: members.length,
      operator_set_sha256: sha256(JSON.stringify(members)),
      observed_at: parsed?.snapshot_captured_at,
      external_receipt_path: parsed?.receipt_path,
      external_receipt_sha256: sha256(result.stdout),
    };
  }
  return proofs;
}

function routesToMaildesk(rule: RoutingRule, routerService: string): boolean {
  return (rule.actions ?? []).some((action) => {
    return action.type === "worker" && action.value?.includes(routerService) === true;
  });
}

function parseJson<T>(value: string): T | null {
  try {
    return JSON.parse(value) as T;
  } catch {
    return null;
  }
}

function normalizeName(name: string | undefined): string {
  return (name ?? "").replace(/\.$/, "").toLowerCase();
}

function unique(values: string[]): string[] {
  return [...new Set(values)];
}

function sha256(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function sha256Identity(value: string): string {
  return `sha256:${sha256(value)}`;
}

function relativePath(path: string): string {
  return path.startsWith(`${root}/`) ? path.slice(root.length + 1) : path;
}

interface RoutingRule {
  recipient?: string;
  enabled?: boolean;
  matchers?: Array<{ field?: string; value?: string }>;
  actions?: Array<{ type?: string; value?: string[] }>;
}

interface GoogleResourceSearch {
  receipt_path?: string;
  snapshot_captured_at?: string;
  resources?: Array<{
    id?: string;
    type?: string;
    record?: {
      email?: string;
    };
  }>;
}

}

if (import.meta.main) await main();
