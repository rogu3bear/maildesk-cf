import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { cfJson, exactZone, record, type CfContext, type Project } from "./cf-profile-contract";
import { SENDER_PREVIEW_TTL_MS, CF_COMMAND_CONTRACT_VERSION, SENDER_DOMAIN_CREATE_CAPABILITY, type SenderDomainPlanManifestItem } from "./cf-command-contract";
import { digestCanonical } from "./operation-context";

interface Desired {
  project: Project;
  domains: Array<{ name: string }>;
  sender: { mode: string; candidate_domains: string[] };
}

export function senderState(root: string, path?: string) {
  const file = resolve(root, path || process.env.MAILDESK_DESIRED_STATE_PATH ||
    (existsSync(resolve(root, "config/desired-state.local.json")) ? "config/desired-state.local.json" : "config/desired-state.example.json"));
  const desired = JSON.parse(readFileSync(file, "utf8")) as Desired;
  return { desired, file };
}

function listDomains(ctx: CfContext, zone: string, domain: string) {
  const { value, info } = cfJson(ctx.bin, ["email-sending", "subdomains", "list", "--zone", zone], ctx);
  if (!Array.isArray(value) || value.some(row => !record(row) || typeof row.name !== "string") ||
      info?.cursor || info?.is_truncated || info?.total_count !== undefined && info.total_count !== value.length) {
    throw new Error("CF_SENDER_LIST_INVALID");
  }
  return value.filter(row => row.name.toLowerCase() === domain);
}

function createArgs(zone: string, domain: string) {
  return ["email-sending", "subdomains", "create", "--zone", zone, "--name", domain];
}

export function previewSender(ctx: CfContext, desired: Desired, domain: string,
  expires = new Date(Date.now() + SENDER_PREVIEW_TTL_MS).toISOString()): SenderDomainPlanManifestItem {
  if (!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(domain) ||
      desired.sender?.mode !== "cloudflare_email_service" || !Array.isArray(desired.sender.candidate_domains) ||
      !desired.sender.candidate_domains.includes(domain) || !desired.domains.some(row => row.name === domain)) {
    throw new Error("CF_SENDER_OUT_OF_SCOPE");
  }
  const zone = exactZone(ctx, domain);
  // Creating an existing sender may re-enable it. That is a different effect.
  if (listDomains(ctx, zone, domain).length) throw new Error("CF_SENDER_ALREADY_EXISTS");
  const { value } = cfJson(ctx.bin, [...createArgs(zone, domain), "--dry-run"], ctx);
  if (!record(value) || value.method !== "POST" || value.command !== "cf email-sending subdomains create" ||
      value.url !== `https://api.cloudflare.com/client/v4/zones/${zone}/email/sending/subdomains` ||
      value.query || value.bodyKind !== "json" || !record(value.body) ||
      Object.keys(value.body).length !== 1 || value.body.name !== domain) throw new Error("CF_PREVIEW_MISMATCH");
  const binding = {
    schema_version: CF_COMMAND_CONTRACT_VERSION, ok: true as const, performed: false as const,
    capability_id: SENDER_DOMAIN_CREATE_CAPABILITY, profile_id: ctx.profile, account_id: ctx.account, zone_id: zone,
    target: domain, plan_expires_at: expires, evidence_hashes: [digestCanonical(desired), digestCanonical(value)],
  };
  const hash = digestCanonical(binding);
  return { ...binding, plan_content_hash: hash, operation_id: hash };
}

export function createSender(ctx: CfContext, item: SenderDomainPlanManifestItem) {
  const { value } = cfJson(ctx.bin, createArgs(item.zone_id, item.target), ctx);
  if (!record(value) || value.name !== item.target ||
      listDomains(ctx, item.zone_id, item.target).length !== 1) throw new Error("CF_SENDER_RECONCILE_REQUIRED");
}
