import { digestCanonical } from "./operation-context";
import { record as isRecord, providerId } from "./cf-profile-contract";

export const SENDER_PREVIEW_TTL_MS = 15 * 60_000;
export const CF_COMMAND_CONTRACT_VERSION = 3 as const;
export const SENDER_DOMAIN_CREATE_CAPABILITY =
  "email-sending subdomains create" as const;
export const SENDER_DOMAIN_VERIFY_CAPABILITY =
  "email-sending subdomains list" as const;
export const ZONE_LOOKUP_CAPABILITY = "zones list" as const;

export interface SenderDomainPlanRequest {
  schema_version: 3;
  capability_id: typeof SENDER_DOMAIN_CREATE_CAPABILITY;
  target: {
    zone_name: string;
    sending_subdomain_name: string;
  };
  profile_binding: "explicit";
  account_binding: "profile_account";
  zone_binding: {
    capability_id: typeof ZONE_LOOKUP_CAPABILITY;
    exact_name: string;
  };
  body: {
    name: string;
  };
}

export interface SenderDomainVerifyRequest {
  schema_version: 3;
  capability_id: typeof SENDER_DOMAIN_VERIFY_CAPABILITY;
  target: {
    zone_name: string;
    sending_subdomain_name: string;
  };
  profile_binding: "explicit";
  account_binding: "profile_account";
}

export interface PlanLifecycle {
  review: string[];
  readback: string[];
}

export interface SenderDomainPlanManifestItem {
  schema_version: 3;
  ok: true;
  performed: false;
  capability_id: typeof SENDER_DOMAIN_CREATE_CAPABILITY;
  profile_id: string;
  account_id: string;
  zone_id: string;
  target: string;
  operation_id: string;
  plan_content_hash: string;
  evidence_hashes: string[];
  plan_expires_at?: string;
}

export function senderDomainPlanRequest(domain: string): SenderDomainPlanRequest {
  return {
    schema_version: CF_COMMAND_CONTRACT_VERSION,
    capability_id: SENDER_DOMAIN_CREATE_CAPABILITY,
    target: {
      zone_name: domain,
      sending_subdomain_name: domain,
    },
    profile_binding: "explicit",
    account_binding: "profile_account",
    zone_binding: {
      capability_id: ZONE_LOOKUP_CAPABILITY,
      exact_name: domain,
    },
    body: { name: domain },
  };
}

export function senderDomainVerifyRequest(domain: string): SenderDomainVerifyRequest {
  return {
    schema_version: CF_COMMAND_CONTRACT_VERSION,
    capability_id: SENDER_DOMAIN_VERIFY_CAPABILITY,
    target: {
      zone_name: domain,
      sending_subdomain_name: domain,
    },
    profile_binding: "explicit",
    account_binding: "profile_account",
  };
}

export function senderDomainPlanManifestItem(
  value: unknown,
  now = Date.now(),
): SenderDomainPlanManifestItem | null {
  if (!isRecord(value) || value.schema_version !== CF_COMMAND_CONTRACT_VERSION) return null;
  if (value.ok !== true || value.performed !== false) return null;
  if (value.capability_id !== SENDER_DOMAIN_CREATE_CAPABILITY) return null;
  for (const field of ["profile_id", "account_id", "zone_id", "target", "operation_id"] as const) {
    if (typeof value[field] !== "string" || value[field].length === 0) return null;
  }
  if (typeof value.plan_content_hash !== "string" ||
    !/^sha256:[a-f0-9]{64}$/.test(value.plan_content_hash)) return null;
  if (!Array.isArray(value.evidence_hashes) || value.evidence_hashes.length === 0 ||
    value.evidence_hashes.some((entry) =>
      typeof entry !== "string" || !/^sha256:[a-f0-9]{64}$/.test(entry)
    )) return null;
  if (!providerId(value.account_id) || !providerId(value.zone_id) || !value.plan_expires_at) return null;
  {
    if (typeof value.plan_expires_at !== "string") return null;
    const expiration = Date.parse(value.plan_expires_at);
    if (!Number.isFinite(expiration) || expiration <= now || expiration - now > SENDER_PREVIEW_TTL_MS) return null;
  }
  const { operation_id, plan_content_hash, ...binding } = value;
  if (operation_id !== plan_content_hash || digestCanonical(binding) !== plan_content_hash) return null;
  return {
    schema_version: CF_COMMAND_CONTRACT_VERSION,
    ok: true,
    performed: false,
    capability_id: SENDER_DOMAIN_CREATE_CAPABILITY,
    profile_id: value.profile_id,
    account_id: value.account_id,
    zone_id: value.zone_id,
    target: value.target,
    operation_id: value.operation_id,
    plan_content_hash: value.plan_content_hash,
    evidence_hashes: [...value.evidence_hashes],
    ...(value.plan_expires_at ? { plan_expires_at: value.plan_expires_at } : {}),
  };
}

export function isSenderDomainPlanRequest(value: unknown): value is SenderDomainPlanRequest {
  if (!isRecord(value) || value.schema_version !== CF_COMMAND_CONTRACT_VERSION) return false;
  if (value.capability_id !== SENDER_DOMAIN_CREATE_CAPABILITY) return false;
  if (value.profile_binding !== "explicit" || value.account_binding !== "profile_account") return false;
  if (!isRecord(value.target) || !isRecord(value.zone_binding) || !isRecord(value.body)) return false;
  const zoneName = value.target.zone_name;
  const sendingName = value.target.sending_subdomain_name;
  return typeof zoneName === "string" && zoneName.length > 0 &&
    sendingName === zoneName &&
    value.zone_binding.capability_id === ZONE_LOOKUP_CAPABILITY &&
    value.zone_binding.exact_name === zoneName &&
    value.body.name === sendingName;
}

export function planLifecycle(domain: string): PlanLifecycle {
  return {
    review: ["bun", "run", "apply:maildesk-acks", "--", "--domain", domain, "--json"],
    readback: ["cf", "email-sending", "subdomains", "list", "--zone", domain],
  };
}
