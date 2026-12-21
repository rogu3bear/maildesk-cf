import { cfExecutable, cfJson, record } from "./cf-profile-contract";

// These are official CLI command paths. Account/zone alternatives are narrowed
// at invocation time. Schema presence by itself grants no ownership or access.
const account = "/accounts/{account_id}";
const zone = "/zones/{zone_id}";
const scope = "/{account_or_zone}/{account_or_zone_id}";
const apps = scope + "/access/apps";
const policies = account + "/access/policies";

export interface CommandContract {
  id: string;
  method: string;
  path: string;
  query: string[];
}
const command = (id: string, path: string, method = "GET", query: string[] = []): CommandContract =>
  ({ id, path, method, query });
const paged = (id: string, path: string, ...keys: string[]) =>
  command(id, path, "GET", ["page", "per_page", ...keys]);

export function maildeskReadContracts(options: { emailRouting: boolean; senderDomains: boolean; darkAcceptance: boolean }) {
  const commands = [
    command("accounts get", account),
    paged("zones list", "/zones", "name", "account.id"),
    paged("dns records list", zone + "/dns_records", "name", "type"),
    paged("workers list", account + "/workers/workers"),
    command("workers deployments list", account + "/workers/scripts/{script_name}/deployments"),
    command("workers versions get", account + "/workers/workers/{worker_id}/versions/{version_id}", "GET", ["include"]),
    paged("d1 list", account + "/d1/database"),
    command("d1 query", account + "/d1/database/{database_id}/query", "POST"),
    command("r2 objects list", account + "/r2/buckets/{bucket_name}/objects", "GET", ["prefix", "per_page"]),
    command("r2 buckets list", account + "/r2/buckets", "GET", ["cursor", "per_page"]),
    paged("queues list", account + "/queues"),
    command("queues consumers list", account + "/queues/{queue_id}/consumers"),
  ];
  if (options.emailRouting) commands.push(
    paged("email-routing rules list-account", scope + "/email/routing/rules"),
    command("email-routing settings get", zone + "/email/routing"),
    command("email-routing rules catch-all get", zone + "/email/routing/rules/catch_all"),
  );
  if (options.senderDomains) commands.push(command("email-sending subdomains list", zone + "/email/sending/subdomains"));
  if (options.darkAcceptance) commands.push(
    paged("zero-trust access applications list", apps),
    command("zero-trust access applications get", apps + "/{app_id}"),
    paged("zero-trust access policies list", policies),
    command("zero-trust access policies get", policies + "/{policy_id}"),
    command("r2 buckets lifecycle get", account + "/r2/buckets/{bucket_name}/lifecycle"),
  );
  return commands;
}

export const bootstrapCommands = [
  command("d1 create", account + "/d1/database", "POST"),
  command("r2 buckets create", account + "/r2/buckets", "POST"),
  command("queues create", account + "/queues", "POST"),
];

export function maildeskAccessOperations() {
  return [command("zero-trust access applications create", apps, "POST"),
    command("zero-trust access applications update", apps + "/{app_id}", "PUT"),
    command("zero-trust access policies create", policies, "POST"),
    command("zero-trust access policies update", policies + "/{policy_id}", "PUT")];
}

export function provisioningDiscoveryCommands(contracts: CommandContract[]) {
  return contracts.map(({ id }) => ({ purpose: id, performed: false, argv: ["cf", "schema", ...id.split(" ")] }));
}

export function inspectSchemas(contracts: CommandContract[], bin = cfExecutable()): string[] {
  const failures: string[] = [];
  for (const contract of contracts) {
    try {
      const { value } = cfJson(bin, ["schema", ...contract.id.split(" ")]);
      const params = Array.from(contract.path.matchAll(/\{([^}]+)\}/g), m => m[1]);
      if (!record(value) || value.httpMethod !== contract.method || value.path !== contract.path ||
          value.hasRequestBody !== (contract.method !== "GET") ||
          contract.id === "d1 query" && (!Array.isArray(value.requestBodyFields) ||
            !value.requestBodyFields.some((p: unknown) => record(p) && p.name === "sql" && p.type === "string")) ||
          !Array.isArray(value.pathParams) || value.pathParams.length !== params.length ||
          params.some(key => !value.pathParams.some((p: unknown) =>
            record(p) && p.name === key && p.required === true && p.type === "string")) ||
          !Array.isArray(value.queryParams) || value.queryParams.some((p: unknown) => !record(p) || p.required) ||
          contract.query.some(key => !value.queryParams.some((p: unknown) => record(p) && p.name === key))) {
        failures.push(`cf schema ${contract.id}: method, path or parameters changed`);
      }
    } catch { failures.push(`cf schema ${contract.id}: unavailable or malformed schema`); }
  }
  return failures;
}

export function discoverMaildeskAccess(installed: boolean, bin = cfExecutable()) {
  const failures = installed ? inspectSchemas(maildeskAccessOperations(), bin) : [];
  return { status: !installed ? "not_checked" : failures.length ? "incompatible" : "compatible",
    performed: false, account_authority_proven: false, ownership_verified: false, failures };
}

// A schema check admits command discovery only. Both the provisioning
// receipt and the deployment blueprint must carry the same ownership rules.
export function accessRequirements(accessSchemas: ReturnType<typeof discoverMaildeskAccess>) {
  return {
    schema_admission: accessSchemas,
    desired_state_path: "access.routing_health",
    required_read_capabilities: [
      "zero-trust access applications list",
      "zero-trust access applications get",
      "zero-trust access policies list",
      "zero-trust access policies get",
    ],
    ownership: {
      application_selector: ["application_name", "hostname"],
      managed_policy_selector: ["policy_name", "operator_group_id"],
      resolved_provider_ids: ["app_id", "policy_id"],
      authority: "one_owned_application_and_one_owned_policy_only",
    },
    admission: {
      application: {
        collection_read: "zero-trust access applications list",
        exact_match: ["application_name", "hostname"],
        create_when: "zero_exact_and_zero_overlapping_candidates",
        update_when: "one_exact_and_zero_overlapping_candidates",
        fail_closed: [
          "zero_exact_with_ambiguous_existing_candidates",
          "duplicate_exact_matches",
          "overlapping_name_or_hostname_selectors",
          "missing_resolved_app_id_for_update",
        ],
      },
      managed_policy: {
        collection_read: "zero-trust access policies list",
        exact_match: ["policy_name", "operator_group_id"],
        create_when: "zero_exact_and_zero_overlapping_candidates",
        update_when: "one_exact_and_zero_overlapping_candidates",
        fail_closed: [
          "zero_exact_with_ambiguous_existing_candidates",
          "duplicate_exact_matches",
          "overlapping_name_or_operator_group_selectors",
          "multiple_policies_satisfy_managed_identity",
          "missing_resolved_policy_id_for_update",
        ],
      },
    },
    preservation: {
      unrelated_applications: "outside_reconciliation_authority",
      unrelated_policies: "preserve_exact_bytes_semantics_and_order",
      collection_replacement: "forbidden",
      collection_deletion: "forbidden",
      required_prior_state: [
        "owned_application_full_snapshot",
        "owned_policy_full_snapshot",
        "unrelated_policy_content_hashes_in_order",
      ],
    },
    required_cf_operations: maildeskAccessOperations(),
    policy_scope: "account_reusable_requires_explicit_application_attachment",
    automatic_access_changes: false,
    mutation_proof: {
      retain: ["operation_id", "content_hash", "app_id", "policy_id", "prior_state_digest"],
      exact_id_readback: [
        "zero-trust access applications get:app_id",
        "zero-trust access policies get:app_id+policy_id",
      ],
      readiness_requires: [
        "desired_app_state_at_resolved_app_id",
        "desired_policy_state_at_resolved_app_id_and_policy_id",
        "unrelated_policy_content_hashes_and_order_unchanged",
      ],
      mismatch: "fail_closed",
    },
    identity_continuity: {
      equality: "byte_exact_provider_id",
      application_create: {
        source: "application_create.provider_result.app_id",
        must_equal: [
          "application_create.status.app_id",
          "application_create.rollback_target.app_id",
          "managed_policy.parent.app_id",
          "application_verification.selector.app_id",
          "application_verification.result.app_id",
        ],
      },
      application_update: {
        source: "application_admission.resolved_app_id",
        must_equal: [
          "application_update.prior_state.app_id",
          "application_update.plan.app_id",
          "application_update.review.app_id",
          "application_update.approval.app_id",
          "application_update.apply.app_id",
          "application_update.status.app_id",
          "application_update.rollback_target.app_id",
          "managed_policy.parent.app_id",
          "application_verification.selector.app_id",
          "application_verification.result.app_id",
        ],
      },
      policy_create: {
        parent_source: "retained_application.app_id",
        parent_must_equal: [
          "policy_create.plan.app_id",
          "policy_create.review.app_id",
          "policy_create.approval.app_id",
          "policy_create.apply.app_id",
          "policy_create.status.app_id",
          "policy_create.rollback_target.app_id",
          "policy_verification.selector.app_id",
          "policy_verification.result.app_id",
        ],
        source: "policy_create.provider_result.policy_id",
        must_equal: [
          "policy_create.status.policy_id",
          "policy_create.rollback_target.policy_id",
          "policy_verification.selector.policy_id",
          "policy_verification.result.policy_id",
        ],
      },
      policy_update: {
        source: "policy_admission.resolved_app_id+resolved_policy_id",
        must_equal: [
          "policy_update.prior_state.app_id+policy_id",
          "policy_update.plan.app_id+policy_id",
          "policy_update.review.app_id+policy_id",
          "policy_update.approval.app_id+policy_id",
          "policy_update.apply.app_id+policy_id",
          "policy_update.status.app_id+policy_id",
          "policy_update.rollback_target.app_id+policy_id",
          "policy_verification.selector.app_id+policy_id",
          "policy_verification.result.app_id+policy_id",
        ],
      },
      failure: {
        absent_or_unequal: "fail_closed",
        selector_equivalent_wrong_id: "reject",
        blocks: ["plan_ready", "live_mutation_ready", "post_apply_success", "edge_ready"],
      },
    },
    prohibited_bypasses: ["raw_http", "dashboard", "wrangler"],
  };
}
