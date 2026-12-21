import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { cfError, cfExecutable, cfProfile, checkedAccount } from "./cf-profile-contract";
import { CF_COMMAND_CONTRACT_VERSION, isSenderDomainPlanRequest } from "./cf-command-contract";
import { previewSender, senderState } from "./cf-sender";
import { digestCanonical } from "./operation-context";

function main() {
  const root = resolve(import.meta.dir, "..");
  const args = process.argv.slice(2);
  const arg = (key: string) => args.includes(key) ? args[args.indexOf(key) + 1] : undefined;
  const planPath = arg("--plan") ?? "var/maildesk-proof-plan.json";
  const output = arg("--out") ?? "var/proof/maildesk-sender-domain-plan-manifest.local.json";
  const { desired } = senderState(root, arg("--desired-state"));
  const proof = JSON.parse(readFileSync(resolve(root, planPath), "utf8"));
  const ctx = checkedAccount(cfExecutable(arg("--cf")), cfProfile(arg("--profile")), desired.project);
  if (!Array.isArray(proof.actions)) throw new Error("CF_PLAN_INVALID");
  const targets = new Set<string>();
  for (const action of proof.actions) {
    if (action.kind !== "blocked" || action.blocked_by !== "sender_domain_not_verified") continue;
    if (!isSenderDomainPlanRequest(action.plan_request) ||
        action.domain !== action.plan_request.target.zone_name) throw new Error("CF_PLAN_INVALID");
    targets.add(action.domain);
  }
  const items = [...targets].sort().map(domain => previewSender(ctx, desired, domain));
  const manifest = { schema_version: CF_COMMAND_CONTRACT_VERSION, items };
  const file = resolve(root, output);
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const temp = file + "." + crypto.randomUUID();
  writeFileSync(temp, JSON.stringify(manifest, null, 2) + "\n", { mode: 0o600, flag: "wx" });
  renameSync(temp, file);
  console.log(JSON.stringify({ plan_path: planPath, manifest_path: output, manifest_sha256: digestCanonical(manifest),
    preview_count: items.length, plan_ready_count: items.length, failed_count: 0, performed: false }));
}

if (import.meta.main) try { main(); } catch (error) { console.error(cfError(error)); process.exit(1); }
