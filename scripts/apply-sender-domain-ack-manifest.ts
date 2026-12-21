import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { cfError, cfExecutable, cfProfile, checkedAccount } from "./cf-profile-contract";
import { CF_COMMAND_CONTRACT_VERSION, senderDomainPlanManifestItem, type SenderDomainPlanManifestItem } from "./cf-command-contract";
import { createSender, previewSender, senderState } from "./cf-sender";
import { digestCanonical } from "./operation-context";
import { inheritedBuildStdio } from "./inherited-build-stdio";

function main() {
  const root = resolve(import.meta.dir, "..");
  const args = process.argv.slice(2);
  const arg = (key: string) => args.includes(key) ? args[args.indexOf(key) + 1] : undefined;
  const execute = args.includes("--execute");
  const manifestPath = arg("--manifest") ?? "var/proof/maildesk-sender-domain-plan-manifest.local.json";
  if (execute && !args.includes("--confirm-plan")) throw new Error("CF_CONFIRM_PLAN_REQUIRED");
  const limit = args.includes("--all") ? Infinity : Number(arg("--limit") ?? (execute ? "1" : Infinity));
  if (args.includes("--limit") && (!Number.isSafeInteger(limit) || limit < 1)) throw new Error("CF_LIMIT_INVALID");
  const manifest = JSON.parse(readFileSync(resolve(root, manifestPath), "utf8"));
  if (manifest.schema_version !== CF_COMMAND_CONTRACT_VERSION || !Array.isArray(manifest.items)) throw new Error("CF_MANIFEST_INVALID");
  const hash = digestCanonical(manifest);
  const targets = new Set<string>();
  const ready = (manifest.items as unknown[]).map(raw => {
    const item = senderDomainPlanManifestItem(raw);
    if (!item || targets.has(item.target)) throw new Error("CF_MANIFEST_INVALID");
    targets.add(item.target);
    return item;
  }).filter(item => !arg("--domain") || arg("--domain") === item.target).slice(0, limit);
  const applied: string[] = [];
  if (execute) {
    if (!ready.length || hash !== arg("--manifest-sha256")) throw new Error("CF_REVIEWED_MANIFEST_REQUIRED");
    if (ready.length > 1 && !args.includes("--confirm-bulk-plan")) throw new Error("CF_BULK_CONFIRMATION_REQUIRED");
    const bin = cfExecutable(arg("--cf"));
    const profile = cfProfile(arg("--profile"));
    const { desired, file } = senderState(root, arg("--desired-state"));
    const preflight = spawnSync("bun", ["run", "preflight:production"], { cwd: root,
      env: { ...process.env, CF_BIN: bin, MAILDESK_DESIRED_STATE_PATH: file,
        ...(profile && profile !== "@token" ? { MAILDESK_CF_PROFILE: profile } : {}) }, stdio: inheritedBuildStdio() });
    if (preflight.status !== 0) throw new Error("CF_PRODUCTION_PREFLIGHT_FAILED");
    const ctx = checkedAccount(bin, profile, desired.project);
    for (const item of ready) {
      if (!item.plan_expires_at || Date.parse(item.plan_expires_at) <= Date.now() ||
          digestCanonical(previewSender(ctx, desired, item.target, item.plan_expires_at)) !== digestCanonical(item)) {
        throw new Error("CF_PREVIEW_DRIFT");
      }
      // Account and zone reads can outlast the preview.
      if (Date.parse(item.plan_expires_at) <= Date.now()) throw new Error("CF_PREVIEW_EXPIRED");
      // A lost response can mean the provider already acted. Preserve the
      // attempt before issuing the command. Never automatically replay it.
      const dir = resolve(root, "var/proof/sender-attempts");
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      const marker = resolve(dir, digestCanonical([ctx.account, item.zone_id, item.target]).slice(7));
      try {
        writeFileSync(marker, JSON.stringify({ hash, operation_id: item.operation_id }), { flag: "wx", mode: 0o600 });
        createSender(ctx, item);
      } catch { throw new Error("CF_SENDER_RECONCILE_REQUIRED"); }
      applied.push(item.target);
    }
  }
  const summary = {
    mode: execute ? "execute" : "dry_run", manifest_path: manifestPath, manifest_sha256: hash,
    requested_domain: arg("--domain") ?? null, ready_count: ready.length, executed_count: applied.length,
    dry_run_count: execute ? 0 : ready.length,
    results: ready.map((item: SenderDomainPlanManifestItem) => ({
      domain: item.target, operation_id: item.operation_id, capability_id: item.capability_id,
      status: execute ? "executed" : "dry_run", plan_expires_at: item.plan_expires_at,
    })),
  };
  if (arg("--out")) {
    const file = resolve(root, arg("--out")!);
    mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
    writeFileSync(file, JSON.stringify(summary) + "\n", { mode: 0o600, flag: "wx" });
  }
  console.log(JSON.stringify(summary, null, 2));
}

if (import.meta.main) try { main(); } catch (error) { console.error(cfError(error)); process.exit(1); }
