import { spawnSync as spawn } from "node:child_process";
import { inheritedBuildStdio } from "../../scripts/inherited-build-stdio";
import { join } from "node:path";
import { writeFileSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { digestCanonical } from "../../scripts/operation-context";
import { maildeskAccessOperations, maildeskReadContracts, bootstrapCommands } from "../../scripts/cf-schema";

export const account = "a".repeat(32);
export const zone = "b".repeat(32);
export function profileEnv(bin: string) {
  return { ...process.env, CF_BIN: bin, MAILDESK_CF_PROFILE: "profile-example", CLOUDFLARE_ACCOUNT_ID: account,
    MAILDESK_CF_AUTH: "", CLOUDFLARE_API_TOKEN: "", CLOUDFLARE_ZONE_ID: "" };
}

const fixtureExpiry = new Date(Date.now() + 600_000).toISOString();
export function planManifestItem(target: string, _exampleId?: string) {
  const binding = { schema_version: 3, ok: true, performed: false,
    capability_id: "email-sending subdomains create", profile_id: "profile-example",
    account_id: account, zone_id: zone, target, evidence_hashes: ["sha256:" + "b".repeat(64), "sha256:" + "c".repeat(64)],
    plan_expires_at: fixtureExpiry };
  const hash = digestCanonical(binding);
  return { ...binding, operation_id: hash, plan_content_hash: hash };
}

export function cfFixture(source = "", dir = mkdtempSync(join(tmpdir(), "maildesk-cf-")), logPath = join(dir, "cf.log")) {
  const bin = join(dir, "cf");
  writeFileSync(bin, `#!${process.execPath}
import {appendFileSync} from "node:fs";
const args = process.argv.slice(2);
const cmd = args.join(" ");
const account = ${JSON.stringify(account)}, zone = ${JSON.stringify(zone)};
const flag = name => args.includes(name) ? args[args.indexOf(name)+1] : null;
const output = (value, info) => {
  if (info !== undefined) console.error("result_info: " + JSON.stringify(info));
  console.log(JSON.stringify(value)); process.exit(0);
};
const page = (records) => {
  const page = Number(flag("--page")), per_page = Number(flag("--per-page"));
  if (!page || !per_page) process.exit(2);
  const rows = records.slice((page-1)*per_page, page*per_page);
  output(rows, {page, per_page, count: rows.length, total_count: records.length});
};
appendFileSync(${JSON.stringify(logPath)}, cmd + "\\n");
if (process.env.CLOUDFLARE_ACCOUNT_ID !== account || flag("--profile") !== "profile-example") process.exit(2);
${source}
if (cmd.startsWith("accounts get ")) output({id:account});
if (cmd.startsWith("zones list ") && flag("--account-id") === account)
  page([{id:zone, account:{id:account}, name:flag("--name"), status:"active"}]);
if (flag("--zone") === zone) {
  if (cmd.startsWith("email-routing settings get ")) output({enabled:true});
  if (cmd.startsWith("email-routing rules list-account ")) page([]);
  if (cmd.startsWith("email-routing rules catch-all get ")) output({enabled:false, actions:[{type:"drop"}]});
  if (cmd.startsWith("dns records list ")) page([{type:"MX",name:flag("--name"),content:"route1.mx.cloudflare.net"}]);
}
process.exit(3);
`, { mode: 0o700 });
  return { bin, log: () => readFileSync(logPath, "utf8"), dir };
}

// Fast local stand-in for repeated preflight subprocesses. Independent tests
// exercise specific known schemas and reject changes to their fields.
export function schemaDispatcher() {
  const contracts = [...maildeskReadContracts({ emailRouting: true, senderDomains: true, darkAcceptance: true }),
    ...maildeskAccessOperations(), ...bootstrapCommands];
  return 'case "$*" in\n' + contracts.map(c => {
    const schema = { httpMethod: c.method, path: c.path, hasRequestBody: c.method !== "GET",
      pathParams: [...c.path.matchAll(/\{([^}]+)\}/g)].map(m => ({ name: m[1], required: true, type: "string" })),
      requestBodyFields: c.id === "d1 query" ? [{ name: "sql", type: "string" }] : [],
      queryParams: c.query.map(name => ({ name, required: false })) };
    return `"schema ${c.id}") printf '%s\\n' '${JSON.stringify(schema)}'; exit 0 ;;`;
  }).join("\n") + "\nesac";
}

export const spawnSync: typeof spawn = ((cmd: string, args: string[], options: any) =>
  spawn(cmd, args, { ...options, stdio: inheritedBuildStdio() })) as typeof spawn;
