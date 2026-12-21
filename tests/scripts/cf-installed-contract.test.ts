import { expect, test } from "bun:test";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { spawnSync, schemaDispatcher, account } from "./cf-fixture";
import { inspectSchemas, maildeskReadContracts } from "../../scripts/cf-schema";

const root = resolve(import.meta.dir, "../..");
function fake(body: string) {
  const dir = mkdtempSync(join(tmpdir(), "maildesk-schema-"));
  const bin = join(dir, "cf");
  const log = join(dir, "log");
  writeFileSync(bin, `#!/bin/sh
echo "$*" >> ${JSON.stringify(log)}
${body}
exit 2
`, { mode: 0o700 });
  return { bin, log };
}

test("installed discovery only invokes cf schema and rejects unsupported calls", () => {
  for (const ok of [true, false]) {
    const { bin, log } = fake((ok ? "" : 'if [ "$*" = "schema d1 list" ]; then exit 2; fi\n') + schemaDispatcher());
    const r = spawnSync("bun", ["--no-env-file", "scripts/check-cf-provisioning.ts",
      "--desired-state", "config/desired-state.example.json", "--installed", "--installed-access",
      "--cf", bin, "--json"], { cwd: root, encoding: "utf8", env: { ...process.env, CF_BIN: "/missing" } });
    expect(r.status).toBe(ok ? 0 : 1);
    const calls = readFileSync(log, "utf8").trim().split("\n");
    expect(calls.every(line => line.startsWith("schema "))).toBe(true);
    for (const cmd of ["schema d1 list", "schema d1 query", "schema email-routing rules list-account",
      "schema queues consumers list", "schema r2 buckets create"]) expect(calls).toContain(cmd);
    if (!ok) { expect(r.stderr).toContain("cf schema d1 list"); continue; }
    const result = JSON.parse(r.stdout);
    expect(result.status).toEqual({ provisioning_contract_ready: true, installed_read_contract_ready: true, live_mutation_ready: false });
    expect(result.cf_handoff.access_capability_contract.schema_admission).toMatchObject({
      status: "compatible", performed: false, account_authority_proven: false, ownership_verified: false });
  }
});

test("read discovery rejects wrong method, selector, required input and broadened request body", () => {
  const d1 = maildeskReadContracts({ emailRouting: false, senderDomains: false, darkAcceptance: false }).find(c => c.id === "d1 list")!;
  const schema = { httpMethod: "GET", path: "/accounts/{account_id}/d1/database", hasRequestBody: false,
    pathParams: [{name: "account_id", type: "string", required: true}], queryParams: [{name:"page"}, {name:"per_page"}] };
  for (const diff of [{}, { httpMethod: "POST" }, { path: "/accounts" }, { pathParams: [] },
    { queryParams: [{name:"page",required:true},{name:"per_page"}] }, {hasRequestBody:true}]) {
    const { bin } = fake(`echo '${JSON.stringify({...schema,...diff})}'; exit 0`);
    expect(inspectSchemas([d1], bin)).toHaveLength(Object.keys(diff).length ? 1 : 0);
  }
});

test("bootstrap previews bind each of the six resources and reject target substitution", () => {
  for (const redirect of [false, true]) {
    const { bin, log } = fake(`
case "$*" in
  "d1 create --name "*--dry-run) command="cf d1 create"; path=d1/database; body="{\\"name\\":\\"$4\\"}" ;;
  "r2 buckets create --name "*--dry-run) command="cf r2 buckets create"; path=r2/buckets; body="{\\"name\\":\\"$5\\",\\"storageClass\\":\\"Standard\\"}" ;;
  "queues create --queue-name "*--dry-run) command="cf queues create"; path=queues; body="{\\"queue_name\\":\\"$4\\"}" ;;
  *) exit 1 ;;
esac
printf '{"command":"%s","url":"https://api.cloudflare.com/client/v4/accounts/%s/%s","method":"POST","bodyKind":"json","body":%s}' "$command" "${redirect ? "wrong" : account}" "$path" "$body"
exit 0`);
    const r = spawnSync("bun", ["--no-env-file", "scripts/compile-dark-plan.ts", "--preview-bootstrap", "--cf", bin],
      { cwd: root, encoding: "utf8", env: { ...process.env, CLOUDFLARE_ACCOUNT_ID: account } });
    expect(r.status, r.stderr).toBe(redirect ? 1 : 0);
    if (redirect) expect(r.stdout).toBe("");
    else {
      const plan = JSON.parse(r.stdout);
      expect(plan.performed).toBe(false);
      expect(plan.plan_sets[0].children.every((c: any) => /^[a-f0-9]{64}$/.test(c.preview_sha256))).toBe(true);
      expect(readFileSync(log,"utf8").trim().split("\n")).toHaveLength(6);
      expect(r.stdout).not.toContain(account);
    }
  }
});
