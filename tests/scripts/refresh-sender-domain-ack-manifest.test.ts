import { expect, test } from "bun:test";
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { cfFixture, profileEnv, spawnSync } from "./cf-fixture";
import { senderDomainPlanRequest, senderDomainPlanManifestItem } from "../../scripts/cf-command-contract";

const root = resolve(import.meta.dir, "../..");
const domain = "tenant.example.com";
function refresh(override = "", allowed = true) {
  const {bin,log,dir} = cfFixture(override + `
if (cmd.startsWith("email-sending subdomains list ")) output([]);
if (cmd.startsWith("email-sending subdomains create ") && args.includes("--dry-run")) {
  output({command:"cf email-sending subdomains create",method:"POST",bodyKind:"json",
    url:"https://api.cloudflare.com/client/v4/zones/"+zone+"/email/sending/subdomains",body:{name:flag("--name")}});
}`);
  const plan = join(dir,"plan.json"), desired = join(dir,"desired.json"), out = join(dir,"manifest.json");
  writeFileSync(desired,JSON.stringify({project:{account_id_env:"CLOUDFLARE_ACCOUNT_ID"}, domains:[{name:domain}],
    sender:{mode:"cloudflare_email_service",candidate_domains:allowed?[domain]:[]}}));
  const action = {kind:"blocked",domain,blocked_by:"sender_domain_not_verified",plan_request:senderDomainPlanRequest(domain)};
  writeFileSync(plan,JSON.stringify({actions:[action,action]}));
  const result = spawnSync("bun",["--no-env-file","scripts/refresh-sender-domain-ack-manifest.ts","--plan",plan,
    "--desired-state",desired,"--out",out,"--cf",bin,"--json"],{cwd:root,encoding:"utf8",env:profileEnv("/missing")});
  return {result, log, out};
}

test("sender refresh scopes discovery and produces one reviewed preview per domain", () => {
  const {result, log, out} = refresh();
  expect(result.status,result.stderr).toBe(0);
  expect(JSON.parse(result.stdout)).toMatchObject({preview_count:1,failed_count:0,performed:false});
  const manifest = JSON.parse(readFileSync(out,"utf8"));
  expect(senderDomainPlanManifestItem(manifest.items[0])?.target).toBe(domain);
  expect(log().split("\n").filter(line=>line.includes(" create "))).toHaveLength(1);
  expect(log()).toContain("--dry-run --profile profile-example");
});

test("sender refresh rejects account, authorization, existing sender and preview drift", () => {
  for (const change of [
    'if (cmd.startsWith("accounts get ")) output({id:zone});',
    'if (cmd.startsWith("zones list ")) page([{id:zone,name:flag("--name"),account:{id:zone},status:"active"}]);',
    'if (cmd.startsWith("email-sending subdomains list ")) output([{name:"tenant.example.com"}]);',
    'if (cmd.includes(" create ")) output({method:"POST",url:"wrong"});',
    "",
  ]) {
    const {result, log, out} = refresh(change, Boolean(change));
    expect(result.status).toBe(1);
    expect(existsSync(out)).toBe(false);
    if (change.includes("accounts get")) expect(log()).not.toContain("zones list");
    if (!change.includes(" create ")) expect(log()).not.toContain(" create ");
  }
});
