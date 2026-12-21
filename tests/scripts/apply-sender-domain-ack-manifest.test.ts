import { expect, test } from "bun:test";
import { mkdtempSync, writeFileSync } from "node:fs";
import { resolve, join } from "node:path";
import { tmpdir } from "node:os";
import { planManifestItem, spawnSync, cfFixture, account, zone, profileEnv } from "./cf-fixture";
import { digestCanonical } from "../../scripts/operation-context";

const root = resolve(import.meta.dir,"../..");
const item = planManifestItem("tenant.example.com");
function apply(items: unknown[], args: string[] = []) {
  const path = join(mkdtempSync(join(tmpdir(),"maildesk-sender-")),"manifest.json");
  writeFileSync(path,JSON.stringify({schema_version:3,items}));
  return spawnSync("bun",["--no-env-file","scripts/apply-sender-domain-ack-manifest.ts","--manifest",path,
    "--cf","/missing/never-execute","--json",...args],{cwd:root,encoding:"utf8"});
}

test("default inspection is offline and execution requires explicit confirmation and reviewed bytes", () => {
  const dry = apply([item]);
  expect(JSON.parse(dry.stdout)).toMatchObject({executed_count:0,dry_run_count:1,
    manifest_sha256:digestCanonical({schema_version:3,items:[item]})});
  expect(apply([item],["--execute"]).stderr).toContain("CF_CONFIRM_PLAN_REQUIRED");
  expect(apply([item],["--execute","--confirm-plan","--manifest-sha256","wrong"]).stderr).toContain("CF_REVIEWED_MANIFEST_REQUIRED");
  const items = [item,planManifestItem("other.example.com")];
  const hash = digestCanonical({schema_version:3,items});
  expect(apply(items,["--all","--confirm-plan","--execute","--manifest-sha256",hash]).stderr).toContain("CF_BULK_CONFIRMATION_REQUIRED");
  for (const invalid of [[item,item], [{...item,target:"other.example.com"}], [{...item,performed:true}]]) {
    expect(apply(invalid).status).toBe(1);
  }
});

test("provider submission must be followed by exact readback, including on a zero exit", () => {
  for (const observed of [true,false]) {
    const { bin, log } = cfFixture(`
if (cmd.startsWith("email-sending subdomains create ")) output({name:flag("--name")});
if (cmd.startsWith("email-sending subdomains list ")) output(${observed ? '[{name:"tenant.example.com"}]' : '[]'});`);
    // Run the real adapter in an isolated process so a developer's token
    // never competes with the named fixture profile.
    const run = spawnSync("bun", ["--no-env-file", "-e", `
      import { createSender } from "./scripts/cf-sender";
      createSender({bin:process.env.CF_BIN, profile:"profile-example", account:"${account}"},
        ${JSON.stringify({...item,zone_id:zone})});
    `], { cwd: root, encoding: "utf8", env: profileEnv(bin) });
    expect(run.status).toBe(observed ? 0 : 1);
    if (!observed) expect(run.stderr).toContain("CF_SENDER_RECONCILE_REQUIRED");
    expect(log().trim().split("\n")).toHaveLength(2);
  }
});
