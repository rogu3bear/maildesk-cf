import { describe, expect, test } from "bun:test";
import { collectGitCandidate } from "../../scripts/git-candidate";
import { chmodSync, mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { cfFixture, profileEnv, spawnSync } from "./cf-fixture";
import { APPROVED_AUDIT_EVENTS, APPROVED_RELAY_TABLES, POLICY_INVENTORY_SQL } from "../../scripts/cf-d1-evidence";
import { deploymentArtifactSha256 } from "../../scripts/worker-runtime-provenance";
import { qualifyCfModules, digest } from "../../scripts/worker-module-proof";
const root = resolve(import.meta.dir, "../..");

describe("Cloudflare CLI inventory", () => {
  test("a two-domain canary transaction stays partial against fourteen desired domains", () => {
    const dir = mkdtempSync(join(tmpdir(), "maildesk-coverage-canary-"));
    const fixture = createCoverageFixture(dir);
    const desired = JSON.parse(readFileSync(fixture.desiredPath, "utf8")) as Record<string, unknown>;
    const senderCandidateDomains = fixture.domains.slice(0, 4);
    desired.sender = {
      mode: "cloudflare_email_service",
      candidate_domains: senderCandidateDomains,
    };
    writeJson(fixture.desiredPath, desired);
    const { result, out, log } = runCoverageCollection(fixture, dir, { canary: true });

    expect(result.status).toBe(0);
    const evidence = JSON.parse(readFileSync(out, "utf8")) as {
      cf_readback: {
        transaction_complete: boolean;
        complete: boolean;
        coverage: {
          mode: string;
          profile: string;
          expected_domain_count: number;
          selected_domain_count: number;
          observed_domain_count: number;
          selected_scope_complete: boolean;
          desired_scope_complete: boolean;
          acceptance_complete: boolean;
        };
      };
      cf_maildesk: {
        edge_ready: boolean;
        domains: Record<string, { email_routing: string; catch_all: string }>;
        sender_domains?: Record<string, string>;
      };
      zones?: string[];
      email_routing?: Record<string, unknown>;
      dns_mx?: Record<string, unknown>;
      sender_domains?: Record<string, string>;
      inbound_proofs?: Record<string, unknown>;
      outbound_proofs?: Record<string, unknown>;
    };
    expect(evidence.cf_readback).toMatchObject({
      transaction_complete: true,
      complete: false,
      coverage: {
        mode: "canary",
        profile: "inventory_v1",
        expected_domain_count: 14,
        selected_domain_count: 2,
        observed_domain_count: 2,
        selected_scope_complete: true,
        desired_scope_complete: false,
        acceptance_complete: false,
      },
    });
    expect(evidence.cf_maildesk.edge_ready).toBe(false);
    const selectedDomains = fixture.domains.slice(0, 2);
    expect(evidence.zones).toEqual(selectedDomains);
    expect(Object.keys(evidence.email_routing ?? {})).toEqual(selectedDomains);
    expect(Object.keys(evidence.dns_mx ?? {})).toEqual(selectedDomains);
    expect(Object.keys(evidence.cf_maildesk.domains)).toEqual(selectedDomains);
    expect(Object.keys(evidence.cf_maildesk.sender_domains ?? {})).toEqual(
      senderCandidateDomains.filter((domain) => selectedDomains.includes(domain)),
    );
    const domainMaps = [
      evidence.email_routing ?? {},
      evidence.dns_mx ?? {},
      evidence.cf_maildesk.domains,
      evidence.cf_maildesk.sender_domains ?? {},
      evidence.sender_domains ?? {},
      evidence.inbound_proofs ?? {},
      evidence.outbound_proofs ?? {},
    ];
    for (const domain of fixture.domains.slice(2)) {
      expect(evidence.zones).not.toContain(domain);
      for (const domainMap of domainMaps) expect(domainMap[domain]).toBeUndefined();
    }
    for (const domain of senderCandidateDomains.filter((domain) => !selectedDomains.includes(domain))) {
      expect(evidence.cf_maildesk.sender_domains?.[domain]).toBeUndefined();
    }
    const zoneCalls = readFileSync(log, "utf8").split("\n")
      .filter((line) => line.startsWith("zones list"));
    expect(zoneCalls).toHaveLength(2);
    expect(readFileSync(log,"utf8")).not.toMatch(/d1 query|r2 objects list/);
    expect(statSync(out).mode & 0o777).toBe(0o600);

    const verification = spawnSync(
      "bun",
      [
        "run",
        "scripts/verify-maildesk.ts",
        "--",
        "--policy",
        fixture.policyPath,
        "--desired-state",
        fixture.desiredPath,
        "--evidence",
        out,
        "--json",
      ],
      { cwd: root, encoding: "utf8" },
    );
    expect(verification.status).toBe(0);
    const receipt = JSON.parse(verification.stdout) as {
      status: { live_evidence_present: boolean; edge_ready: boolean };
      gaps: Array<{ domain: string; readiness: string }>;
      rows: Array<{ domain: string; zone_held: string; role_aliases_wired: string }>;
    };
    expect(receipt.status).toMatchObject({ live_evidence_present: true, edge_ready: false });
    expect(receipt.gaps
      .filter((gap) => gap.readiness !== "local")
      .every((gap) => fixture.domains.slice(0, 2).includes(gap.domain))).toBe(true);
    for (const row of receipt.rows.filter((row) => fixture.domains.slice(2).includes(row.domain))) {
      expect(row.zone_held).toBe("not_checked");
      expect(row.role_aliases_wired).toBe("not_checked");
    }
  }, 20_000);

  test("canary scope excludes unselected Google Workspace and D1 proof domains", () => {
    const dir = mkdtempSync(join(tmpdir(), "maildesk-coverage-provider-scope-"));
    const fixture = createCoverageFixture(dir);
    const desired = JSON.parse(readFileSync(fixture.desiredPath, "utf8")) as {
      domains: Array<{ name: string; inbound_mx_provider: string }>;
    };
    desired.domains[0]!.inbound_mx_provider = "google_workspace";
    desired.domains[2]!.inbound_mx_provider = "google_workspace";
    writeJson(fixture.desiredPath, desired);



    const googleAdmin = join(dir, "google-admin-provider-scope");
    const cfLog = join(dir, "cf-provider-scope.log");
    const providerLog = join(dir, "provider-scope.log");
    const out = join(dir, "provider-scope.json");
    const cf = coverageCli(dir, cfLog);
    writeFileSync(
      googleAdmin,
      `#!/bin/sh
echo "$*" >> "$MAILDESK_TEST_PROVIDER_LOG"
printf '%s\n' '${JSON.stringify({ snapshot_captured_at: "2026-08-18T00:03:00.000Z", resources: [{ id: `workspace:group:inbox@${fixture.domains[0]}`, type: "workspace.group" }, { type: "workspace.group_membership", record: { email: "operator@example.com" } }] })}'
`,
      { mode: 0o755 },
    );
    chmodSync(googleAdmin, 0o755);

    const result = spawnSync(
      "bun",
      [
        "run",
        "scripts/collect-live-evidence.ts",
        "--",
        "--policy",
        fixture.policyPath,
        "--desired-state",
        fixture.desiredPath,
        "--scope-manifest",
        fixture.scopeManifestPath,
        "--cf",
        cf,
        "--google-admin",
        googleAdmin,
        "--out",
        out,
        "--no-resend",
      ],
      {
        cwd: root,
        encoding: "utf8",
        env: {
          ...process.env,
          ...profileEnv(cf),
          MAILDESK_TEST_CF_LOG: cfLog,
          MAILDESK_TEST_PROVIDER_LOG: providerLog,
          ...workerRuntimeFixtureEnv(),
        },
      },
    );

    expect(result.status).toBe(0);
    const providerCalls = readFileSync(providerLog, "utf8");
    expect(providerCalls).toContain(fixture.domains[0]!);
    expect(providerCalls).toContain(`inbox@${fixture.domains[0]}`);
    expect(providerCalls).not.toContain("founders@");
    expect(providerCalls).not.toContain(fixture.domains[1]!);
    expect(providerCalls).not.toContain(fixture.domains[2]!);
    const evidence = JSON.parse(readFileSync(out, "utf8")) as {
      google_workspace_groups?: Record<string, unknown>;
      inbound_proofs?: Record<string, unknown>;
      outbound_proofs?: Record<string, unknown>;
    };
    expect(Object.keys(evidence.google_workspace_groups ?? {})).toEqual([fixture.domains[0]!]);
    expect(Object.keys(evidence.inbound_proofs ?? {})).toEqual([]);
    expect(Object.keys(evidence.outbound_proofs ?? {})).toEqual([]);
  }, 20_000);

  test("canary scope rejects Resend's account-global domain listing before execution", () => {
    const dir = mkdtempSync(join(tmpdir(), "maildesk-coverage-resend-scope-"));
    const fixture = createCoverageFixture(dir);
    const desired = JSON.parse(readFileSync(fixture.desiredPath, "utf8")) as Record<string, unknown>;
    desired.sender = { mode: "resend", candidate_domains: fixture.domains.slice(0, 2) };
    writeJson(fixture.desiredPath, desired);
    const resend = join(dir, "resend");
    const resendLog = join(dir, "resend.log");
    writeFileSync(resend, `#!/bin/sh\necho "$*" >> "$MAILDESK_TEST_RESEND_LOG"\n`, { mode: 0o755 });
    chmodSync(resend, 0o755);

    const result = spawnSync(
      "bun",
      [
        "run",
        "scripts/collect-live-evidence.ts",
        "--",
        "--policy",
        fixture.policyPath,
        "--desired-state",
        fixture.desiredPath,
        "--scope-manifest",
        fixture.scopeManifestPath,
        "--wrangler",
        "/bin/false",
        "--out",
        join(dir, "resend-scope.json"),
      ],
      {
        cwd: root,
        encoding: "utf8",
        env: {
          ...process.env,
          PATH: `${dir}:${process.env.PATH ?? ""}`,
          MAILDESK_TEST_RESEND_LOG: resendLog,
        },
      },
    );

    expect(result.status).toBe(1);
    expect(result.stderr).toContain("Resend domain listing is account-global");
    expect(() => readFileSync(resendLog, "utf8")).toThrow();
  });


  test("full inventory uses a fixed D1 query, keeps R2 metadata separate and never invents mail receipts", () => {
    const dir = mkdtempSync(join(tmpdir(),"maildesk-inventory-"));
    const fixture = createCoverageFixture(dir);
    // Keep the full-scope case small. The canary exercises the larger inventory.
    writeJson(fixture.desiredPath, JSON.parse(readFileSync(resolve(root,"config/desired-state.example.json"),"utf8")));
    const {result, out, log} = runCoverageCollection(fixture,dir);
    const receipt = JSON.parse(readFileSync(out,"utf8"));
    expect(result.status, JSON.stringify(receipt.cf_readback.receipts.filter((r:any) => !r.ok))).toBe(0);
    expect(receipt.cf_readback).toMatchObject({complete:false,transaction_complete:true,
      coverage:{acceptance_complete:false,desired_scope_complete:true}});
    expect(receipt.cf_maildesk).toMatchObject({edge_ready:false, mail_ready:false, policy_object_digest:"unavailable_metadata_only"});
    expect(receipt.cf_maildesk.storage.queue).toBe("ok");
    expect(receipt.d1.audit_event_counts.inbound_email_accepted).toBe(0);
    expect(receipt.cf_maildesk.worker_deployments.relay_router.artifact_bytes_verified).toBe(false);
    for (const key of ["inbound_proofs","outbound_proofs","active_policy"]) expect(receipt[key]).toBeUndefined();
    expect(JSON.stringify(receipt)).not.toContain("sensitive-output");
    const calls = readFileSync(log,"utf8");
    expect(calls).toContain("d1 query ");
    expect(calls).toContain("r2 objects list --bucket-name maildesk-cf-policy --prefix config/policy/");
    expect(calls).not.toMatch(/r2 objects get|detail_json|raw_mime|--execute|--force/);
    expect((calls.match(/workers versions get/g) ?? []).length).toBe(3);
  },20000);

  test("the dark profile records unproved surfaces and refuses metadata-only deployment identity", () => {
    const dir = mkdtempSync(join(tmpdir(),"maildesk-dark-"));
    const fixture = createCoverageFixture(dir);
    writeJson(fixture.desiredPath, JSON.parse(readFileSync(resolve(root,"config/desired-state.example.json"),"utf8")));
    // Previously recorded consumer responses used the older aliases.
    const override = 'if(cmd.startsWith("queues consumers list")) output([{type:"worker",script_name:"maildesk-cf-relay-outbound",settings:{batch_size:1,max_concurrency:1,max_retries:5,dead_letter_queue:"maildesk-cf-relay-dlq"}}]);';
    const {result, out} = runCoverageCollection(fixture,dir,{profile:"dark_acceptance_v1",override});
    const evidence = JSON.parse(readFileSync(out,"utf8"));
    expect(result.status).toBe(0);
    expect(evidence.cf_readback.coverage.missing_acceptance_surfaces).toContain("worker_deployment_identity");
    expect(evidence.cf_readback.coverage.acceptance_complete).toBe(false);
    expect(evidence.cf_maildesk.workers.relay_router).toBe("not_checked");
    expect(evidence.cf_readback.coverage.missing_capability_ids).toEqual([]);
    expect(evidence.cf_readback.coverage.successful_acceptance_surfaces).toContain("r2_spool_lifecycle");
    expect(evidence.cf_readback.coverage.missing_acceptance_surfaces).toContain("access_policies");
    expect(evidence.cf_maildesk.dark_inventory).toEqual({ application: "matched", policy_attachment: "matched", spool_lifecycle: "matched" });
    expect(JSON.stringify(evidence)).not.toContain("sensitive-output");
  },20000);

  for (const [name, override] of [
    ["wrong application", 'if(cmd.startsWith("zero-trust access applications get ")) output({id:zone});'],
    ["duplicate policy", 'if(cmd.startsWith("zero-trust access policies list ")) page([policy,policy]);'],
    ["incomplete lifecycle", 'if(cmd.startsWith("r2 buckets lifecycle get ")) output({});'],
  ]) test("dark inventory rejects " + name, () => {
    const dir = mkdtempSync(join(tmpdir(),"maildesk-dark-invalid-"));
    const fixture = createCoverageFixture(dir);
    writeJson(fixture.desiredPath, JSON.parse(readFileSync(resolve(root,"config/desired-state.example.json"),"utf8")));
    const { result, out } = runCoverageCollection(fixture,dir,{profile:"dark_acceptance_v1",override});
    const evidence = JSON.parse(readFileSync(out,"utf8"));
    expect(result.status).toBe(1);
    expect(evidence.cf_readback.transaction_complete).toBe(false);
    expect(evidence.cf_readback.coverage.failed_capability_ids).toHaveLength(1);
    expect(JSON.stringify(evidence)).not.toContain("sensitive-output");
  },20000);

  for (const [label, body] of [
    ["second zone denied", 'if (flag("--name")==="zone02.example.com") { console.error("sensitive-output"); process.exit(1); }'],
    ["wrong account", 'if(cmd.startsWith("accounts get")) output({id:zone});'],
    ["wrong zone owner", 'if(cmd.startsWith("zones list")) page([{name:flag("--name"),account:{id:zone},status:"active",id:zone}]);'],
    ["legacy envelope", 'if(cmd.startsWith("zones list")) output({ok:true,result:[]});'],
    ["truncated page", 'if(cmd.startsWith("email-routing rules list-account")) output([],{count:0,total_count:2});'],
    ["absent pagination", 'if(cmd.startsWith("email-routing rules list-account")) output([]);'],
    ["malformed rule", 'if(cmd.startsWith("email-routing rules list-account")) page([{enabled:true}]);'],
    ["invalid settings", 'if(cmd.startsWith("email-routing settings")) output({enabled:"yes"});'],
    ["invalid catch-all", 'if(cmd.startsWith("email-routing rules catch-all")) output(null);'],
    ["incomplete cursor", 'if(cmd.startsWith("r2 buckets list")) output([],{cursor:"next"});'],
    ["conflicting consumer", 'if(cmd.startsWith("queues consumers list")) output([{type:"worker",script:"one",script_name:"two",dead_letter_queue:"dlq",settings:{batch_size:1,max_concurrency:1,max_retries:5}}]);'],
    ["D1 read error", 'if(cmd.startsWith("d1 query")) output([{success:false,results:[]}]);'],
    ["wrong object", 'if(cmd.startsWith("r2 objects list")) output([{key:"wrong"}]);'],
  ]) test("preserves an incomplete read without leaking output for " + label, () => {
    const dir = mkdtempSync(join(tmpdir(),"maildesk-cf-failure-"));
    const fixture = createCoverageFixture(dir);
    const full = label === "conflicting consumer" || label === "D1 read error" || label === "wrong object";
    if (full) writeJson(fixture.desiredPath, JSON.parse(readFileSync(resolve(root,"config/desired-state.example.json"),"utf8")));
    const {result,out,log} = runCoverageCollection(fixture,dir,{canary:!full,override:body});
    const raw = readFileSync(out,"utf8");
    expect(result.status).toBe(1);
    const receipt = JSON.parse(raw).cf_readback;
    expect(receipt).toMatchObject({complete:false,transaction_complete:false});
    expect(receipt.receipts.some((r:any) => r.ok === false && r.error_code)).toBe(true);
    if (label === "wrong account") expect(readFileSync(log,"utf8")).not.toContain("zones list");
    expect(raw+result.stdout+result.stderr).not.toContain("sensitive-output");
  },20000);

  test("no explicit profile keeps even an available cf executable idle", () => {
    const {bin,dir,log} = cfFixture();
    const out = join(dir,"evidence.json");
    const r = spawnSync("bun",["--no-env-file","scripts/collect-live-evidence.ts","--out",out],
      {cwd:root,encoding:"utf8",env:{...profileEnv(bin),MAILDESK_CF_PROFILE:""}});
    expect(r.status).toBe(1);
    expect(JSON.parse(readFileSync(out,"utf8")).cf_readback.attempted).toBe(false);
    expect(log).toThrow();
  });

  test("module comparison checks decoded content, version continuity and unproved static assets", () => {
    const id = "11111111-1111-4111-8111-111111111111";
    const module = {name:"worker.js",content_type:"application/javascript+module"};
    const version = { id, main_module:module.name, modules:[{...module,content_base64:"YQ=="}]};
    const local = {has_static_assets:false,has_source_maps:false,
      manifest:{schema_version:1 as const,main_module:module.name,modules:[{...module,sha256:digest("a"),byte_count:1}]}};
    expect(qualifyCfModules(local,version,id,id).artifact_bytes_verified).toBe(true);
    expect(qualifyCfModules({...local,has_static_assets:true},version,id,id).artifact_bytes_verified).toBe(false);
    expect(() => qualifyCfModules(local,version,id,"different")).toThrow();
    for (const content_base64 of ["Yg==","YQ=!"]) expect(() => qualifyCfModules(local,
      {...version,modules:[{...module,content_base64}]},id,id)).toThrow();
  });
});

function writeJson(path: string, value: unknown) {
  writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`);
}

function createCoverageFixture(dir: string) {
  const domains = Array.from({ length: 14 }, (_, index) =>
    `zone${String(index + 1).padStart(2, "0")}.example.com`
  );
  const desiredPath = join(dir, "desired-state.json");
  const policyPath = join(dir, "policy.json");
  const scopeManifestPath = join(dir, "scope-manifest.json");
  const desired = JSON.parse(
    readFileSync(resolve(root, "config/desired-state.example.json"), "utf8"),
  ) as Record<string, unknown>;
  desired.domains = domains.map((name) => ({
    name,
    role_aliases: ["inbox"],
    personal_aliases: [],
    catch_all: false,
    inbound_mx_provider: "cloudflare_email_routing",
  }));
  desired.sender = { mode: "disabled", candidate_domains: [] };
  writeJson(desiredPath, desired);
  writeJson(policyPath, {
    default_reply_mode: "role_first",
    domains: Object.fromEntries(domains.map((domain) => [domain, {
      role_aliases: {
        inbox: {
          operators: ["operator@example.com"],
          reply_identity: `inbox@${domain}`,
          allowed_reply_identities: [`inbox@${domain}`],
        },
      },
      personal_aliases: {},
    }])),
  });
  writeJson(scopeManifestPath, {
    schema_version: 1,
    mode: "canary",
    profile: "inventory_v1",
    domains: domains.slice(0, 2),
  });
  return { domains, desiredPath, policyPath, scopeManifestPath };
}

function workerRuntimeFixtureEnv(): Record<string, string> {
  const head = collectGitCandidate(root).candidate.head;
  return {
    MAILDESK_TEST_HEAD: head,
    MAILDESK_TEST_ROUTER_ARTIFACT: deploymentArtifactSha256(root, "wrangler.mail-router.toml"),
    MAILDESK_TEST_OUTBOUND_ARTIFACT: deploymentArtifactSha256(root, "wrangler.mail-outbound.toml"),
    MAILDESK_TEST_HEALTH_ARTIFACT: deploymentArtifactSha256(root, "wrangler.routing-health.toml"),
  };
}


function coverageCli(dir: string, log: string, override = "") {
  const sha = "a".repeat(64);
  const key = `config/policy/${sha}.json`;
  const row = { active: sha, object_key: key, revision_key: key, projection_policy:sha, desired:sha, projection:sha,
    expected_domain_count:1, expected_route_count:1, projected_domain_count:1, projected_route_count:1,
    ...Object.fromEntries(APPROVED_RELAY_TABLES.map(k => ["table_"+k, 1])),
    ...Object.fromEntries(APPROVED_AUDIT_EVENTS.map(k => ["audit_"+k, 0])) };
  return cfFixture(`
const policy = {id:"33333333-3333-4333-8333-333333333333",name:"maildesk-routing-health-operators",
  decision:"allow",include:[{group:{id:"44444444-4444-4444-8444-444444444444"}}],exclude:[],require:[]};
const app = {id:"55555555-5555-4555-8555-555555555555",type:"self_hosted",name:"maildesk-routing-health",
  domain:"routing-health.example.com",policies:[{id:policy.id}],aud:"sensitive-output"};
${override}
if(cmd.startsWith("zero-trust access applications list ")) page([app]);
if(cmd.startsWith("zero-trust access applications get "+app.id+" ")) output(app);
if(cmd.startsWith("zero-trust access policies list ")) page([policy]);
if(cmd.startsWith("zero-trust access policies get "+policy.id+" ")) output(policy);
if(cmd.startsWith("r2 buckets lifecycle get maildesk-cf-relay-spool ")) output({
  rules:[{id:"expire-relay-spool-7d",enabled:true,conditions:{prefix:"relay-spool/"},
    deleteObjectsTransition:{condition:{type:"Age",maxAge:604800}}}]});
const db = "11111111-1111-4111-8111-111111111111";
const version = "22222222-2222-4222-8222-222222222222";
const worker = flag("--worker");
const env = process.env;
const names = {"maildesk-cf-router":env.MAILDESK_TEST_ROUTER_ARTIFACT,
  "maildesk-cf-relay-outbound":env.MAILDESK_TEST_OUTBOUND_ARTIFACT,"maildesk-cf-routing-health":env.MAILDESK_TEST_HEALTH_ARTIFACT};
const annotations = {"workers/message":"source="+env.MAILDESK_TEST_HEAD+" artifact-sha256="+names[worker]};
if (cmd.startsWith("workers list ")) page(Object.keys(names).map(name=>({name})));
if (cmd.startsWith("email-sending subdomains list ")) output([{name:"zone01.example.com",status:"verified"}]);
if (cmd.startsWith("d1 list ")) page([{uuid:db,name:"maildesk-cf-relay-db"}]);
if (cmd.startsWith("queues list ")) page([{queue_id:"q",queue_name:"maildesk-cf-relay-jobs"},{queue_id:"d",queue_name:"maildesk-cf-relay-dlq"}]);
if (cmd.startsWith("r2 buckets list ")) output({buckets:[{name:"maildesk-cf-policy"},{name:"maildesk-cf-relay-spool"}]},{cursor:""});
if (cmd.startsWith("queues consumers list --queue-id q ")) output([{type:"worker",script:"maildesk-cf-relay-outbound",
  dead_letter_queue:"maildesk-cf-relay-dlq",settings:{batch_size:1,max_concurrency:1,max_retries:5}}]);
if (cmd.startsWith("workers deployments list ") && names[worker]) output({deployments:[{annotations,versions:[{version_id:version,percentage:100}]}]});
if (cmd.startsWith("workers versions get "+version+" ") && names[worker]) {
  const bindings = [{type:"d1",id:db,name:"DB"}];
  if (worker.endsWith("health")) bindings.push({name:"ASSETS",type:"assets"});
  else bindings.push({name:"EMAIL",type:"send_email"},{name:"POLICY_STORE",type:"r2_bucket",bucket_name:"maildesk-cf-policy"},
    {name:"RELAY_SPOOL",type:"r2_bucket",bucket_name:"maildesk-cf-relay-spool"});
  if (worker.endsWith("router")) bindings.push({type:"queue",name:"MAIL_JOBS",queue_name:"maildesk-cf-relay-jobs"});
  output({id:version,annotations,bindings,main_module:"index.js",author_email:"sensitive-output"});
}
if (cmd.startsWith("d1 query "+db+" ") && flag("--sql") === ${JSON.stringify(POLICY_INVENTORY_SQL)}) output([{success:true,results:[${JSON.stringify(row)}]}]);
if (cmd.startsWith("r2 objects list ")) output([{key:flag("--prefix"),etag:"sensitive-output"}],{is_truncated:false});
`,dir,log).bin;
}

function runCoverageCollection(fixture: ReturnType<typeof createCoverageFixture>,dir:string,
    options:{canary?: boolean; profile?: string; override?: string} = {}) {
  const out = join(dir,"evidence.json");
  const log = join(dir,"calls.log");
  const cf = coverageCli(dir, log, options.override);
  const result = spawnSync("bun", ["--no-env-file", "scripts/collect-live-evidence.ts",
    "--cf",cf,"--policy",fixture.policyPath,"--desired-state",fixture.desiredPath,"--out",out,
    ...(options.canary ? ["--scope-manifest",fixture.scopeManifestPath] : []),
    ...(options.profile ? ["--acceptance-profile",options.profile] : [])], {
    cwd:root, encoding:"utf8",env:{...profileEnv(cf),...workerRuntimeFixtureEnv(),MAILDESK_ACCESS_OPERATOR_GROUP_ID:"44444444-4444-4444-8444-444444444444",GOOGLE_ADMIN_BIN:"",MAILDESK_READYZ_URL:""},
  });
  return {result,out,log};
}
