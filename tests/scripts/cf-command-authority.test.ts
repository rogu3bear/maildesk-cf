import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { isSenderDomainPlanRequest, senderDomainPlanRequest,
  senderDomainPlanManifestItem, planLifecycle } from "../../scripts/cf-command-contract";
import { planManifestItem } from "./cf-fixture";

test("sender requests bind the exact domain and current command contract", () => {
  const domain = "roles.example.com";
  const request = senderDomainPlanRequest(domain);
  expect(isSenderDomainPlanRequest(request)).toBe(true);
  for (const change of [{schema_version: 2}, {body: {name:"example.net"}}, {capability_id: "delete"},
    {target:{zone_name:domain, sending_subdomain_name:"example.net"}}, {zone_binding:{exact_name:"example.net"}}]) {
    expect(isSenderDomainPlanRequest({...request,...change})).toBe(false);
  }
  expect(planLifecycle(domain).readback).toEqual(["cf","email-sending","subdomains","list","--zone",domain]);
});

test("local preview digests bind scope and expiry and reject old plans", () => {
  const valid = planManifestItem("example.com");
  expect(senderDomainPlanManifestItem(valid)).toEqual(valid);
  const expiry = Date.parse(valid.plan_expires_at);
  expect(senderDomainPlanManifestItem(valid, expiry - 900_001)).toBeNull();
  expect(senderDomainPlanManifestItem(valid, expiry - 900_000)).toEqual(valid);
  expect(senderDomainPlanManifestItem(valid, expiry)).toBeNull();
  for (const change of [{schema_version:2},{account_id:"c".repeat(32)},{target:"example.net"},{profile_id:"another"},
    {plan_expires_at:undefined},{plan_expires_at:"2000-01-01"},{operation_id:"different"},{performed:true},{evidence_hashes:[]}]) {
    expect(senderDomainPlanManifestItem({...valid,...change})).toBeNull();
  }
});

test("all public setup and read entrypoints use the same official CLI adapter", () => {
  for (const name of ["collect-live-evidence", "provision-email-routing", "preflight",
    "apply-sender-domain-ack-manifest", "refresh-sender-domain-ack-manifest", "check-maildesk-closeout"]) {
    const source = readFileSync(resolve(import.meta.dir, "../../scripts", name + ".ts"), "utf8");
    expect(source).toContain("./cf-profile-contract");
    expect(source).not.toMatch(/\["(?:call|plans|catalog|doctor|resolve)"/);
  }
});
