import { Database } from "bun:sqlite";
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { expect, test } from "bun:test";
import { APPROVED_AUDIT_EVENTS, APPROVED_RELAY_TABLES, decodeD1Evidence, decodePolicyObjectDigest, decodeCfQuery, POLICY_INVENTORY_SQL } from "../../scripts/cf-d1-evidence";
const sha = "a".repeat(64), other = "b".repeat(64), key = `config/policy/${sha}.json`;
function projection() { return { adapter: "workspace_d1_evidence_v1", success: true, database_id: "db", body_returned: false, provider_output_retained: false, evidence: {
  schema_version: 1, body_returned: false, active_policy_digest: `sha256:${sha}`, immutable_policy_object_key: key, revision_r2_key: key,
  projection_policy_sha256: `sha256:${sha}`, desired_state_digest: `sha256:${sha}`, semantic_projection_digest: `sha256:${sha}`,
  expected_domain_count: 0, projected_domain_count: 0, expected_route_count: 0, projected_route_count: 0,
  approved_schema_present: true, approved_table_presence: Object.fromEntries(APPROVED_RELAY_TABLES.map(name => [name, true])), audit_event_counts: Object.fromEntries(APPROVED_AUDIT_EVENTS.map(name => [name, 0])),
} }; }
test("valid empty counts remain distinguishable from unavailable or malformed evidence", () => {
  expect(decodeD1Evidence(projection(), "db")?.d1.audit_event_counts.inbound_email_accepted).toBe(0);
  for (const value of [null, {}, { ...projection(), success: false }, { ...projection(), body_returned: true }, { ...projection(), evidence: {} }]) expect(decodeD1Evidence(value, "db")).toBeNull();
  expect(decodeD1Evidence(projection(), "other-db")).toBeNull();
});
test("independent policy mismatches stay visible and no mail receipt is inferred", () => {
  const value = projection(); value.evidence.revision_r2_key = `config/policy/${other}.json`; value.evidence.projection_policy_sha256 = `sha256:${other}`;
  const decoded = decodeD1Evidence(value, "db");
  expect(decoded?.active_policy.revision_r2_key).not.toBe(decoded?.active_policy.active_policy_r2_key);
  expect(decoded?.active_policy.projection_policy_sha256).not.toBe(decoded?.active_policy.active_policy_sha256);
  expect(decoded).not.toHaveProperty("inbound_proofs"); expect(decoded).not.toHaveProperty("outbound_proofs");
});
test("R2 digest must bind exact account bucket key and body-free success", () => {
  const value = { success: true, result: { schema_version: 1, account_id: "account", bucket_name: "bucket", object_key: key, sha256: `sha256:${sha}`, byte_count: 12, etag: "etag", body_returned: false } };
  expect(decodePolicyObjectDigest(value, "account", "bucket", key)).toBe(sha);
  expect(decodePolicyObjectDigest(value, "wrong-account", "bucket", key)).toBeNull();
  expect(decodePolicyObjectDigest(value, "account", "wrong-bucket", key)).toBeNull();
  expect(decodePolicyObjectDigest(value, "account", "bucket", `config/policy/${other}.json`)).toBeNull();
  expect(decodePolicyObjectDigest({ ...value, success: false }, "account", "bucket", key)).toBeNull();
});

test("the fixed inventory SELECT runs on the migrated database without writing or returning mail", () => {
  const db = new Database(":memory:");
  try {
    const dir = resolve(import.meta.dir, "../../migrations");
    for (const file of readdirSync(dir).filter(f => f.endsWith(".sql")).sort()) {
      db.exec(readFileSync(resolve(dir, file), "utf8"));
    }
    db.run("INSERT INTO policy_revisions (policy_sha256,r2_object_key,expected_domain_count,expected_route_count) VALUES (?,?,0,0)", [sha,key]);
    db.run("INSERT INTO runtime_state (singleton,active_policy_sha256,active_policy_r2_key) VALUES (1,?,?)", [sha,key]);
    for (const name of ["active_policy_sha256","active_desired_state_sha256","active_projection_sha256"]) {
      db.run("INSERT INTO policy_projection_state (key,value) VALUES (?,?)", [name,sha]);
    }
    db.exec("PRAGMA query_only=ON");
    const results = db.query(POLICY_INVENTORY_SQL).all();
    const decoded = decodeCfQuery([{ success: true, results }], "db");
    expect(decoded?.d1.tables).toEqual([...APPROVED_RELAY_TABLES]);
    expect(decoded?.active_policy.active_policy_sha256).toBe(sha);
    expect(decoded?.d1.audit_event_counts.inbound_email_accepted).toBe(0);
    expect(decodeCfQuery([{ success: true, results: [...results,...results] }], "db")).toBeNull();
  } finally {
    db.close();
  }
});
