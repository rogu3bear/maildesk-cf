import { expect, test } from "bun:test";
import { refreshRouteStatuses, ROUTE_STATUS_INPUT_SQL, ROUTE_STATUS_REFRESH_PAGE_SIZE } from "../../workers/shared/status-store";
import { activateFixture, relayRuntime, testPolicy } from "../helpers/relay-runtime";

function manyRoutes() {
  const policy = structuredClone(testPolicy);
  const roles = policy.domains["example.com"]!.role_aliases;
  for (let index = 0; index < ROUTE_STATUS_REFRESH_PAGE_SIZE * 2; index++) {
    roles[`role${String(index).padStart(3, "0")}`] = structuredClone(roles.support!);
  }
  return policy;
}

test("full reconciliation advances through bounded pages without omitting routes", async () => {
  const f = await relayRuntime(99, manyRoutes());
  try {
    let nextCursor: string | null = null;
    const seen = new Set<string>();
    const counts: number[] = [];
    do {
      const page = await refreshRouteStatuses(f.env, Date.now(), { afterRouteId: nextCursor ?? undefined });
      counts.push(page.refreshed);
      expect(page.refreshed).toBeLessThanOrEqual(ROUTE_STATUS_REFRESH_PAGE_SIZE);
      nextCursor = page.nextCursor;
      if (nextCursor) { expect(seen.has(nextCursor)).toBe(false); seen.add(nextCursor); }
    } while (nextCursor);
    expect(counts).toEqual([32, 32, 1]);
    expect(f.db.query("SELECT count(*) AS n FROM route_status_projection").get()).toEqual({ n: 65 });
  } finally { f.db.close(); }
});

test("explicit scope touches only the selected route and an empty scope does no work", async () => {
  const f = await relayRuntime(99, manyRoutes());
  try {
    const queries: string[] = [];
    f.d1.before = (sql) => { queries.push(sql); };
    expect(await refreshRouteStatuses(f.env, Date.now(), { routeIds: [] })).toEqual({ refreshed: 0, nextCursor: null });
    expect(queries).toEqual([]);
    const page = await refreshRouteStatuses(f.env, Date.now(), { routeIds: ["route:example.com:support"] });
    expect(page).toEqual({ refreshed: 1, nextCursor: null });
    expect(queries.filter((sql) => sql === ROUTE_STATUS_INPUT_SQL)).toHaveLength(1);
    expect(f.db.query("SELECT route_id FROM route_status_projection").all()).toEqual([{ route_id: "route:example.com:support" }]);
    await expect(refreshRouteStatuses(f.env, Date.now(), { routeIds: Array.from({ length: 33 }, (_, i) => `route:example.com:${i}`) }))
      .rejects.toThrow("scope is invalid");
  } finally { f.db.close(); }
});

test("paged delivery history preserves chronological ties and older-policy recovery", async () => {
  const f = await relayRuntime(99, manyRoutes());
  const routeId = "route:example.com:support";
  const olderPolicy = "d".repeat(64);
  try {
    // Different timestamp spellings for the same instant, with IDs in
    // reverse order from insertion. The previous table scan chose the first.
    const instant = "2026-04-21T00:00:00Z";
    const sameInstant = "2026-04-20T20:00:00-04:00";
    f.db.run("UPDATE inbound_deliveries SET received_at=? WHERE id='inbound:one'", [sameInstant]);
    f.db.run(`INSERT INTO reply_relays(id, token_sha256, thread_id, route_id, external_recipient, reply_identity, expires_at)
      SELECT 'relay:two', ?, thread_id, route_id, external_recipient, reply_identity, expires_at
      FROM reply_relays WHERE id='relay:one'`, ["e".repeat(64)]);
    f.db.run(`INSERT INTO inbound_deliveries(id, fingerprint_sha256, relay_id, thread_id, route_id, policy_sha256, received_at, status)
      SELECT 'inbound:aaa', ?, 'relay:two', thread_id, route_id, policy_sha256, ?, 'failed'
      FROM inbound_deliveries WHERE id='inbound:one'`, ["f".repeat(64), instant]);

    const insertDelivery = f.db.query(`INSERT INTO delivery_only_deliveries
      (id, fingerprint_sha256, route_id, policy_sha256, recipient_count, received_at, status)
      VALUES (?, ?, ?, ?, 1, ?, ?)`);
    insertDelivery.run("z", "1".repeat(64), routeId, f.policySha, sameInstant, "provider_accepted");
    insertDelivery.run("a", "2".repeat(64), routeId, f.policySha, instant, "failed");
    insertDelivery.run("newer-stale", "3".repeat(64), routeId, olderPolicy, "2026-04-22", "pending");
    const neighborId = "route:example.com:role063";
    insertDelivery.run("neighbor", "6".repeat(64), neighborId, f.policySha, instant, "failed");

    const status = f.db.query(ROUTE_STATUS_INPUT_SQL);
    const page = status.all(f.policySha, "route:example.com:role062", null);
    expect(page).toEqual([
      expect.objectContaining({ route_id: neighborId, delivery_only_status: "failed" }),
      expect.objectContaining({
        route_id: routeId, inbound_status: "provider_accepted", delivery_only_status: "provider_accepted",
      }),
    ]);
    expect(status.get(f.policySha, "", JSON.stringify([routeId]))).toEqual(page[1]);

    f.db.run(`INSERT INTO delivery_only_recipient_deliveries
      (delivery_id, recipient_ref, delivery_message_id, delivery_payload_r2_key, delivery_payload_sha256)
      VALUES ('newer-stale', ?, 'recipient', 'payload', ?)`, ["4".repeat(64), "5".repeat(64)]);
    const expected = {
      route_id: routeId, inbound_status: "provider_accepted", delivery_only_status: "recovery_required", delivery_only_pending: 1,
    };
    expect(status.get(f.policySha, "", JSON.stringify([routeId]))).toMatchObject(expected);
    expect(status.all(f.policySha, "route:example.com:role062", null)).toEqual([
      page[0], expect.objectContaining(expected),
    ]);
  } finally { f.db.close(); }
});

test("a bounded refresh keeps generation fencing and whole-policy parity", async () => {
  const f = await relayRuntime();
  const scope = { routeIds: ["route:example.com:support"] };
  try {
    await activateFixture(f);
    f.d1.before = (sql) => {
      if (!sql.startsWith("INSERT INTO route_status_projection")) return;
      f.d1.before = undefined;
      f.db.run("UPDATE route_reply_authorizations SET status='revoked',revoked_at=CURRENT_TIMESTAMP,revocation_receipt_sha256=?", ["f".repeat(64)]);
    };
    expect((await refreshRouteStatuses(f.env, Date.now(), scope)).refreshed).toBe(0);
    expect(f.db.query("SELECT count(*) AS n FROM route_status_projection").get()).toEqual({ n: 0 });
    expect((await refreshRouteStatuses(f.env, Date.now(), scope)).refreshed).toBe(1);
    f.db.run("UPDATE alias_routes SET local_part='substituted' WHERE id='route:example.com:support'");
    expect((await refreshRouteStatuses(f.env, Date.now(), scope)).refreshed).toBe(0);
  } finally { f.db.close(); }
});

test("ingress and queue work refresh only their durable affected route", async () => {
  const f = await relayRuntime(99, manyRoutes());
  try {
    await f.admitCanary();
    expect(await f.ingress(await f.signedReply())).toBeUndefined();
    expect(f.db.query("SELECT route_id FROM route_status_projection").all()).toEqual([{ route_id: "route:example.com:support" }]);
    f.db.run("DELETE FROM route_status_projection");
    await f.consume();
    expect(f.db.query("SELECT route_id FROM route_status_projection").all()).toEqual([{ route_id: "route:example.com:support" }]);
    expect(f.sends).toHaveLength(1);
    const read = f.db.query("SELECT projection_json FROM route_status_projection").get() as { projection_json: string };
    expect(JSON.parse(read.projection_json).reply_outcome).toBe("provider_accepted");
  } finally { f.db.close(); }
});

test("status refresh failure cannot replay an unknown send or change Queue acknowledgment", async () => {
  const f = await relayRuntime();
  try {
    await f.admitCanary();
    await f.ingress(await f.signedReply());
    f.faults.providerAfter = true;
    f.d1.before = (sql) => { if (sql === ROUTE_STATUS_INPUT_SQL) throw new Error("status read unavailable"); };
    expect(await f.consume()).toEqual({ acked: 1, retries: 0 });
    expect(await f.consume()).toEqual({ acked: 1, retries: 0 });
    expect(f.sends).toHaveLength(1);
    expect(f.db.query("SELECT status FROM relay_attempts").get()).toEqual({ status: "recovery_required" });
  } finally { f.db.close(); }
});
