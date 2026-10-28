import { expect, test } from "bun:test";
import { mkdtempSync, chmodSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { FixtureDeferredWork, LocalOAuthBoundary, type LocalOAuthStore } from "../helpers/local-oauth-boundary";
import { reserveDisposableOAuthOwner } from "../helpers/disposable-oauth-owner";
import { fixture, MemoryKV, origin, resource } from "../helpers/mcp-oauth-fixture";

const turn = () => new Promise(resolve => setTimeout(resolve, 0));
function latch() { let resolve!: () => void; const promise = new Promise<void>(r => { resolve = r; }); return { promise, resolve }; }
async function attach(boundary: LocalOAuthBoundary, raw: MemoryKV) {
  const directory = mkdtempSync(join(process.env.MAILDESK_FIXTURE_TEST_ROOT ?? tmpdir(), "maildesk-store-")); chmodSync(directory, 0o700);
  const owner = reserveDisposableOAuthOwner(directory, { runId: crypto.randomUUID(), namespaceId: raw.namespaceId,
    sourceHead: "0".repeat(40), artifactSha256: "0".repeat(64) });
  owner.openNamespace(); owner.registerMemoryStore(raw as unknown as LocalOAuthStore);
  await boundary.attachEmptyStore(raw as unknown as LocalOAuthStore, owner); return owner;
}
async function local() {
  const boundary = new LocalOAuthBoundary({ endsAt: Date.now() + 60_000 });
  const f = await fixture({ boundary, skipRegistration: true });
  boundary.openRegistration(Date.now() + 30_000); await f.bootstrap();
  return { ...f, boundary };
}
type Local = Awaited<ReturnType<typeof local>>;
async function code(f: Local) {
  const response = await f.approve(await f.consent()); expect(response.status).toBe(302);
  return new URL(response.headers.get("location")!).searchParams.get("code")!;
}
function refresh(f: Local, token: string) {
  return f.fetch("/oauth/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: token, client_id: f.clientId, resource }) });
}
function revokeToken(f: Local, token: string) {
  return f.fetch("/oauth/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ token, token_type_hint: "access_token", client_id: f.clientId }) });
}
async function revokeGrant(f: Local) {
  await f.admin(async api => { const grants = await api.listUserGrants(f.subject);
    const target = grants.items.find(grant => grant.clientId === f.clientId); expect(target).toBeDefined();
    await api.revokeGrant(target!.id, f.subject);
  });
}
function pauseRead(f: Local, prefix: string) {
  const entered = latch(), release = latch(), original = f.kv.get.bind(f.kv); let count = 0;
  f.kv.get = async (key, options) => {
    const value = await original(key, options);
    if (key.startsWith(prefix)) { count++; if (count === 1) { entered.resolve(); await release.promise; } }
    return value;
  };
  return { entered: entered.promise, release: release.resolve, count: () => count, restore: () => { release.resolve(); f.kv.get = original; } };
}
async function cleanup(f: Local) { await f.boundary.close(); expect(f.sends).toHaveLength(0); expect(f.jobs).toHaveLength(0); f.db.close(); }

test("local registration is closed by default, one attempt is serialized, and the window cannot reset", async () => {
  const boundary = new LocalOAuthBoundary({ endsAt: Date.now() + 60_000 });
  const f = await fixture({ boundary, skipRegistration: true });
  try {
    expect((await f.register()).response.status).toBe(503); expect(f.kv.rows.size).toBe(0);
    boundary.openRegistration(Date.now() + 30_000);
    const results = await Promise.all([f.register(), f.register()]);
    expect(results.map(result => result.response.status)).toEqual([201, 503]);
    expect([...f.kv.rows.keys()].filter(key => key.startsWith("client:"))).toHaveLength(1);
    expect(() => boundary.openRegistration(Date.now() + 30_000)).toThrow();
  } finally { await boundary.close(); f.db.close(); }
});

test("a rejected registration consumes the sole attempt without granting access", async () => {
  const boundary = new LocalOAuthBoundary({ endsAt: Date.now() + 60_000 });
  const f = await fixture({ boundary, skipRegistration: true });
  try {
    boundary.openRegistration(Date.now() + 30_000);
    expect((await f.register("https://unapproved.example.org/callback")).response.status).toBe(400);
    expect((await f.register()).response.status).toBe(503); expect(f.kv.rows.size).toBe(0);
    expect((await f.fetch("/mcp", { method: "POST", body: "{}" })).status).toBe(401);
  } finally { await boundary.close(); f.db.close(); }
});

for (const secondDecision of ["approve", "deny"]) test(`concurrent approval and ${secondDecision} have one local outcome`, async () => {
  const f = await local(); let held: ReturnType<typeof pauseRead> | undefined;
  try {
    const page = await f.consent(); held = pauseRead(f, "transaction:");
    const first = f.approve(page); await held.entered;
    const second = secondDecision === "approve" ? f.approve(page) : f.fetch("/authorize", { method: "POST",
      headers: { origin, cookie: page.cookie, "content-type": "application/x-www-form-urlencoded", "cf-access-jwt-assertion": await f.login() },
      body: new URLSearchParams({ handle: page.handle, decision: "deny" }) });
    await turn(); expect(held.count()).toBe(1); held.release();
    const results = await Promise.all([first, second]); expect(results[0]!.status).toBe(302); expect(results[1]!.status).toBeGreaterThanOrEqual(400);
    expect([...f.kv.rows.keys()].filter(key => key.startsWith("grant:"))).toHaveLength(1);
  } finally { held?.restore(); await cleanup(f); }
});

test("wrong browser cookie leaves the legitimate consent usable", async () => {
  const f = await local();
  try { const page = await f.consent(); expect((await f.approve(page, undefined, "operator-one", "")).status).toBe(400);
    expect((await f.approve(page)).status).toBe(302);
  } finally { await cleanup(f); }
});

test("a denial that enters first cannot be overtaken by queued approval", async () => {
  const f = await local(); let held: ReturnType<typeof pauseRead> | undefined;
  try {
    const page = await f.consent(); held = pauseRead(f, "transaction:");
    const denied = f.fetch("/authorize", { method: "POST", headers: { origin, cookie: page.cookie,
      "content-type": "application/x-www-form-urlencoded", "cf-access-jwt-assertion": await f.login() },
      body: new URLSearchParams({ handle: page.handle, decision: "deny" }) });
    await held.entered; const approved = f.approve(page); held.release();
    const results = await Promise.all([denied, approved]); expect(results[0]!.status).toBe(302);
    expect(new URL(results[0]!.headers.get("location")!).searchParams.get("error")).toBe("access_denied");
    expect(results[1]!.status).toBe(403); expect([...f.kv.rows.keys()].some(key => key.startsWith("grant:"))).toBe(false);
  } finally { held?.restore(); await cleanup(f); }
});

test("wrong verifier on an unused code does not burn legitimate redemption", async () => {
  const f = await local(); let client;
  try { const value = await code(f); expect((await f.exchange(value, "wrong")).response.status).toBe(400);
    const result = await f.exchange(value); expect(result.response.status).toBe(200);
    client = await f.connect(result.data.access_token, true); expect((await client.listTools()).tools).toHaveLength(2);
  } finally { await client?.close(); await cleanup(f); }
});

test("simultaneous code redemption is serialized and replay revokes the first session", async () => {
  const f = await local(); let held: ReturnType<typeof pauseRead> | undefined;
  try {
    const value = await code(f); held = pauseRead(f, "grant:");
    const first = f.exchange(value); await held.entered; const second = f.exchange(value);
    await turn(); expect(held.count()).toBe(1); held.release();
    const results = await Promise.all([first, second]); expect(results.map(result => result.response.status)).toEqual([200, 400]);
    await expect(f.connect(results[0]!.data.access_token, true)).rejects.toThrow();
    expect((await refresh(f, results[0]!.data.refresh_token)).status).toBe(400);
    const fresh = await f.grant(); const client = await f.connect(fresh.access_token, true); await client.close();
  } finally { held?.restore(); await cleanup(f); }
});

test("sequential used-code replay with a wrong verifier preserves provider revocation semantics", async () => {
  const f = await local(); let client;
  try { const token = await f.grant(); client = await f.connect(token.access_token, true);
    expect((await client.listTools()).tools).toHaveLength(2);
    expect((await f.exchange(token.code, "wrong")).response.status).toBe(400);
    await expect(client.listTools()).rejects.toThrow(); expect((await refresh(f, token.refresh_token)).status).toBe(400);
  } finally { await client?.close(); await cleanup(f); }
});

test("refresh completes before queued whole-grant administration, then old and new tokens are denied", async () => {
  const f = await local(); let held: ReturnType<typeof pauseRead> | undefined;
  try {
    const token = await f.grant(); held = pauseRead(f, "grant:"); const renewed = refresh(f, token.refresh_token); await held.entered;
    let adminEntered = false; const removed = f.admin(async api => { adminEntered = true;
      const grants = await api.listUserGrants(f.subject); await api.revokeGrant(grants.items[0]!.id, f.subject); });
    await turn(); expect(adminEntered).toBe(false); held.release();
    const result = await renewed; expect(result.status).toBe(200); const next = await result.json() as any; await removed;
    await expect(f.connect(token.access_token, true)).rejects.toThrow(); await expect(f.connect(next.access_token, true)).rejects.toThrow();
    expect((await refresh(f, next.refresh_token)).status).toBe(400);
    expect((await f.admin(api => api.listUserGrants(f.subject))).items).toHaveLength(0);
  } finally { held?.restore(); await cleanup(f); }
});

test("token-only revocation allows a legitimate refresh, then whole-grant removal denies both", async () => {
  const f = await local(); let client;
  try {
    const token = await f.grant(); const results = await Promise.all([revokeToken(f, token.access_token), refresh(f, token.refresh_token)]);
    expect(results.map(result => result.status)).toEqual([200, 200]); const next = await results[1]!.json() as any;
    await expect(f.connect(token.access_token, true)).rejects.toThrow(); client = await f.connect(next.access_token, true);
    expect((await client.listTools()).tools).toHaveLength(2); await revokeGrant(f);
    await expect(client.listTools()).rejects.toThrow(); expect((await refresh(f, next.refresh_token)).status).toBe(400);
  } finally { await client?.close(); await cleanup(f); }
});

test("replacement and client administration revoke earlier grants without resetting registration", async () => {
  const f = await local(); let client;
  try { const first = await f.grant(), next = await f.grant(); await expect(f.connect(first.access_token, true)).rejects.toThrow();
    client = await f.connect(next.access_token, true); await f.admin(api => api.deleteClient(f.clientId));
    await expect(client.listTools()).rejects.toThrow(); expect((await refresh(f, next.refresh_token)).status).toBe(401);
    expect((await f.register()).response.status).toBe(503);
  } finally { await client?.close(); await cleanup(f); }
});

test("a lost write receipt closes the local instance, retaining data and the spent attempt", async () => {
  const boundary = new LocalOAuthBoundary({ endsAt: Date.now() + 60_000 }); const f = await fixture({ boundary, skipRegistration: true });
  try { boundary.openRegistration(Date.now() + 30_000); const original = f.kv.put.bind(f.kv);
    f.kv.put = async (...args) => { await original(...args); throw new Error("synthetic_lost_write_receipt"); };
    expect((await f.register()).response.status).toBe(503); expect(f.kv.rows.size).toBe(1);
    expect(boundary.snapshot().state).toBe("uncertain"); expect((await f.register()).response.status).toBe(503);
    expect(() => boundary.openRegistration(Date.now() + 30_000)).toThrow();
    const replacement = new LocalOAuthBoundary({ endsAt: Date.now() + 60_000 });
    await expect(replacement.attachEmptyStore(f.kv as unknown as LocalOAuthStore, f.owner)).rejects.toThrow("namespace_owner_mismatch");
  } finally { await boundary.close(); f.db.close(); }
});

test("registered deferred writes finish before the next operation and late writes are refused", async () => {
  const boundary = new LocalOAuthBoundary({ endsAt: Date.now() + 60_000 }), raw = new MemoryKV(); await attach(boundary, raw);
  const started = latch(), release = latch(); let escaped!: LocalOAuthStore, secondEntered = false;
  const first = boundary.run(async operation => { escaped = operation.store(raw as unknown as LocalOAuthStore);
    operation.executionContext().waitUntil((async () => { started.resolve(); await release.promise; await escaped.put("synthetic", "value"); })());
    return "complete";
  });
  await started.promise; const second = boundary.run(async () => { secondEntered = true; expect(raw.rows.has("synthetic")).toBe(true); });
  await turn(); expect(secondEntered).toBe(false); release.resolve(); expect(await first).toBe("complete"); await second;
  await expect(escaped.put("late", "forbidden")).rejects.toThrow(); expect(raw.rows.has("late")).toBe(false);
  expect(boundary.snapshot().state).toBe("uncertain"); await boundary.close();
});

test("cumulative record and write limits apply to parallel storage calls", async () => {
  const boundary = new LocalOAuthBoundary({ endsAt: Date.now() + 60_000, maxRecords: 2 }), raw = new MemoryKV();
  await attach(boundary, raw);
  await expect(boundary.run(async operation => { const kv = operation.store(raw as unknown as LocalOAuthStore);
    await Promise.all([kv.put("one", "1"), kv.put("two", "2"), kv.put("three", "3")]);
  })).rejects.toThrow();
  expect(raw.rows.size).toBe(2); expect(boundary.snapshot().state).toBe("uncertain"); await boundary.close();
});

test("a failed deferred write withholds the outcome and every subsequent admission", async () => {
  const boundary = new LocalOAuthBoundary({ endsAt: Date.now() + 60_000 }), raw = new MemoryKV();
  await attach(boundary, raw);
  const original = raw.put.bind(raw);
  raw.put = async (...args) => { await original(...args); throw new Error("synthetic_deferred_ack_lost"); };
  await expect(boundary.run(async operation => {
    operation.executionContext().waitUntil(operation.store(raw as unknown as LocalOAuthStore).put("retained", "uncertain"));
    return "must_be_withheld";
  })).rejects.toThrow();
  expect(raw.rows.has("retained")).toBe(true); expect(boundary.snapshot().state).toBe("uncertain");
  await expect(boundary.run(async () => "must_not_start")).rejects.toThrow(); await boundary.close();
});

test("a deferred rejection without an error value still fails closed", async () => {
  const deferred = new FixtureDeferredWork(); deferred.waitUntil(Promise.reject(undefined));
  await expect(deferred.drain()).rejects.toThrow(); deferred.finish();
});

test("wall-clock rollback cannot extend the local lease or registration window", async () => {
  let wall = 1_000, monotonic = 0;
  const boundary = new LocalOAuthBoundary({ now: () => wall, monotonicNow: () => monotonic, endsAt: 2_000 });
  boundary.openRegistration(1_500); wall = 500; monotonic = 501;
  const response = await boundary.dispatch(new Request(origin + "/oauth/register"), async () => new Response("must_not_register"));
  expect(response.status).toBe(503); expect(boundary.snapshot().registrationSpent).toBe(false);
  monotonic = 1_001; await expect(boundary.run(async () => "must_not_start")).rejects.toThrow(); await boundary.close();
});

test("byte, queue and request budgets bound actual admitted work", async () => {
  const boundary = new LocalOAuthBoundary({ endsAt: Date.now() + 60_000, maxWriteBytes: 5, maxQueued: 1, maxRequests: 2 }), raw = new MemoryKV();
  await attach(boundary, raw); const entered = latch(), release = latch();
  const first = boundary.run(async () => { entered.resolve(); await release.promise; }); await entered.promise;
  await expect(boundary.run(async () => "queue_overflow")).rejects.toThrow(); release.resolve(); await first;
  await expect(boundary.run(async operation => operation.store(raw as unknown as LocalOAuthStore).put("key", "too_large"))).rejects.toThrow();
  expect(raw.rows.size).toBe(0); expect(boundary.snapshot().state).toBe("uncertain"); await boundary.close();
  const exhausted = new LocalOAuthBoundary({ endsAt: Date.now() + 60_000, maxRequests: 1 });
  await exhausted.run(async () => "one"); await expect(exhausted.run(async () => "two")).rejects.toThrow(); await exhausted.close();
});

test("closing or lease expiry withholds results and drains started writes without reopening", async () => {
  let now = 1_000; const boundary = new LocalOAuthBoundary({ now: () => now, endsAt: 2_000 }), raw = new MemoryKV();
  await attach(boundary, raw); const entered = latch(), release = latch(), original = raw.put.bind(raw);
  raw.put = async (...args) => { entered.resolve(); await release.promise; await original(...args); };
  const work = boundary.run(async operation => { await operation.store(raw as unknown as LocalOAuthStore).put("retained", "value"); return "withheld"; });
  await entered.promise; const closing = boundary.close(); now = 2_001; release.resolve();
  await expect(work).rejects.toThrow(); await closing; expect(raw.rows.has("retained")).toBe(true);
  await expect(boundary.run(async () => "must_not_start")).rejects.toThrow(); expect(boundary.snapshot().state).toBe("uncertain");
});

test("a deferred failure cannot skip a started put when reporting quiescence", async () => {
  const boundary = new LocalOAuthBoundary({ endsAt: Date.now() + 60_000 }), raw = new MemoryKV(); const owner = await attach(boundary, raw);
  const entered = latch(), release = latch(), original = raw.put.bind(raw);
  raw.put = async (...args) => { entered.resolve(); await release.promise; await original(...args); };
  const work = boundary.run(async operation => {
    void operation.store(raw as unknown as LocalOAuthStore).put("retained", "late-known-write").catch(() => {});
    await entered.promise; operation.executionContext().waitUntil(Promise.reject(new Error("synthetic_deferred_failure")));
    return "withheld";
  });
  void work.catch(() => {}); await entered.promise; await turn();
  let returned = false; const closing = boundary.close().then(result => { returned = true; return result; });
  await turn(); expect(returned).toBe(false); expect(boundary.snapshot().inFlightIo).toBe(1);
  release.resolve(); await expect(work).rejects.toThrow(); expect(await closing).toEqual({ state: "uncertain", quiescent: true });
  expect(raw.rows.has("retained")).toBe(true);
  expect(JSON.parse(readFileSync(owner.path, "utf8").trim().split("\n").at(-1)!).state).toBe("uncertain");
});

test("queued reads check the lease before starting after an earlier read", async () => {
  let now = 1_000; const boundary = new LocalOAuthBoundary({ now: () => now, endsAt: 2_000 }), raw = new MemoryKV(); await attach(boundary, raw);
  const entered = latch(), release = latch(); let reads = 0;
  raw.get = async () => { reads++; entered.resolve(); await release.promise; return null; };
  const work = boundary.run(async operation => {
    const store = operation.store(raw as unknown as LocalOAuthStore), first = store.get("first"), second = store.get("second");
    await Promise.all([first, second]);
  });
  void work.catch(() => {}); await entered.promise; now = 2_001; release.resolve();
  await expect(work).rejects.toThrow(); expect(reads).toBe(1); expect(boundary.snapshot().state).toBe("uncertain"); await boundary.close();
});

test("read calls exhaust total and queued storage budgets before additional dispatch", async () => {
  const boundary = new LocalOAuthBoundary({ endsAt: Date.now() + 60_000, maxStorageCalls: 3 }), raw = new MemoryKV(); await attach(boundary, raw);
  await boundary.run(async operation => { const store = operation.store(raw as unknown as LocalOAuthStore); await store.get("one"); await store.list(); });
  await expect(boundary.run(async operation => operation.store(raw as unknown as LocalOAuthStore).get("excess"))).rejects.toThrow();
  expect(boundary.snapshot().storageCalls).toBe(3); await boundary.close();
  const queued = new LocalOAuthBoundary({ endsAt: Date.now() + 60_000, maxQueuedStorageCalls: 1 }), other = new MemoryKV(); await attach(queued, other);
  const entered = latch(), release = latch(); other.get = async () => { entered.resolve(); await release.promise; return null; };
  const work = queued.run(async operation => { const store = operation.store(other as unknown as LocalOAuthStore);
    const first = store.get("held"); await entered.promise;
    expect(() => store.list()).toThrow("storage_call_budget"); release.resolve(); await first;
  });
  await expect(work).rejects.toThrow(); expect(queued.snapshot().state).toBe("uncertain"); await queued.close();
});

test("an unresolved read bounds close without claiming cancellation or quiescence", async () => {
  const boundary = new LocalOAuthBoundary({ endsAt: Date.now() + 60_000, maxOperationMs: 15 }), raw = new MemoryKV(); const owner = await attach(boundary, raw);
  const entered = latch(); raw.get = () => { entered.resolve(); return new Promise(() => {}); };
  const work = boundary.run(async operation => operation.store(raw as unknown as LocalOAuthStore).get("never"));
  void work.catch(() => {}); await entered.promise; const closing = boundary.close();
  await expect(work).rejects.toThrow("unresolved_work"); expect(await closing).toEqual({ state: "uncertain", quiescent: false });
  expect(boundary.snapshot().inFlightIo).toBe(1); await expect(boundary.run(async () => "forbidden")).rejects.toThrow();
  expect(JSON.parse(readFileSync(owner.path, "utf8").trim().split("\n").at(-1)!).state).toBe("uncertain");
  const replacement = new LocalOAuthBoundary({ endsAt: Date.now() + 60_000 });
  await expect(replacement.attachEmptyStore(raw as unknown as LocalOAuthStore, owner)).rejects.toThrow("namespace_owner_mismatch");
});

test("the fixture refuses a used directory before an optional backend can reopen an empty namespace", async () => {
  const boundary = new LocalOAuthBoundary({ endsAt: Date.now() + 60_000 }); const f = await fixture({ boundary, skipRegistration: true });
  expect(f.kv.rows.size).toBe(0); boundary.uncertain(); await boundary.close(); f.db.close();
  let opened = false;
  await expect(fixture({ directory: f.owner.directory, skipRegistration: true, boundary: new LocalOAuthBoundary({ endsAt: Date.now() + 60_000 }),
    ownerIdentity: { runId: crypto.randomUUID(), sourceHead: "0".repeat(40), artifactSha256: "0".repeat(64) },
    createBackend: async () => { opened = true; throw new Error("must_not_open_state"); },
  })).rejects.toThrow("EEXIST");
  expect(opened).toBe(false); expect(f.kv.rows.size).toBe(0);
});

test("an optional backend cannot omit admission for fetch or administration", async () => {
  let opened = false;
  await expect(fixture({ skipRegistration: true,
    ownerIdentity: { runId: crypto.randomUUID(), sourceHead: "0".repeat(40), artifactSha256: "0".repeat(64) },
    createBackend: async () => { opened = true; throw new Error("must_not_open"); },
  })).rejects.toThrow("native_fixture_boundary_required");
  expect(opened).toBe(false);
});

test("legacy memory mode is explicit and cannot be combined with a native backend", async () => {
  await expect(fixture()).rejects.toThrow("fixture_boundary_required");
  const f = await fixture({ legacyInMemory: true });
  expect(f.qualification).toBe("LEGACY_IN_MEMORY_ONLY"); f.db.close();
  let opened = false;
  await expect(fixture({ legacyInMemory: true, boundary: new LocalOAuthBoundary({ endsAt: Date.now() + 60_000 }),
    ownerIdentity: { runId: crypto.randomUUID(), sourceHead: "0".repeat(40), artifactSha256: "0".repeat(64) },
    createBackend: async () => { opened = true; throw new Error("must_not_open"); },
  })).rejects.toThrow("legacy_fixture_memory_only");
  expect(opened).toBe(false);
});

test("one owner and store cannot admit two independent boundary queues", async () => {
  const first = new LocalOAuthBoundary({ endsAt: Date.now() + 60_000 }), second = new LocalOAuthBoundary({ endsAt: Date.now() + 60_000 });
  const f = await fixture({ boundary: first, skipRegistration: true });
  try {
    await expect(second.attachEmptyStore(f.kv as unknown as LocalOAuthStore, f.owner)).rejects.toThrow("namespace_already_claimed");
    expect(first.snapshot().state).toBe("ready");
    first.openRegistration(Date.now() + 30_000); expect((await f.register()).response.status).toBe(201);
    expect((await second.dispatch(new Request(origin + "/oauth/register"), async () => new Response("forbidden"))).status).toBe(503);
  } finally { await first.close(); await second.close(); f.db.close(); }
});

test("a backend cannot prove custody with a copied namespace ID", async () => {
  const boundary = new LocalOAuthBoundary({ endsAt: Date.now() + 60_000 });
  await expect(fixture({ boundary, skipRegistration: true,
    ownerIdentity: { runId: crypto.randomUUID(), sourceHead: "0".repeat(40), artifactSha256: "0".repeat(64) },
    createBackend: async (_fixture, _env, _jwk, owner) => ({ kv: new MemoryKV(owner.namespaceId),
      fetch: async () => new Response("must_not_dispatch"), admin: async () => { throw new Error("must_not_administer"); } }),
  })).rejects.toThrow("fixture_store_custody_unproven");
});

test("the actual fixture administration path cannot perform unbounded storage reads", async () => {
  const boundary = new LocalOAuthBoundary({ endsAt: Date.now() + 60_000, maxStorageCalls: 6 });
  const f = await fixture({ boundary, skipRegistration: true });
  try {
    boundary.openRegistration(Date.now() + 30_000); await f.bootstrap();
    await expect(f.admin(async api => { for (let i = 0; i < 10; i++) await api.listClients(); })).rejects.toThrow();
    expect(boundary.snapshot().storageCalls).toBe(6); expect(boundary.snapshot().state).toBe("uncertain");
    expect((await f.register()).response.status).toBe(503);
    expect(JSON.parse(readFileSync(f.owner.path, "utf8").trim().split("\n").at(-1)!).state).toBe("uncertain");
  } finally { await boundary.close(); f.db.close(); }
});

test("exclusive custody survives process interruption and refuses any restart of that directory", async () => {
  const directory = mkdtempSync(join(process.env.MAILDESK_FIXTURE_TEST_ROOT ?? tmpdir(), "maildesk-owner-")); chmodSync(directory, 0o700);
  const identity = { runId: crypto.randomUUID(), sourceHead: "1".repeat(40), artifactSha256: "2".repeat(64) };
  const module = new URL("../helpers/disposable-oauth-owner.ts", import.meta.url).pathname;
  const code = `import {reserveDisposableOAuthOwner} from ${JSON.stringify(module)};const owner=reserveDisposableOAuthOwner(${JSON.stringify(directory)},${JSON.stringify(identity)});owner.activeGrantPossible();process.once("SIGTERM",()=>{owner.uncertain();process.exit(0)});console.log("OWNER_READY");setInterval(()=>{},1000);`;
  const child = Bun.spawn([process.execPath, "-e", code], { stdout: "pipe", stderr: "pipe" });
  try {
    const reader = child.stdout.getReader(); const initial = await reader.read(); expect(new TextDecoder().decode(initial.value)).toContain("OWNER_READY"); reader.releaseLock();
    child.kill("SIGTERM"); expect(await child.exited).toBe(0);
    expect(JSON.parse(readFileSync(join(directory, "oauth-attempt.jsonl"), "utf8").trim().split("\n").at(-1)!).state).toBe("uncertain");
    expect(() => reserveDisposableOAuthOwner(directory, identity)).toThrow();
  } finally { if (child.exitCode === null) { child.kill("SIGKILL"); await child.exited; } }
});
