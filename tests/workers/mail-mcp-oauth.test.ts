import { expect, mock, test } from "bun:test";
import { auth, Client, StreamableHTTPClientTransport, type OAuthClientProvider, type OAuthDiscoveryState, type StoredOAuthClientInformation, type StoredOAuthTokens } from "@modelcontextprotocol/client";
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from "jose";
import { relayRuntime } from "../helpers/relay-runtime";
import { refreshRouteStatuses } from "../../workers/shared/status-store";
import { hashIdentity } from "../../workers/mail-mcp/src/consent";

// The library uses the native base class; the same-Worker object handlers do not use RPC here.
// Compiled-artifact qualification separately exercises the real class in workerd.
mock.module("cloudflare:workers", () => ({ WorkerEntrypoint: class {} }));
const { createCloudflareOAuth } = await import("../../workers/mail-mcp/src/cloudflare-oauth");
const origin = "https://maildesk.example.org", resource = origin + "/mcp", loginIssuer = "https://team.example.cloudflareaccess.com";
const callback = "https://client.example.net/callback", scopes = ["maildesk.routes.read", "maildesk.status.read"];
const keys = await generateKeyPair("RS256", { modulusLength: 2048 });
const jwk = { ...await exportJWK(keys.publicKey), kid: "fixture", alg: "RS256" };
const resolveAccessKey = createLocalJWKSet({ keys: [jwk] });

class MemoryKV {
  rows = new Map<string, { value: string; expires: number }>();
  writes = 0;
  async get(key: string, options?: string | { type?: string }) {
    const row = this.rows.get(key); if (!row || row.expires <= Date.now()) return null;
    return (typeof options === "string" ? options : options?.type) === "json" ? JSON.parse(row.value) : row.value;
  }
  async put(key: string, value: string, options?: { expirationTtl?: number; expiration?: number }) {
    this.writes++; this.rows.set(key, { value, expires: options?.expiration ? options.expiration * 1000 : Date.now() + (options?.expirationTtl ?? 86_400) * 1000 });
  }
  async delete(key: string) { this.writes++; this.rows.delete(key); }
  async list(options?: { prefix?: string }) { return { keys: [...this.rows.keys()].filter(key => key.startsWith(options?.prefix ?? "")).map(name => ({ name })), list_complete: true }; }
}

async function fixture() {
  const f = await relayRuntime(); await refreshRouteStatuses(f.env);
  const kv = new MemoryKV(), subject = await hashIdentity([loginIssuer, "operator-one"]);
  const env = { ...f.env, OAUTH_KV: kv as unknown as KVNamespace, MAILDESK_MCP_MODE: "read_only", MAILDESK_MCP_AUTH_PROFILE: "cloudflare_oauth",
    MAILDESK_MCP_RESOURCE: resource, MAILDESK_MCP_ISSUER: origin, MAILDESK_ACCESS_TEAM_DOMAIN: loginIssuer, MAILDESK_ACCESS_AUD: "fixture-app",
    MAILDESK_MCP_REDIRECT_URIS_JSON: JSON.stringify([callback]),
    MAILDESK_MCP_BINDINGS_JSON: JSON.stringify([{ subject, client_id: "pending-admin-binding", operator: "operator@example.com" }]) };
  let offset = 0;
  const worker = createCloudflareOAuth({ resolveAccessKey, now: () => Date.now() + offset });
  const context = { waitUntil() {}, passThroughOnException() {}, props: {} } as unknown as ExecutionContext;
  const fetch = (path: string, init?: RequestInit) => worker(new Request(path.startsWith("https:") ? path : origin + path, init), env, context);
  const login = async (sub = "operator-one") => new SignJWT({ email: "operator@example.com" }).setProtectedHeader({ alg: "RS256", typ: "JWT", kid: "fixture" })
    .setSubject(sub).setIssuer(loginIssuer).setAudience(["fixture-app"]).setIssuedAt().setExpirationTime("1h").sign(keys.privateKey);
  const register = async (redirect = callback) => {
    const r = await fetch("/oauth/register", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({
      client_name: "Fixture <script>client</script>", redirect_uris: [redirect], token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"], response_types: ["code"],
    }) });
    return { response: r, data: await r.json() as Record<string, any> };
  };
  const registered = await register(); expect(registered.response.status).toBe(201);
  const clientId = registered.data.client_id as string;
  const bind = (id = clientId, boundSubject = subject) => { env.MAILDESK_MCP_BINDINGS_JSON = JSON.stringify([{ subject: boundSubject, client_id: id, operator: "operator@example.com" }]); };
  bind();
  const verifier = "v".repeat(64), challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))).toString("base64url");
  async function consent(requested = scopes) {
    const uri = new URL(origin + "/authorize");
    uri.search = new URLSearchParams({ response_type: "code", client_id: clientId, redirect_uri: callback, scope: requested.join(" "),
      resource, state: "fixture-state", code_challenge: challenge, code_challenge_method: "S256" }).toString();
    const r = await fetch(uri.href, { headers: { "cf-access-jwt-assertion": await login() } });
    const html = await r.text();
    return { response: r, html, handle: /name="handle" value="([^"]+)"/.exec(html)?.[1] ?? "", cookie: r.headers.getSetCookie().map(v => v.split(";")[0]).join("; ") };
  }
  async function approve(page: Awaited<ReturnType<typeof consent>>, values = scopes, identity = "operator-one", cookie = page.cookie) {
    const body = new URLSearchParams({ handle: page.handle, decision: "approve" }); for (const scope of values) body.append("scope", scope);
    return fetch("/authorize", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", origin, cookie,
      "cf-access-jwt-assertion": await login(identity) }, body });
  }
  async function exchange(code: string, codeVerifier = verifier, selectedResource = resource) {
    const r = await fetch("/oauth/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "authorization_code", code, client_id: clientId, redirect_uri: callback, code_verifier: codeVerifier, resource: selectedResource }) });
    return { response: r, data: await r.json() as Record<string, any> };
  }
  async function grant(requested = scopes) {
    const page = await consent(requested); expect(page.response.status).toBe(200);
    const approved = await approve(page, requested); expect(approved.status).toBe(302);
    const target = new URL(approved.headers.get("location")!); expect(target.searchParams.get("state")).toBe("fixture-state"); expect(target.searchParams.get("iss")).toBe(origin);
    const code = target.searchParams.get("code")!;
    const token = await exchange(code); expect(token.response.status).toBe(200);
    return { ...token.data, code };
  }
  async function connect(token: string, modern: boolean) {
    const client = new Client({ name: "oauth-fixture", version: "1" }, modern ? { versionNegotiation: { mode: "auto" } } : undefined);
    await client.connect(new StreamableHTTPClientTransport(new URL(resource), { requestInit: { headers: { authorization: "Bearer " + token } },
      fetch: (url, init) => fetch(String(url), init) }));
    return client;
  }
  return { ...f, env, kv, fetch, login, register, bind, consent, approve, exchange, grant, connect, clientId, setOffset: (value: number) => { offset = value; } };
}

test("profile remains disabled/incomplete without explicit configuration and rejects invalid login", async () => {
  const f = await fixture();
  try {
    const before = f.kv.writes;
    f.env.MAILDESK_MCP_MODE = "disabled"; expect((await f.fetch("/mcp")).status).toBe(404);
    expect(f.kv.writes).toBe(before); f.env.MAILDESK_MCP_MODE = "read_only";
    f.env.MAILDESK_MCP_REDIRECT_URIS_JSON = "[]"; expect((await f.fetch("/mcp")).status).toBe(503);
    f.env.MAILDESK_MCP_REDIRECT_URIS_JSON = JSON.stringify([callback]);
    expect((await f.fetch("/authorize")).status).toBe(401);
    expect((await f.fetch("/authorize", { headers: { "cf-access-jwt-assertion": "invalid.signature.value" } })).status).toBe(401);
    expect((await f.fetch("/mcp", { headers: { origin: "https://untrusted.example.net" } })).status).toBe(403);
  } finally { f.db.close(); }
});

test("real SDK OAuth discovery/registration/PKCE and token exchange complete before tool access", async () => {
  const f = await fixture(); let client: Client | undefined;
  try {
    let info: StoredOAuthClientInformation | undefined, tokens: StoredOAuthTokens | undefined, verifier = "", redirect: URL | undefined;
    let discovery: OAuthDiscoveryState | undefined;
    const provider: OAuthClientProvider = {
      redirectUrl: callback, clientMetadata: { client_name: "SDK OAuth fixture", redirect_uris: [callback], token_endpoint_auth_method: "none",
        grant_types: ["authorization_code", "refresh_token"], response_types: ["code"] },
      clientInformation: () => info, saveClientInformation: value => { info = value; }, tokens: () => tokens, saveTokens: value => { tokens = value; },
      redirectToAuthorization: value => { redirect = value; }, saveCodeVerifier: value => { verifier = value; }, codeVerifier: () => verifier,
      discoveryState: () => discovery, saveDiscoveryState: value => { discovery = value; },
    };
    const options = { serverUrl: resource, resourceMetadataUrl: new URL(origin + "/.well-known/oauth-protected-resource/mcp"),
      scope: scopes.join(" "), fetchFn: (url: string | URL, init?: RequestInit) => f.fetch(String(url), init) };
    expect(await auth(provider, options)).toBe("REDIRECT"); expect(info?.client_id).toBeString(); expect(redirect).toBeDefined();
    expect((await f.fetch(redirect!.href, { headers: { "cf-access-jwt-assertion": await f.login() } })).status).toBe(403);
    // The operator explicitly approves the newly observed client; DCR itself grants no route access.
    f.bind(info!.client_id);
    const r = await f.fetch(redirect!.href, { headers: { "cf-access-jwt-assertion": await f.login() } });
    expect(r.status).toBe(200); const html = await r.text();
    const page = { response: r, html, handle: /name="handle" value="([^"]+)"/.exec(html)![1]!, cookie: r.headers.getSetCookie().map(v => v.split(";")[0]).join("; ") };
    const approval = await f.approve(page); expect(approval.status).toBe(302);
    const returned = new URL(approval.headers.get("location")!);
    await expect(auth(provider, { ...options, authorizationCode: returned.searchParams.get("code")!, iss: "https://wrong-issuer.example.net" })).rejects.toThrow();
    expect(await auth(provider, { ...options, authorizationCode: returned.searchParams.get("code")!, iss: returned.searchParams.get("iss")! })).toBe("AUTHORIZED");
    expect(tokens?.access_token).toBeString();
    client = new Client({ name: "SDK OAuth fixture", version: "1" }, { versionNegotiation: { mode: "auto" } });
    await client.connect(new StreamableHTTPClientTransport(new URL(resource), { authProvider: provider,
      fetch: (url, init) => f.fetch(String(url), init) }));
    expect((await client.listTools()).tools).toHaveLength(2);
    expect((await client.callTool({ name: "list_authorized_routes", arguments: {} })).isError).not.toBe(true);
  } finally { await client?.close(); f.db.close(); }
});

test("Deny returns the client error without issuing a grant", async () => {
  const f = await fixture();
  try {
    const page = await f.consent();
    const denied = await f.fetch("/authorize", { method: "POST", headers: { origin, cookie: page.cookie,
      "content-type": "application/x-www-form-urlencoded", "cf-access-jwt-assertion": await f.login() },
      body: new URLSearchParams({ handle: page.handle, decision: "deny" }) });
    expect(denied.status).toBe(302); const redirect = new URL(denied.headers.get("location")!);
    expect(redirect.searchParams.get("error")).toBe("access_denied"); expect(redirect.searchParams.has("code")).toBe(false);
    expect((await f.approve(page)).status).toBe(403);
  } finally { f.db.close(); }
});

test("empty explicit bindings allow client bootstrap but never grant consent or tools", async () => {
  const f = await fixture();
  try {
    f.env.MAILDESK_MCP_BINDINGS_JSON = "[]";
    expect((await f.fetch("/.well-known/oauth-authorization-server")).status).toBe(200);
    expect((await f.register()).response.status).toBe(201);
    expect((await f.consent()).response.status).toBe(403);
    expect((await f.fetch("/mcp", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" })).status).toBe(401);
  } finally { f.db.close(); }
});

test("one MCP deadline includes the body and grant-validation read", async () => {
  const f = await fixture(); let release!: () => void, finished!: () => void;
  let readStarted = false;
  const held = new Promise<void>(resolve => { release = resolve; });
  const completedRead = new Promise<void>(resolve => { finished = resolve; });
  try {
    const token = await f.grant(); const original = f.kv.get.bind(f.kv);
    f.kv.get = async (key, options) => { readStarted = true; await held; try { return await original(key, options); } finally { finished(); } };
    let reads = 0; f.d1.before = () => { reads++; };
    const body = new ReadableStream({ start(controller) { setTimeout(() => {
      controller.enqueue(new TextEncoder().encode(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }))); controller.close();
    }, 2_000); } });
    const started = performance.now();
    const r = await f.fetch("/mcp", { method: "POST", headers: { authorization: "Bearer " + token.access_token,
      "content-type": "application/json", accept: "application/json, text/event-stream", "mcp-protocol-version": "2025-11-25" }, body });
    expect(r.status).toBe(503); expect(await r.json()).toEqual({ error: "mcp_deadline_exceeded" });
    expect(performance.now() - started).toBeLessThan(6_500); expect(readStarted).toBe(true); expect(reads).toBe(0);
  } finally { release(); if (readStarted) await completedRead; await new Promise(resolve => setTimeout(resolve, 0)); f.db.close(); }
}, 15_000);

for (const modern of [false, true]) test(`actual library OAuth code/PKCE/consent grant reaches the two real SDK tools (${modern ? "auto" : "legacy"})`, async () => {
  const f = await fixture(); let client: Client | undefined;
  try {
    const before = f.db.serialize(); f.d1.before = sql => { if (!/^SELECT\b/.test(sql)) throw Error("Maildesk data write"); };
    const metadata = await (await f.fetch("/.well-known/oauth-authorization-server")).json() as any;
    expect(metadata.code_challenge_methods_supported).toContain("S256"); expect(metadata.registration_endpoint).toBe(origin + "/oauth/register");
    const token = await f.grant(); expect(token.access_token).not.toContain(".");
    client = await f.connect(token.access_token, modern);
    expect((await client.listTools()).tools.map(t => t.name).sort()).toEqual(["get_delivery_status", "list_authorized_routes"]);
    expect((await client.callTool({ name: "list_authorized_routes", arguments: {} })).structuredContent?.routes)
      .toEqual([{ route_id: "route:example.com:support", address: "support@example.com", kind: "role_alias" }]);
    expect((await client.callTool({ name: "get_delivery_status", arguments: { route_id: "route:example.com:support" } })).structuredContent)
      .toMatchObject({ projection_state: "current", operational_ready: false });
    expect(f.db.serialize()).toEqual(before); expect(f.sends).toHaveLength(0); expect(f.jobs).toHaveLength(0); expect(f.kv.writes).toBeGreaterThan(0);
  } finally { await client?.close(); f.db.close(); }
});

test("browser identity, unbound client and unapproved redirect never authorize MCP", async () => {
  const f = await fixture();
  try {
    expect((await f.register("https://unapproved.example.net/callback")).response.status).toBe(400);
    const r = await f.fetch("/mcp", { method: "POST", headers: { "cf-access-jwt-assertion": await f.login(), "content-type": "application/json" }, body: "{}" });
    expect(r.status).toBe(401);
    f.bind("unbound-client"); expect((await f.consent()).response.status).toBe(403);
    expect(f.sends).toHaveLength(0);
  } finally { f.db.close(); }
});

test("consent is escaped, origin/cookie/subject bound, scope bounded and not replayable", async () => {
  const f = await fixture();
  try {
    const page = await f.consent([scopes[0]!]);
    expect(page.html).not.toContain("<script>"); expect(page.html).toContain("&#60;script&#62;");
    expect(page.response.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    expect((await f.approve(page, [scopes[0]!], "operator-one", "")).status).toBe(400);
    expect((await f.approve(page, [scopes[0]!], "different-user")).status).toBe(403);
    expect((await f.approve(page, scopes)).status).toBe(403);
    expect((await f.approve(page, [scopes[0]!])).status).toBe(302);
    expect((await f.approve(page, [scopes[0]!])).status).toBe(403);
  } finally { f.db.close(); }
});

test("authorization codes bind PKCE/resource and cannot be reused", async () => {
  const f = await fixture();
  try {
    const page = await f.consent(), approved = await f.approve(page);
    const code = new URL(approved.headers.get("location")!).searchParams.get("code")!;
    expect((await f.exchange(code, "wrong-verifier")).response.status).toBe(400);
    const token = await f.grant(); expect((await f.exchange(token.code)).response.status).toBe(400);
    const page2 = await f.consent(), approved2 = await f.approve(page2);
    expect((await f.exchange(new URL(approved2.headers.get("location")!).searchParams.get("code")!, undefined, "https://other.example.org/mcp")).response.status).toBe(400);
  } finally { f.db.close(); }
});

test("a second approved client cannot redeem the first client's authorization code", async () => {
  const f = await fixture();
  try {
    const second = await f.register(), otherClient = second.data.client_id as string;
    const subject = await hashIdentity([loginIssuer, "operator-one"]);
    f.env.MAILDESK_MCP_BINDINGS_JSON = JSON.stringify([f.clientId, otherClient].map(client_id => ({ subject, client_id, operator: "operator@example.com" })));
    const page = await f.consent(), approved = await f.approve(page);
    const r = await f.fetch("/oauth/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "authorization_code", client_id: otherClient, redirect_uri: callback,
        code: new URL(approved.headers.get("location")!).searchParams.get("code")!, code_verifier: "v".repeat(64), resource }) });
    expect(r.status).toBe(400); expect(await r.json()).toMatchObject({ error: "invalid_grant" });
  } finally { f.db.close(); }
});

test("refresh cannot extend the original login's one-hour window", async () => {
  const f = await fixture();
  try {
    const token = await f.grant(); f.setOffset(3_600_001);
    const r = await f.fetch("/oauth/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "refresh_token", client_id: f.clientId, refresh_token: token.refresh_token, resource }) });
    expect(r.status).toBe(400); expect(await r.json()).toMatchObject({ error: "invalid_grant" });
    await expect(f.connect(token.access_token, true)).rejects.toThrow();
  } finally { f.db.close(); }
});

test("an approved client can reconnect after its bounded user grant expires", async () => {
  const f = await fixture(); let client: Client | undefined;
  try {
    const previous = await f.grant();
    // Advance KV expiry beyond a full grant window without retaining the old grant.
    for (const row of f.kv.rows.values()) row.expires -= 3_601_000;
    await expect(f.connect(previous.access_token, true)).rejects.toThrow();
    const next = await f.grant();
    client = await f.connect(next.access_token, true);
    expect((await client.listTools()).tools).toHaveLength(2);
    expect(f.sends).toHaveLength(0); expect(f.jobs).toHaveLength(0);
  } finally { await client?.close(); f.db.close(); }
});

test("scope, expiry, binding removal, refresh and revocation stay enforced", async () => {
  const f = await fixture(); let client: Client | undefined;
  try {
    const token = await f.grant([scopes[0]!]); client = await f.connect(token.access_token, true);
    expect((await client.listTools()).tools.map(t => t.name)).toEqual(["list_authorized_routes"]);
    f.setOffset(900_001); await expect(client.listTools()).rejects.toThrow("invalid_token"); f.setOffset(0);
    const refreshed = await f.fetch("/oauth/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "refresh_token", client_id: f.clientId, refresh_token: token.refresh_token, resource }) });
    expect(refreshed.status).toBe(200); const next = await refreshed.json() as any;
    const revoked = await f.fetch("/oauth/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token: next.access_token, token_type_hint: "access_token", client_id: f.clientId }) });
    expect(revoked.status).toBe(200);
    await expect(f.connect(next.access_token, true)).rejects.toThrow();
    f.bind("removed-client"); await expect(client.listTools()).rejects.toThrow();
    const deniedRefresh = await f.fetch("/oauth/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "refresh_token", client_id: f.clientId, refresh_token: token.refresh_token, resource }) });
    expect(deniedRefresh.status).toBe(400);
  } finally { await client?.close(); f.db.close(); }
});
