import { expect, mock } from "bun:test";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from "jose";
import type { OAuthHelpers } from "@cloudflare/workers-oauth-provider";
import { relayRuntime } from "./relay-runtime";
import { refreshRouteStatuses } from "../../workers/shared/status-store";
import { hashIdentity } from "../../workers/mail-mcp/src/consent";
import type { LocalOAuthBoundary } from "./local-oauth-boundary";
import { chmodSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { reserveDisposableOAuthOwner, type DisposableOAuthIdentity, type NativeOAuthOwner } from "./disposable-oauth-owner";

// Bun fixture only; compiled-artifact tests separately use the native class.
mock.module("cloudflare:workers", () => ({ WorkerEntrypoint: class {} }));
const { createCloudflareOAuth } = await import("../../workers/mail-mcp/src/cloudflare-oauth");
const { OAuthAuthorizationServer } = await import("@cloudflare/workers-oauth-provider");
export const origin = "https://maildesk.example.org", resource = origin + "/mcp", loginIssuer = "https://team.example.cloudflareaccess.com";
export const callback = "https://client.example.net/callback", scopes = ["maildesk.routes.read", "maildesk.status.read"];
const keys = await generateKeyPair("RS256", { modulusLength: 2048 });
const jwk = { ...await exportJWK(keys.publicKey), kid: "fixture", alg: "RS256" };
const resolveAccessKey = createLocalJWKSet({ keys: [jwk] });

export class MemoryKV {
  constructor(readonly namespaceId = crypto.randomUUID()) {}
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

export interface OAuthFixtureBackend {
  kv: MemoryKV;
  fetch(request: Request, env: Record<string, any>, context: ExecutionContext): Promise<Response>;
  admin<T>(operation: (api: OAuthHelpers) => Promise<T>, storage: KVNamespace): Promise<T>;
}
export interface OAuthFixtureOptions {
  legacyInMemory?: boolean;
  boundary?: LocalOAuthBoundary;
  skipRegistration?: boolean;
  directory?: string;
  ownerIdentity?: DisposableOAuthIdentity;
  createBackend?: (fixture: Awaited<ReturnType<typeof relayRuntime>>, env: Record<string, any>, publicJwk: Record<string, any>, owner: NativeOAuthOwner) => Promise<OAuthFixtureBackend>;
}

export async function fixture(options: OAuthFixtureOptions = {}) {
  if (options.createBackend && !options.boundary) throw new Error("native_fixture_boundary_required");
  if (options.createBackend && !options.ownerIdentity) throw new Error("native_fixture_identity_required");
  if (options.legacyInMemory && (options.createBackend || options.boundary)) throw new Error("legacy_fixture_memory_only");
  if (!options.boundary && !options.legacyInMemory) throw new Error("fixture_boundary_required");
  const directory = options.directory ?? mkdtempSync(join(process.env.MAILDESK_FIXTURE_TEST_ROOT ?? tmpdir(), "maildesk-oauth-"));
  if (!options.directory) chmodSync(directory, 0o700);
  const identity = options.ownerIdentity ?? { runId: crypto.randomUUID(),
    sourceHead: execFileSync("git", ["rev-parse", "HEAD"], { cwd: resolve(import.meta.dir, "../.."), encoding: "utf8" }).trim(),
    artifactSha256: createHash("sha256").update(readFileSync(import.meta.path)).digest("hex") };
  // Reserve before constructing a backend or opening any namespace. An empty
  // persistent store can never substitute for this previous-attempt check.
  const owner = reserveDisposableOAuthOwner(directory, identity);
  owner.openNamespace();
  const f = await relayRuntime(); await refreshRouteStatuses(f.env);
  const close = f.db.close.bind(f.db);
  f.db.close = () => {
    const state = options.boundary?.snapshot();
    if (state?.state === "closed" && state.quiescent) owner.close(); else owner.uncertain();
    return close();
  };
  try {
  let kv = new MemoryKV(owner.namespaceId); const subject = await hashIdentity([loginIssuer, "operator-one"]);
  const env = { ...f.env, OAUTH_KV: kv as unknown as KVNamespace, MAILDESK_MCP_MODE: "read_only", MAILDESK_MCP_AUTH_PROFILE: "cloudflare_oauth",
    MAILDESK_MCP_RESOURCE: resource, MAILDESK_MCP_ISSUER: origin, MAILDESK_ACCESS_TEAM_DOMAIN: loginIssuer, MAILDESK_ACCESS_AUD: "fixture-app",
    MAILDESK_MCP_REDIRECT_URIS_JSON: JSON.stringify([callback]),
    MAILDESK_MCP_BINDINGS_JSON: JSON.stringify([{ subject, client_id: "pending-admin-binding", operator: "operator@example.com" }]) };
  let offset = 0;
  const backend = await options.createBackend?.(f, env, jwk, owner.nativeBackend());
  if (backend) { kv = backend.kv; env.OAUTH_KV = kv as unknown as KVNamespace; }
  else owner.registerMemoryStore(kv);
  owner.assertBoundStore(kv);
  if (options.boundary) await options.boundary.attachEmptyStore(kv, owner);
  const worker = backend ? undefined : createCloudflareOAuth({ resolveAccessKey, now: () => Date.now() + offset });
  const context = { waitUntil() {}, passThroughOnException() {}, props: {} } as unknown as ExecutionContext;
  const fetch = (path: string, init?: RequestInit) => {
    const request = new Request(path.startsWith("https:") ? path : origin + path, init);
    const invoke = (selectedEnv: typeof env, selectedContext: ExecutionContext) => backend
      ? backend.fetch(request, selectedEnv, selectedContext) : worker!(request, selectedEnv, selectedContext);
    return options.boundary ? options.boundary.dispatch(request, operation => invoke(
      { ...env, OAUTH_KV: operation.store(kv) as unknown as KVNamespace }, operation.executionContext() as ExecutionContext)) : invoke(env, context);
  };
  const login = async (sub = "operator-one") => new SignJWT({ email: "operator@example.com" }).setProtectedHeader({ alg: "RS256", typ: "JWT", kid: "fixture" })
    .setSubject(sub).setIssuer(loginIssuer).setAudience(["fixture-app"]).setIssuedAt().setExpirationTime("1h").sign(keys.privateKey);
  const register = async (redirect = callback) => {
    const r = await fetch("/oauth/register", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({
      client_name: "Fixture <script>client</script>", redirect_uris: [redirect], token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"], response_types: ["code"],
    }) });
    return { response: r, data: await r.json() as Record<string, any> };
  };
  let clientId = "";
  const bind = (id = clientId, boundSubject = subject) => {
    const update = () => { env.MAILDESK_MCP_BINDINGS_JSON = JSON.stringify([{ subject: boundSubject, client_id: id, operator: "operator@example.com" }]); };
    return options.boundary ? options.boundary.run(async () => update()) : update();
  };
  const bootstrap = async () => {
    if (clientId) throw new Error("fixture_client_already_registered");
    const registered = await register(); expect(registered.response.status).toBe(201);
    clientId = registered.data.client_id as string; await bind();
  };
  if (!options.skipRegistration) await bootstrap();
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
    try { await client.connect(new StreamableHTTPClientTransport(new URL(resource), { requestInit: { headers: { authorization: "Bearer " + token } },
      fetch: (url, init) => fetch(String(url), init) })); }
    catch (error) { await client.close(); throw error; }
    return client;
  }
  const admin = async <T>(operation: (api: OAuthHelpers) => Promise<T>) => {
    const server = new OAuthAuthorizationServer({ issuer: origin, resources: [resource], authorizeEndpoint: "/authorize",
      tokenEndpoint: "/oauth/token", clientRegistrationEndpoint: "/oauth/register" });
    const invoke = (storage: KVNamespace) => backend ? backend.admin(operation, storage) : operation(server.getOAuthApi({ ...env, OAUTH_KV: storage }));
    return options.boundary ? options.boundary.run(context => invoke(context.store(kv) as unknown as KVNamespace)) : invoke(kv as unknown as KVNamespace);
  };
  return { ...f, env, kv, owner, qualification: options.legacyInMemory ? "LEGACY_IN_MEMORY_ONLY" as const : "LOCAL_BOUNDARY" as const,
    subject, fetch, login, register, bind, bootstrap, consent, approve, exchange, grant, connect, admin,
    get clientId() { return clientId; }, setOffset: (value: number) => { offset = value; } };
  } catch (error) { owner.uncertain(); f.db.close(); throw error; }
}
