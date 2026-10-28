import { OAuthAuthorizationServer, OAuthResourceServer, OAuthError, AuthorizationError,
  type OAuthResourceAuth } from "@cloudflare/workers-oauth-provider";
import type { JWTVerifyGetKey, JWTPayload } from "jose";
import { jwtVerify } from "jose";
import { accessConfiguration, verifyAccessClaims, type AccessEnvironment } from "../../ui/access";
import { withRequestDeadline, RequestDeadlineError } from "../../shared/request-deadline";
import { createMaildeskMcp, type MaildeskMcpEnv } from "./handler";
import { mcpConfiguration, McpAccessError, MCP_SCOPES, type McpConfiguration, type McpPrincipal } from "./auth";
import { authorizeConsent, hashIdentity } from "./consent";
import { boundedMcpRequest, McpRequestError } from "./request";

export interface CloudflareOAuthEnv extends MaildeskMcpEnv, AccessEnvironment {
  OAUTH_KV: KVNamespace;
  MAILDESK_MCP_REDIRECT_URIS_JSON?: string;
}
interface GrantProps { subject: string; loginIssuer: string; loginExpiresAt: number; tokenIssuedAt?: number }
const response = (error: string, status: number) => Response.json({ error }, { status, headers: { "cache-control": "no-store" } });
const ACCESS_TOKEN_TTL = 900;

function redirects(value: string | undefined): string[] | null {
  try {
    if (!value || value.length > 16_384) return null;
    const rows: unknown = JSON.parse(value);
    if (!Array.isArray(rows) || !rows.length || rows.length > 20) return null;
    for (const row of rows) {
      if (typeof row !== "string" || row.length > 2048) return null;
      const url = new URL(row);
      if (url.protocol !== "https:" || url.username || url.password || url.hash || row !== url.href || row.includes("*")) return null;
    }
    return rows;
  } catch { return null; }
}

async function principal(config: McpConfiguration, auth: OAuthResourceAuth, props: GrantProps,
  loginIssuer: string, now: number): Promise<McpPrincipal> {
  const issued = props?.tokenIssuedAt;
  if (auth.audience !== config.resource || typeof auth.userId !== "string" || auth.userId !== props?.subject ||
      props.loginIssuer !== loginIssuer || typeof auth.clientId !== "string" || !Number.isSafeInteger(auth.expiresAt) ||
      !Number.isSafeInteger(issued) || issued! * 1000 > now || now - issued! * 1000 >= 3_600_000 ||
      !Number.isSafeInteger(props.loginExpiresAt) || props.loginExpiresAt * 1000 <= now || auth.expiresAt! > props.loginExpiresAt ||
      auth.expiresAt! <= issued! || auth.expiresAt! - issued! > ACCESS_TOKEN_TTL || auth.expiresAt! * 1000 <= now) {
    throw new McpAccessError(401, "invalid_token");
  }
  const matched = config.bindings.find(row => row.subject === auth.userId && row.client_id === auth.clientId);
  if (!matched) throw new McpAccessError(403, "principal_not_bound");
  const scopes = [...new Set(auth.scope.filter(scope => (MCP_SCOPES as readonly string[]).includes(scope)))].sort();
  if (!scopes.length) throw new McpAccessError(403, "insufficient_scope");
  return { subject: auth.userId, clientId: auth.clientId, operator: matched.operator, scopes,
    binding: await hashIdentity(["cloudflare_oauth", config.issuer, auth.userId, auth.clientId, matched.operator, scopes]),
    expiresAt: Math.min(auth.expiresAt! * 1000, (issued! + 3600) * 1000) };
}

/** Access authenticates only the browser's consent page. Framework grants authorize MCP. */
export function createCloudflareOAuth(dependencies: { resolveAccessKey?: JWTVerifyGetKey; now?: () => number } = {}) {
  return async function fetch(request: Request, env: CloudflareOAuthEnv, ctx?: ExecutionContext): Promise<Response> {
    if (env.MAILDESK_MCP_MODE !== "read_only" || env.MAILDESK_MCP_AUTH_PROFILE !== "cloudflare_oauth") return response("not_found", 404);
    const config = mcpConfiguration(env, "cloudflare_oauth"), access = accessConfiguration(env), allowedRedirects = redirects(env.MAILDESK_MCP_REDIRECT_URIS_JSON);
    if (!config || !access || !allowedRedirects || !env.OAUTH_KV || !ctx) return response("mcp_configuration_unavailable", 503);
    const url = new URL(request.url), origin = new URL(config.resource).origin;
    if (url.origin !== origin || (request.headers.has("host") && request.headers.get("host") !== url.host) ||
        (request.headers.has("origin") && request.headers.get("origin") !== origin)) return response("origin_not_allowed", 403);
    const clock = dependencies.now ?? Date.now;
    if ((url.pathname === "/mcp") && (request.headers.get("authorization")?.length ?? 0) > 16_384) return response("invalid_token", 401);
    const authorizationServer = new OAuthAuthorizationServer<CloudflareOAuthEnv>({ issuer: config.issuer, resources: [config.resource],
      authorizeEndpoint: "/authorize", tokenEndpoint: "/oauth/token", clientRegistrationEndpoint: "/oauth/register",
      accessTokenTTL: ACCESS_TOKEN_TTL, refreshTokenTTL: 3600,
      scopesSupported: [...MCP_SCOPES], clientIdMetadataDocumentEnabled: false, allowTokenExchangeGrant: false,
      clientRegistrationCallback: ({ clientMetadata }) => {
        const uris = clientMetadata.redirect_uris;
        if (!Array.isArray(uris) || !uris.length || uris.some(uri => typeof uri !== "string" || !allowedRedirects.includes(uri)) ||
            clientMetadata.token_endpoint_auth_method !== "none" || clientMetadata.software_statement) return { description: "Client metadata is not allowed." };
        return undefined;
      },
      tokenExchangeCallback: async options => {
        const props = options.props as GrantProps;
        const now = Math.floor(clock() / 1000), remaining = props?.loginExpiresAt - now;
        if (props?.subject !== options.userId || props?.loginIssuer !== access.teamDomain || options.resource !== config.resource ||
            !Number.isSafeInteger(props?.loginExpiresAt) || remaining < 60 || remaining > 3600 ||
            !config.bindings.some(row => row.subject === options.userId && row.client_id === options.clientId)) {
          throw new OAuthError("invalid_grant", { description: "The operator/client binding is unavailable." });
        }
        return { accessTokenProps: { subject: props.subject, loginIssuer: props.loginIssuer, loginExpiresAt: props.loginExpiresAt, tokenIssuedAt: now },
          accessTokenTTL: Math.min(ACCESS_TOKEN_TTL, remaining), refreshTokenTTL: remaining };
      },
    });
    try {
      // Bound input reads before any OAuth state change; do not race grant writes with a read deadline.
      const isMcp = url.pathname === "/mcp" || url.pathname === "/.well-known/oauth-protected-resource/mcp";
      if (!isMcp && request.body !== null) request = await withRequestDeadline(5_000, signal => boundedMcpRequest(request, AbortSignal.any([signal, request.signal])));
      if (url.pathname === "/authorize") {
        const token = request.headers.get("cf-access-jwt-assertion");
        if (!token || token.length > 16_384) return response("access_login_required", 401);
        const now = clock();
        let claims: JWTPayload;
        try { claims = dependencies.resolveAccessKey ? (await jwtVerify(token, dependencies.resolveAccessKey, {
          issuer: access.teamDomain, audience: access.audience, algorithms: ["RS256"], currentDate: new Date(now),
        })).payload : await verifyAccessClaims(token, access); }
        catch (error) {
          const unavailable = error instanceof TypeError || (error && typeof error === "object" && "code" in error && error.code === "ERR_JWKS_TIMEOUT");
          return response(unavailable ? "access_login_unavailable" : "access_login_invalid", unavailable ? 503 : 401);
        }
        if (typeof claims.sub !== "string" || !claims.sub || claims.sub.length > 256 || !Number.isSafeInteger(claims.exp) ||
            typeof claims.email !== "string" || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(claims.email) ||
            claims.common_name !== undefined || claims.service_token_id !== undefined ||
            !Number.isSafeInteger(claims.iat) || claims.exp! * 1000 <= now || claims.iat! * 1000 > now) return response("access_login_invalid", 401);
        const subject = await hashIdentity([access.teamDomain, claims.sub]);
        return await authorizeConsent(request, authorizationServer.getOAuthApi(env), config, subject, access.teamDomain,
          Math.min(claims.exp!, Math.floor(now / 1000) + 3600), env.OAUTH_KV, allowedRedirects);
      }
      if (isMcp) {
        const resource = new OAuthResourceServer<CloudflareOAuthEnv, GrantProps>({ resourceMetadata: {
          resource: config.resource, authorization_servers: [config.issuer] }, requiredScopes: [...MCP_SCOPES],
          validateToken: () => (resource, token) => authorizationServer.validateToken<GrantProps>(resource, token, env),
          handler: { fetch: (verifiedRequest, verifiedEnv, verifiedContext) => createMaildeskMcp({ now: clock,
            configuration: () => config, authenticate: () => principal(config, verifiedContext.auth, verifiedContext.props, access.teamDomain, clock()),
          }).fetch(verifiedRequest, verifiedEnv) },
        });
        return await withRequestDeadline(5_000, async signal => {
          const bounded = await boundedMcpRequest(request, AbortSignal.any([signal, request.signal]));
          return resource.fetch(bounded, env, ctx!);
        });
      }
      return await authorizationServer.fetch(request, env, ctx!);
    } catch (error) {
      if (error instanceof McpAccessError) return response(error.code, error.status);
      if (error instanceof McpRequestError) return response(error.message, error.status);
      if (error instanceof AuthorizationError) return response("authorization_request_invalid", 400);
      return response(error instanceof RequestDeadlineError ? "mcp_deadline_exceeded" : "oauth_unavailable", 503);
    }
  };
}

export const cloudflareOAuthFetch = createCloudflareOAuth();
