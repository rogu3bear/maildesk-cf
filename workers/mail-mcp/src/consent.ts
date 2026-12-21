import type { AuthRequest, ConsentDescription, OAuthHelpers } from "@cloudflare/workers-oauth-provider";
import { MCP_SCOPES, McpAccessError, type McpConfiguration } from "./auth";

const escape = (value: string) => value.replace(/[&<>"']/g, char => `&#${char.charCodeAt(0)};`);
const scopeLabels: Record<string, string> = {
  "maildesk.routes.read": "Business addresses assigned to you",
  "maildesk.status.read": "Delivery status for those addresses",
};
export async function hashIdentity(value: unknown): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify(value)));
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
}

export function consentPage(details: ConsentDescription, handle: string, operator: string): string {
  return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Authorize Maildesk access</title><h1>Allow ${escape(details.clientName)} to read Maildesk status?</h1>
<p>Operator: ${escape(operator)}. Message contents and sending are not included.</p>
<p>Client: ${escape(details.clientDomain ?? "Registered client; its name is self-reported")}</p>
<p>Access returns to <strong>${escape(details.redirectHost)}</strong>.</p>
${details.redirectIsLoopback ? "<p><strong>This sends access to an app on your computer.</strong> Continue only if you started this sign-in.</p>" : ""}
<form method="post" action="/authorize"><input type="hidden" name="handle" value="${escape(handle)}">
${details.scope.map(scope => `<p><label><input type="checkbox" name="scope" value="${escape(scope)}" checked>${escape(scopeLabels[scope] ?? "Other access")}</label></p>`).join("")}
<p><button name="decision" value="approve">Allow read access</button> <button name="decision" value="deny">Deny</button></p></form></html>`;
}

function binding(config: McpConfiguration, subject: string, request: AuthRequest) {
  const match = config.bindings.find(row => row.subject === subject && row.client_id === request.clientId);
  if (!match || !request.scope.length || request.scope.some(scope => !(MCP_SCOPES as readonly string[]).includes(scope))) {
    throw new McpAccessError(403, "principal_not_bound_or_scope_denied");
  }
  return match;
}

/** Framework handles bind consent to a browser; this record also binds the login subject. */
export async function authorizeConsent(request: Request, oauth: OAuthHelpers, config: McpConfiguration,
  subject: string, loginIssuer: string, loginExpiresAt: number, kv: KVNamespace, redirectUris: string[]): Promise<Response> {
  if (request.method === "GET") {
    const parsed = await oauth.parseAuthRequest(request);
    if (!redirectUris.includes(parsed.redirectUri) || parsed.resource !== config.resource) throw new McpAccessError(403, "authorization_not_allowed");
    const matched = binding(config, subject, parsed), description = await oauth.describeConsent(parsed);
    const consent = await oauth.beginConsent(parsed);
    await kv.put("maildesk-consent:" + await hashIdentity(consent.handle), JSON.stringify({ subject, scope: parsed.scope }), { expirationTtl: 600 });
    consent.headers.set("content-type", "text/html; charset=utf-8");
    consent.headers.set("content-security-policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
    return new Response(consentPage(description, consent.handle, matched.operator), { headers: consent.headers });
  }
  if (request.method !== "POST" || request.headers.get("origin") !== new URL(config.resource).origin ||
      request.headers.get("content-type")?.split(";")[0]?.trim() !== "application/x-www-form-urlencoded") {
    throw new McpAccessError(403, "consent_origin_or_method_denied");
  }
  const form = await request.formData(), handle = form.get("handle");
  if (typeof handle !== "string" || !handle || handle.length > 4096) throw new McpAccessError(403, "consent_invalid");
  const key = "maildesk-consent:" + await hashIdentity(handle);
  const stored = await kv.get<{ subject: string; scope: string[] }>(key, "json");
  if (!stored || stored.subject !== subject) throw new McpAccessError(403, "consent_subject_changed");
  const decision = form.get("decision");
  if (decision === "deny") {
    const denied = await oauth.denyConsent(request, handle);
    await kv.delete(key);
    return new Response(null, { status: 302, headers: denied.headers });
  }
  if (decision !== "approve") throw new McpAccessError(403, "consent_invalid");
  const scope = form.getAll("scope");
  if (!scope.length || scope.some(value => typeof value !== "string" || !(MCP_SCOPES as readonly string[]).includes(value) || !stored.scope.includes(value))) {
    throw new McpAccessError(403, "consent_scope_denied");
  }
  const approved = await oauth.approveConsent(request, handle, { scope: scope as string[] });
  binding(config, subject, approved.request);
  if (!redirectUris.includes(approved.request.redirectUri) || approved.request.resource !== config.resource) throw new McpAccessError(403, "authorization_not_allowed");
  const { redirectTo } = await oauth.completeAuthorization({ request: approved.request, userId: subject, metadata: {},
    scope: approved.request.scope, props: { subject, loginIssuer, loginExpiresAt } });
  await kv.delete(key);
  approved.headers.set("location", redirectTo);
  return new Response(null, { status: 302, headers: approved.headers });
}
