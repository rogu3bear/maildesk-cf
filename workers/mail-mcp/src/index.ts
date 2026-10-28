import { createMaildeskMcp, type MaildeskMcpEnv } from "./handler";
import type { CloudflareOAuthEnv } from "./cloudflare-oauth";

export { createMaildeskMcp, type MaildeskMcpEnv } from "./handler";
const jwtWorker = createMaildeskMcp();

export default {
  async fetch(request: Request, env: MaildeskMcpEnv & Partial<CloudflareOAuthEnv>, ctx?: ExecutionContext): Promise<Response> {
    if (env.MAILDESK_MCP_MODE !== "read_only") return jwtWorker.fetch(request, env);
    if (env.MAILDESK_MCP_AUTH_PROFILE === "cloudflare_oauth") {
      const { cloudflareOAuthFetch } = await import("./cloudflare-oauth");
      return cloudflareOAuthFetch(request, env as CloudflareOAuthEnv, ctx);
    }
    if (env.MAILDESK_MCP_AUTH_PROFILE && env.MAILDESK_MCP_AUTH_PROFILE !== "resource_jwt") {
      return Response.json({ error: "mcp_configuration_unavailable" }, { status: 503, headers: { "cache-control": "no-store" } });
    }
    return jwtWorker.fetch(request, env);
  },
};
