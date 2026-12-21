import { spawnSync } from "node:child_process";
import { isAbsolute, resolve } from "node:path";
import { inheritedBuildStdio } from "./inherited-build-stdio";

export function cfExecutable(explicit?: string, env = process.env): string {
  const bin = explicit?.trim() || env.CF_BIN?.trim() || "cf";
  return bin.includes("/") && !isAbsolute(bin) ? resolve(bin) : bin;
}

export type Project = { account_id?: unknown; account_id_env?: unknown };
export type CfContext = { bin: string; profile: string; account: string };
export const providerId = (value: unknown): value is string =>
  typeof value === "string" && /^[a-f0-9]{32}$/.test(value);

export function cfAccountTarget(project: Project | null | undefined, env = process.env): string | null {
  const key = project?.account_id_env;
  if (key !== undefined && (typeof key !== "string" || !/^[A-Z][A-Z0-9_]*$/.test(key))) return null;
  const selected = key ? env[key] : undefined;
  const ids = [env.CLOUDFLARE_ACCOUNT_ID, project?.account_id, selected].filter((id) => id !== undefined);
  return (!key || selected) && ids.length && ids.every(id => id === ids[0]) && providerId(ids[0]) ? ids[0] : null;
}

// An environment token takes precedence over --profile. Do not silently
// substitute credentials. Unattended token use requires an explicit mode.
export function cfProfile(explicit?: string): string | undefined {
  const selected = explicit?.trim() || process.env.MAILDESK_CF_PROFILE?.trim();
  if (selected) return selected === "@token" ? undefined : selected;
  return process.env.MAILDESK_CF_AUTH === "token" && process.env.CLOUDFLARE_API_TOKEN ? "@token" : undefined;
}

export function cfJson(bin: string, argv: string[], ctx?: CfContext, previewAccount?: string) {
  // Keep the CLI outside project-local .env and package/config discovery.
  const env: NodeJS.ProcessEnv = { ...process.env, CI: "true" };
  for (const key of ["CLOUDFLARE_ZONE_ID", "CLOUDFLARE_AUTH_PROFILE", "CLOUDFLARE_ACCOUNT_ID",
    "CLOUDFLARE_API_TOKEN", "CLOUDFLARE_API_BASE_URL", "CLOUDFLARE_API_URL"]) delete env[key];
  if (ctx) {
    if (!providerId(ctx.account)) throw new Error("CF_ACCOUNT_INVALID");
    env.CLOUDFLARE_ACCOUNT_ID = ctx.account;
    if (ctx.profile === "@token" && cfProfile() === "@token") {
      env.CLOUDFLARE_API_TOKEN = process.env.CLOUDFLARE_API_TOKEN;
    } else {
      if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(ctx.profile) ||
          process.env.CLOUDFLARE_API_TOKEN || process.env.MAILDESK_CF_AUTH === "token") throw new Error("CF_PROFILE_CONFLICT");
      argv = [...argv, "--profile", ctx.profile];
    }
  } else if (previewAccount && providerId(previewAccount) && argv.includes("--dry-run")) {
    env.CLOUDFLARE_ACCOUNT_ID = previewAccount;
  } else if (argv[0] !== "schema") throw new Error("CF_ACCOUNT_REQUIRED");
  const result = spawnSync(bin, argv, { cwd: "/", encoding: "utf8", env, timeout: 30_000,
    maxBuffer: 16 * 1024 * 1024, stdio: inheritedBuildStdio() });
  // stderr can contain sensitive values. Only consume structured page metadata.
  if (result.status !== 0 || result.error) throw new Error("CF_COMMAND_FAILED");
  try {
    const rows = result.stderr.split("\n").filter(line => /^\s*result_info:/.test(line));
    if (rows.length > 1) throw new Error();
    const info = rows.length ? JSON.parse(rows[0]!.split(/result_info:\s*/)[1]!) : null;
    return { value: JSON.parse(result.stdout) as unknown, info };
  } catch { throw new Error("CF_JSON_INVALID"); }
}

export function checkedAccount(bin: string, profile: string | undefined, project: Project | undefined): CfContext {
  const account = cfAccountTarget(project);
  if (!account || !profile) throw new Error("CF_EXPLICIT_ACCOUNT_AND_PROFILE_REQUIRED");
  const ctx = { bin, profile, account };
  const { value } = cfJson(bin, ["accounts", "get"], ctx);
  if (!record(value) || value.id !== account) throw new Error("CF_ACCOUNT_MISMATCH");
  return ctx;
}

export function record(value: unknown): value is Record<string, any> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function cfError(error: unknown) {
  return error instanceof Error && /^CF_[A-Z_]+$/.test(error.message) ? error.message : "CF_READ_FAILED";
}

// cf prints a single array page and, separately, result_info on stderr.
// Follow pages within a fixed bound. Reject inconsistent or partial inventories.
export function listPages(ctx: CfContext, args: string[], perPage = 50) {
  const records: Record<string, any>[] = [];
  let total: number | undefined;
  for (let page = 1; page <= 100; page++) {
    const { value, info } = cfJson(ctx.bin, [...args, "--page", String(page), "--per-page", String(perPage)], ctx);
    if (!Array.isArray(value) || !value.every(record) || value.length > perPage ||
        !record(info) || info.cursor || info.page !== undefined && info.page !== page ||
        info.per_page !== undefined && info.per_page !== perPage ||
        info.count !== value.length) throw new Error("CF_PAGINATION_INVALID");
    if (info.total_count !== undefined) {
      if (!Number.isSafeInteger(info.total_count) || info.total_count < 0 ||
          total !== undefined && total !== info.total_count) throw new Error("CF_PAGINATION_INVALID");
      total = info.total_count;
    }
    records.push(...value);
    const last = total !== undefined ? records.length === total : value.length < perPage;
    if (total !== undefined && records.length > total ||
        !last && value.length !== perPage ||
        info.total_pages !== undefined && (!Number.isSafeInteger(info.total_pages) ||
          (last ? info.total_pages !== page && !(page === 1 && !records.length && info.total_pages === 0)
                : info.total_pages <= page))) throw new Error("CF_PAGINATION_INVALID");
    if (last) return { records, pages: page };
  }
  throw new Error("CF_PAGINATION_LIMIT");
}

export function exactZone(ctx: CfContext, name: string, pin?: string) {
  const { records } = listPages(ctx, ["zones", "list", "--name", name, "--account-id", ctx.account], 5);
  if (records.length !== 1 || records[0]?.name !== name || records[0].status !== "active" ||
      records[0].account?.id !== ctx.account || !providerId(records[0].id) || pin && records[0].id !== pin) {
    throw new Error("CF_ZONE_MISMATCH");
  }
  return records[0].id as string;
}
