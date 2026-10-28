import { expect, test } from "bun:test";
import { assertWorkerImportBoundary } from "../../scripts/worker-import-boundary";

test("role closures reject host tools, deployable entrypoints, and legacy HTTP handlers", () => {
  const entry = "workers/mail-outbound/src/index.ts";
  expect(() => assertWorkerImportBoundary([entry, "workers/shared/outbound/queue.ts", "node_modules/postal-mime/src/postal-mime.js"], entry)).not.toThrow();
  for (const forbidden of ["scripts/sync-route-policy.ts", "node:fs", "tests/helpers/relay-runtime.ts",
    "workers/mail-api/src/index.ts", "workers/shared/legacy-reply-http.ts"]) {
    expect(() => assertWorkerImportBoundary([entry, forbidden], entry)).toThrow("forbidden runtime import");
  }
});

test("native runtime modules are limited to the declared role and actual artifact graph", () => {
  const mcp = "workers/mail-mcp/src/index.ts", router = "workers/mail-router/src/index.ts";
  expect(() => assertWorkerImportBoundary([mcp], mcp, ["cloudflare:workers", "./maildesk_router_bg.wasm"])).not.toThrow();
  for (const external of ["node:fs", "https://untrusted.example.org/code.js", "./other.wasm"]) {
    expect(() => assertWorkerImportBoundary([mcp], mcp, [external])).toThrow("forbidden runtime external");
  }
  expect(() => assertWorkerImportBoundary([router], router, ["cloudflare:workers"])).toThrow("forbidden runtime external");
});
