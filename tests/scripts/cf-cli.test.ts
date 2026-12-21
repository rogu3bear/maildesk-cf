import { expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { resolve } from "node:path";

const root = resolve(import.meta.dir, "../..");
const example = "config/desired-state.example.json";
test("public setup emits actual cf schema commands and requires no credentials or local CLI", () => {
  const result = spawnSync(process.execPath, ["--no-env-file", "run", "check:cf-provisioning", "--",
    "--desired-state", example, "--json"], {
    cwd: root, encoding: "utf8", env: { PATH: process.env.PATH, CF_BIN: "/missing/no-cloud-cli" },
  });
  expect(result.status).toBe(0);
  const receipt = JSON.parse(result.stdout);
  expect(receipt.status.live_mutation_ready).toBe(false);
  expect(receipt.status.installed_read_contract_ready).toBeNull();
  expect(receipt.cf_handoff.discovery_commands).toContainEqual(
    expect.objectContaining({ performed: false, argv: ["cf", "schema", "email-routing", "rules", "list-account"] }),
  );
  expect(result.stdout).not.toMatch(/PlanV2|ResultEnvelope/);
});
