/** Bound mutable negative-test copies; never ordinary-CI source qualification. */
import { join } from "node:path";
import { spawnSync as nativeSpawn, type SpawnSyncOptions } from "node:child_process";
import { exportObservation } from "../../scripts/source-files";
import { inheritedBuildStdio } from "../../scripts/inherited-build-stdio";

export function sourceTestFixture(original: string, consumer: "compile-dark-plan" | "preflight" | "relay-topology"):
  { root: string; spawnSync: typeof nativeSpawn; copied: boolean } {
  const observation = exportObservation(original);
  if (!observation) return { root: original, spawnSync: nativeSpawn, copied: false };
  if (observation.test_fixture) throw new Error("nested source test fixture unsupported");
  const destination = join(observation.relative_outputs.var!, "test-sources", consumer);
  const program = `import sys,json
sys.path.insert(0,sys.argv[1])
import prospective_source as s
print(json.dumps(s.copy_test_fixture(*sys.argv[2:])))`;
  const result = nativeSpawn("python3", ["-I", "-S", "-B", "-c", program, join(original, "scripts"), original,
    process.env.MAILDESK_SOURCE_EXPORT_MANIFEST!, process.env.MAILDESK_SOURCE_EXPORT_SHA256!, destination],
    { encoding: "utf8", stdio: inheritedBuildStdio() });
  if (result.status !== 0) throw new Error(result.stderr);
  const fixture = JSON.parse(result.stdout) as { root: string; manifest: string; sha256: string };
  // Retain exact copies/partial effects. Stable names permit parent admission
  // to enumerate child workspaces before execution; a lane is never reused.
  const wrapped = (command: string, args: string[], options: SpawnSyncOptions = {}) => nativeSpawn(command, args, {
    ...options, stdio: options.stdio ?? inheritedBuildStdio(), env: { ...process.env, ...options.env,
      MAILDESK_TEST_SOURCE_FIXTURE_MANIFEST: fixture.manifest, MAILDESK_TEST_SOURCE_FIXTURE_SHA256: fixture.sha256 },
  });
  return { root: fixture.root, spawnSync: wrapped as typeof nativeSpawn, copied: true };
}
