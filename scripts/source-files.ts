/** Explicit source-export reads for prospective CI; ordinary Git remains default.
 * Manifest checks observe bytes now. They do not enforce immutable input/custody.
 */
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { basename, dirname, isAbsolute, relative, resolve, sep } from "node:path";
import { inheritedBuildStdio } from "./inherited-build-stdio";

interface ExportObservation {
  candidate: { head: string; tree: string; dirty: boolean };
  paths: string[];
  relative_outputs: Record<string, string>;
  test_fixture?: boolean;
}

export function exportObservation(root: string, env: NodeJS.ProcessEnv = process.env): ExportObservation | undefined {
  const fixture = env.MAILDESK_TEST_SOURCE_FIXTURE_MANIFEST;
  const fixtureDigest = env.MAILDESK_TEST_SOURCE_FIXTURE_SHA256;
  const manifest = env.MAILDESK_SOURCE_EXPORT_MANIFEST;
  const digest = env.MAILDESK_SOURCE_EXPORT_SHA256;
  if (!fixture && !fixtureDigest && manifest === undefined && digest === undefined) {
    // An archive under the primary checkout would otherwise discover parent Git.
    const input = dirname(root);
    const operation = dirname(input);
    const namespace = dirname(operation);
    if (basename(root) === "source" && basename(input) === "input" &&
      basename(namespace) === "prospective-native" ||
      existsSync(resolve(root, "..", "source-manifest.json"))) {
      throw new Error("prospective source requires explicit export selection");
    }
    return undefined;
  }
  if (!manifest || !digest) throw new Error("source export requires manifest and digest together");
  if ((fixture === undefined) !== (fixtureDigest === undefined)) throw new Error("incomplete test fixture selection");
  if (["MAILDESK_SOURCE_QUALIFICATION", "MAILDESK_TEMPLATE_PROVIDER_DIR", "MAILDESK_TEMPLATE_PROVIDER_ARTIFACT_REVISION"]
    .some(name => env[name] !== undefined)) {
    throw new Error("source export supports public ordinary CI only");
  }
  const result = spawnSync("python3", ["-I", "-S", "-B", resolve(root, "scripts/prospective_source.py"),
    root, "--manifest", fixture ?? manifest, "--sha256", fixtureDigest ?? digest,
    ...(fixture ? ["--test-fixture"] : [])], { cwd: root, encoding: "utf8", stdio: inheritedBuildStdio() });
  if (result.status !== 0) throw new Error("source export verification failed");
  return JSON.parse(result.stdout) as ExportObservation;
}

export function sourceFiles(root: string, prefixes: string[] = [], untracked = false): string[] {
  const exported = exportObservation(root);
  if (exported?.test_fixture) throw new Error("mutable test fixture is not a source inventory");
  if (exported) return exported.paths.filter(path => !prefixes.length ||
    prefixes.some(prefix => path === prefix || path.startsWith(`${prefix}/`)));
  requireGitRoot(root);
  const args = ["ls-files", "-z", "--cached", ...(untracked ? ["--others", "--exclude-standard"] : []), "--", ...prefixes];
  const result = spawnSync("git", args, { cwd: root, encoding: "utf8", stdio: inheritedBuildStdio() });
  if (result.status !== 0) throw new Error("Git source inventory unavailable");
  return result.stdout.split("\0").filter(Boolean);
}

export function requireGitRoot(root: string): void {
  const result = spawnSync("git", ["rev-parse", "--show-toplevel"], { cwd: root, encoding: "utf8", stdio: inheritedBuildStdio() });
  if (result.status !== 0 || resolve(result.stdout.trim()) !== resolve(root)) {
    throw new Error("Git source root does not match requested root");
  }
}

/** Expected physical path for one exact verified presentation; no prefix wildcard. */
export function expectedPresentedPath(root: string, path: string, outputs: Record<string, string>): string | undefined {
  for (const [alias, target] of Object.entries(outputs).sort((a, b) => b[0].length - a[0].length)) {
    for (const prefix of [resolve(root, alias), target]) {
      const suffix = relative(prefix, path);
      if (suffix !== ".." && !suffix.startsWith(`..${sep}`) && !isAbsolute(suffix)) return resolve(target, suffix);
    }
  }
  return undefined;
}

if (import.meta.main) {
  if (process.argv.slice(2).join(" ") !== "--template-scan") throw new Error("usage: source-files.ts --template-scan");
  const excluded = new Set(["CLAUDE.md", "NORTH_STAR.md", "ANCHOR.md", "Cargo.lock", "scripts/check-template.sh"]);
  const files = sourceFiles(resolve(import.meta.dir, ".."), [], true).filter(path => !excluded.has(path));
  if (!files.length) throw new Error("empty template source inventory");
  process.stdout.write(files.map(path => `${path}\0`).join(""));
}
