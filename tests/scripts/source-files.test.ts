import { describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { exportObservation, sourceFiles } from "../../scripts/source-files";
import { collectGitCandidate } from "../../scripts/git-candidate";
import { canonicalCargoEnvironment } from "../../scripts/build-root";
import { deploymentArtifactSha256 } from "../../scripts/worker-runtime-provenance";
import { wranglerArtifactContainmentFailure } from "../../scripts/wrangler-config";
import { inheritedBuildStdio } from "../../scripts/inherited-build-stdio";
import { sourceTestFixture } from "./source-test-fixture";
import { policyCheckArguments } from "../../scripts/preflight";

const repo = resolve(import.meta.dir, "../..");
const keys = ["MAILDESK_SOURCE_EXPORT_MANIFEST", "MAILDESK_SOURCE_EXPORT_SHA256", "MAILDESK_SOURCE_QUALIFICATION",
  "MAILDESK_TEMPLATE_PROVIDER_ARTIFACT_REVISION"];

function withExport(run: (root: string, manifest: string, digest: string) => void) {
  const base = mkdtempSync(join(tmpdir(), "maildesk-export-consumer-"));
  const before = keys.map(key => process.env[key]);
  try {
    const script = `import sys, pathlib, hashlib, json
sys.path.insert(0, sys.argv[1])
import prospective_source as s
repo=pathlib.Path(sys.argv[2]).resolve()
data=pathlib.Path(sys.argv[1], 'prospective_source.py').read_bytes()
values=[('scripts/prospective_source.py',data),('wrangler.example.toml',b'main = "build/worker/index.js"\\n'),
        ('wrangler.broad.toml',b'main = "build/index.js"\\n'),
        ('wrangler.assets-broad.toml',b'main = "build/worker/index.js"\\n[assets]\\ndirectory = "build"\\n'),
        ('wrangler.routing-health.toml',pathlib.Path(sys.argv[1]).parent.joinpath('wrangler.routing-health.toml').read_bytes())]
blobs=[(n,'100644',hashlib.sha1(b'blob '+str(len(b)).encode()+b'\\0'+b).hexdigest(),b) for n,b in values]
c={'head':'d'*40,'tree':s.tree_id([{'path':n,'mode':m,'oid':o} for n,m,o,_ in blobs]),'dirty':False}
m=s.generation(repo,'fixture','a'*64,'b'*64,'c'*64)
digest=s.export_source(m,c,blobs)
print(json.dumps({'root':m['source_root'],'manifest':m['manifest'],'digest':digest}))`;
    const result = spawnSync("python3", ["-I", "-S", "-B", "-c", script, join(repo, "scripts"), base],
      { encoding: "utf8", stdio: inheritedBuildStdio() });
    if (result.status !== 0) throw new Error(result.stderr);
    const fixture = JSON.parse(result.stdout) as { root: string; manifest: string; digest: string };
    delete process.env.MAILDESK_SOURCE_QUALIFICATION;
    delete process.env.MAILDESK_TEMPLATE_PROVIDER_ARTIFACT_REVISION;
    process.env.MAILDESK_SOURCE_EXPORT_MANIFEST = fixture.manifest;
    process.env.MAILDESK_SOURCE_EXPORT_SHA256 = fixture.digest;
    run(fixture.root, fixture.manifest, fixture.digest);
  } finally {
    keys.forEach((key, index) => {
      if (before[index] === undefined) delete process.env[key]; else process.env[key] = before[index];
    });
    rmSync(base, { recursive: true, force: true });
  }
}

describe("prospective source consumers", () => {
  test("ordinary policy argv stays unchanged and only verified exports select locked offline inputs", () => {
    const ordinary = ["run", "--quiet", "--package", "maildesk-router", "--bin", "maildesk-policy-check", "--", "config/policy.example.json"];
    expect(policyCheckArguments(repo, "config/policy.example.json", {})).toEqual(ordinary);
    withExport(root => {
      expect(policyCheckArguments(root, "config/policy.example.json")).toEqual(["run", "--locked", "--offline", ...ordinary.slice(1)]);
      process.env.MAILDESK_SOURCE_EXPORT_SHA256 = "0".repeat(64);
      expect(() => policyCheckArguments(root, "config/policy.example.json")).toThrow("verification failed");
    });
  });
  test("reads exported candidate and tracked inventory without .git", () => withExport(root => {
    expect(collectGitCandidate(root).candidate.head).toBe("d".repeat(40));
    expect(sourceFiles(root, ["scripts"])).toEqual(["scripts/prospective_source.py"]);
    expect(sourceFiles(root, ["docs"])).toEqual([]);
    const observation = exportObservation(root)!;
    // The temporary export owns its target, independently of the outer CI build.
    const target = join(root, "target");
    const env = { ...process.env, CARGO_TARGET_DIR: target, CARGO_BUILD_TARGET_DIR: target, CARGO_BUILD_BUILD_DIR: target };
    expect(canonicalCargoEnvironment(root, env).CARGO_TARGET_DIR).toBe(observation.relative_outputs.target);
    for (const key of ["CARGO_TARGET_DIR", "CARGO_BUILD_TARGET_DIR", "CARGO_BUILD_BUILD_DIR"]) {
      expect(() => canonicalCargoEnvironment(root, { ...env, [key]: "/example/foreign" })).toThrow("different compiler root");
    }
  }));
  test("missing/mismatched manifest, changed source, or foreign root never falls back", () => withExport((root, manifest, digest) => {
    process.env.MAILDESK_SOURCE_EXPORT_SHA256 = "0".repeat(64);
    expect(() => collectGitCandidate(root)).toThrow("verification failed");
    process.env.MAILDESK_SOURCE_EXPORT_SHA256 = digest;
    expect(() => collectGitCandidate(repo)).toThrow("verification failed");
    const source = join(root, "scripts/prospective_source.py");
    // Syntactically valid source change: verifier still executes and rejects its bytes.
    writeFileSync(source, readFileSync(source, "utf8") + "\n# changed\n");
    expect(() => collectGitCandidate(root)).toThrow("verification failed");
    rmSync(manifest);
    expect(() => sourceFiles(root)).toThrow("verification failed");
  }));
  test("incomplete export selection or unsupported profile fails explicitly", () => withExport(root => {
    process.env.MAILDESK_SOURCE_QUALIFICATION = "1";
    expect(() => exportObservation(root)).toThrow("public ordinary CI only");
    delete process.env.MAILDESK_SOURCE_QUALIFICATION;
    process.env.MAILDESK_TEMPLATE_PROVIDER_ARTIFACT_REVISION = "fixture";
    expect(() => exportObservation(root)).toThrow("public ordinary CI only");
    delete process.env.MAILDESK_TEMPLATE_PROVIDER_ARTIFACT_REVISION;
    delete process.env.MAILDESK_SOURCE_EXPORT_SHA256;
    expect(() => exportObservation(root)).toThrow("manifest and digest together");
    delete process.env.MAILDESK_SOURCE_EXPORT_MANIFEST;
    expect(() => collectGitCandidate(root)).toThrow("explicit export selection");
    expect(() => sourceFiles(root)).toThrow("explicit export selection");
  }));
  test("missing manifest and selectors cannot turn an approved source root into ordinary mode", () => withExport((root, manifest) => {
    rmSync(manifest);
    delete process.env.MAILDESK_SOURCE_EXPORT_MANIFEST;
    delete process.env.MAILDESK_SOURCE_EXPORT_SHA256;
    expect(() => exportObservation(root)).toThrow("explicit export selection");
    expect(() => sourceTestFixture(root, "preflight")).toThrow("explicit export selection");
    expect(() => sourceFiles(root)).toThrow("explicit export selection");
    expect(() => collectGitCandidate(root)).toThrow("explicit export selection");
  }));
  test("artifact aliases preserve logical hashes and reject nested redirection", () => withExport(root => {
    const ordinary = mkdtempSync(join(tmpdir(), "maildesk-ordinary-artifact-"));
    try {
      mkdirSync(join(ordinary, "build/worker"), { recursive: true });
      mkdirSync(join(root, "build/worker"));
      writeFileSync(join(ordinary, "wrangler.example.toml"), 'main = "build/worker/index.js"\n');
      writeFileSync(join(ordinary, "build/worker/index.js"), "export default {};\n");
      writeFileSync(join(root, "build/worker/index.js"), "export default {};\n");
      writeFileSync(join(root, "var/producer-fixture"), "not a Worker artifact");
      const expected = deploymentArtifactSha256(ordinary, "wrangler.example.toml", {});
      expect(deploymentArtifactSha256(root, "wrangler.example.toml")).toBe(expected);
      expect(wranglerArtifactContainmentFailure('main = "build/worker/index.js"', "wrangler.example.toml", root)).toBeNull();
      expect(wranglerArtifactContainmentFailure('main = "../outside.js"', "wrangler.example.toml", root))
        .toContain("must resolve inside");
      writeFileSync(join(root, "build/index.js"), "broad artifact root");
      const broad = deploymentArtifactSha256(root, "wrangler.broad.toml");
      writeFileSync(join(root, "var/producer-fixture"), "producer bytes physically outside the artifact root");
      expect(deploymentArtifactSha256(root, "wrangler.broad.toml")).toBe(broad);
      writeFileSync(join(root, "build/index.js"), "changed packaged bytes");
      expect(deploymentArtifactSha256(root, "wrangler.broad.toml")).not.toBe(broad);
      expect(deploymentArtifactSha256(root, "wrangler.assets-broad.toml")).toMatch(/^[a-f0-9]{64}$/);
      symlinkSync(join(ordinary, "build/worker/index.js"), join(root, "build/worker/unexpected.js"));
      expect(wranglerArtifactContainmentFailure('main = "build/worker/unexpected.js"', "wrangler.example.toml", root))
        .toContain("must resolve inside");
      expect(() => deploymentArtifactSha256(root, "wrangler.example.toml")).toThrow("symbolic links");
    } finally { rmSync(ordinary, { recursive: true, force: true }); }
  }));
  test("actual routing-health config hashes all configured bytes with producer var physically separate", () => withExport(root => {
    const ordinary = mkdtempSync(join(tmpdir(), "maildesk-health-artifact-"));
    try {
      for (const base of [root, ordinary]) {
        mkdirSync(join(base, "build"), { recursive: true });
        mkdirSync(join(base, "target/site"), { recursive: true });
        writeFileSync(join(base, "build/_worker.js"), "export default {};\n");
        writeFileSync(join(base, "target/site/index.html"), "<main>fixture</main>\n");
      }
      writeFileSync(join(ordinary, "wrangler.routing-health.toml"), readFileSync(join(root, "wrangler.routing-health.toml")));
      const baseline = deploymentArtifactSha256(root, "wrangler.routing-health.toml");
      expect(baseline).toBe(deploymentArtifactSha256(ordinary, "wrangler.routing-health.toml", {}));
      writeFileSync(join(root, "var/unpackaged-fixture"), "producer state");
      expect(deploymentArtifactSha256(root, "wrangler.routing-health.toml")).toBe(baseline);
      writeFileSync(join(root, "build/extra.js"), "all physical product files count");
      const extra = deploymentArtifactSha256(root, "wrangler.routing-health.toml");
      expect(extra).not.toBe(baseline);
      writeFileSync(join(root, "build/extra.js"), "changed product bytes");
      const changed = deploymentArtifactSha256(root, "wrangler.routing-health.toml");
      expect(changed).not.toBe(extra);
      writeFileSync(join(root, "target/site/index.html"), "changed site bytes");
      expect(deploymentArtifactSha256(root, "wrangler.routing-health.toml")).not.toBe(changed);
    } finally { rmSync(ordinary, { recursive: true, force: true }); }
  }));
});
