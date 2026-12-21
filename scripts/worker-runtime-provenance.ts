import { createHash } from "node:crypto";
import {
  lstatSync,
  readFileSync,
  readdirSync,
  realpathSync,
} from "node:fs";
import { dirname, isAbsolute, relative, resolve, sep } from "node:path";
import { expectedPresentedPath, exportObservation } from "./source-files";

const GIT_SHA = /^[a-f0-9]{40}$/;
const SHA256 = /^[a-f0-9]{64}$/;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const DEPLOYMENT_MESSAGE = /^source=([a-f0-9]{40}) artifact-sha256=([a-f0-9]{64})$/;

export type WorkerRuntimeStatus = "metadata_only" | "drift";

export interface WorkerRuntimeProvenance {
  schema_version: 1;
  status: WorkerRuntimeStatus;
  annotation_claim: "exact" | "artifact_equivalent" | "drift";
  artifact_bytes_verified: false;
  script_name: string;
  candidate_source_sha: string;
  claimed_source_sha: string;
  expected_artifact_sha256: string;
  claimed_artifact_sha256: string;
  active_version_sha256: string;
  script_etag_sha256: string | null;
  deployment_message_sha256: string;
  metadata_source: string;
  provider_output_retained: false;
  body_returned: false;
}

interface ProvenanceInput {
  scriptName: string;
  candidateHead: string;
  expectedArtifactSha256: string;
  deployments: unknown;
  versionDetail: unknown;
}

interface ActiveDeployment {
  versionId: string;
  message: string;
}

export function deploymentArtifactSha256(repositoryRoot: string, configPath: string, env: NodeJS.ProcessEnv = process.env): string {
  const root = realpathSync(repositoryRoot);
  const outputRoots = exportObservation(root, env)?.relative_outputs;
  const config = containedRealPath(root, resolve(root, configPath));
  const configMetadata = lstatSync(config);
  if (!configMetadata.isFile() || configMetadata.isSymbolicLink()) {
    throw new Error("Wrangler config must be one regular repository file");
  }
  const parsed = Bun.TOML.parse(readFileSync(config, "utf8"));
  if (!isRecord(parsed)) throw new Error("Wrangler config root must be an object");

  const artifactRoots = new Set<string>();
  const main = requiredString(parsed.main, "Wrangler main");
  const mainPath = containedRealPath(root, resolve(dirname(config), main), outputRoots);
  const mainMetadata = lstatSync(mainPath);
  if (mainMetadata.isSymbolicLink()) throw new Error("artifact paths must not be symbolic links");
  artifactRoots.add(mainMetadata.isDirectory() ? mainPath : dirname(mainPath));

  if (parsed.assets !== undefined) {
    if (!isRecord(parsed.assets)) throw new Error("Wrangler assets must be an object");
    const assetsDirectory = requiredString(parsed.assets.directory, "Wrangler assets.directory");
    const assetsPath = containedRealPath(root, resolve(dirname(config), assetsDirectory), outputRoots);
    if (!lstatSync(assetsPath).isDirectory()) {
      throw new Error("Wrangler assets.directory must be a directory");
    }
    artifactRoots.add(assetsPath);
  }

  const files = new Map<string, string>();
  for (const artifactRoot of [...artifactRoots].sort(comparePaths)) {
    if (outputRoots) {
      const logicalRoot = artifactLogicalPath(root, artifactRoot, outputRoots);
      for (const target of Object.values(outputRoots)) {
        const suffix = relative(artifactRoot, target);
        const logicalTarget = artifactLogicalPath(root, target, outputRoots);
        if (suffix && suffix !== ".." && !suffix.startsWith(`..${sep}`) && !isAbsolute(suffix) &&
          logicalTarget !== logicalRoot && !logicalTarget.startsWith(`${logicalRoot}/`)) {
          throw new Error("artifact root overlaps independently mapped producer state");
        }
      }
    }
    collectArtifactFiles(root, artifactRoot, files, outputRoots);
  }
  if (files.size === 0) throw new Error("Worker deployment artifact set is empty");
  const manifest = [...files]
    .sort(([left], [right]) => comparePaths(left, right))
    .map(([path, digest]) => `${digest}  ${path}\n`)
    .join("");
  return sha256(manifest);
}

export function activeWorkerVersionId(value: unknown): string {
  return activeDeployment(value).versionId;
}

export function projectWorkerRuntimeProvenance(input: ProvenanceInput): WorkerRuntimeProvenance {
  if (!validName(input.scriptName)) throw new Error("Worker script name is invalid");
  if (!GIT_SHA.test(input.candidateHead)) throw new Error("candidate source SHA is invalid");
  if (!SHA256.test(input.expectedArtifactSha256)) {
    throw new Error("expected Worker artifact SHA-256 is invalid");
  }
  const deployment = activeDeployment(input.deployments);
  const detail = versionDetail(input.versionDetail);
  if (detail.versionId !== deployment.versionId) {
    throw new Error("Worker version detail does not match the active deployment");
  }
  const artifactMatches = detail.artifactSha256 === input.expectedArtifactSha256;
  const sourceMatches = detail.sourceSha === input.candidateHead;
  return {
    schema_version: 1,
    status: artifactMatches ? "metadata_only" : "drift",
    annotation_claim: artifactMatches ? sourceMatches ? "exact" : "artifact_equivalent" : "drift",
    artifact_bytes_verified: false,
    script_name: input.scriptName,
    candidate_source_sha: input.candidateHead,
    claimed_source_sha: detail.sourceSha,
    expected_artifact_sha256: input.expectedArtifactSha256,
    claimed_artifact_sha256: detail.artifactSha256,
    active_version_sha256: sha256(deployment.versionId),
    script_etag_sha256: detail.scriptEtag,
    deployment_message_sha256: sha256(deployment.message),
    metadata_source: detail.metadataSource,
    provider_output_retained: false,
    body_returned: false,
  };
}

function activeDeployment(value: unknown): ActiveDeployment {
  if (!isRecord(value) || !isRecord(value.result) || !Array.isArray(value.result.deployments)) {
    throw new Error("Worker deployments result is malformed");
  }
  const latest = value.result.deployments[0];
  if (!isRecord(latest) || !Array.isArray(latest.versions)) {
    throw new Error("Worker active deployment is missing");
  }
  const active = latest.versions.filter((entry) =>
    isRecord(entry) && entry.percentage === 100 && typeof entry.version_id === "string"
  );
  if (latest.versions.length !== 1 || active.length !== 1 || !UUID.test(String(active[0].version_id))) {
    throw new Error("Worker deployment must have exactly one 100 percent active version");
  }
  const annotations = latest.annotations;
  if (!isRecord(annotations) || typeof annotations["workers/message"] !== "string") {
    throw new Error("Worker deployment annotation is missing");
  }
  const message = annotations["workers/message"];
  if (!validName(message)) throw new Error("Worker deployment annotation is malformed");
  return {
    versionId: active[0].version_id as string,
    message,
  };
}

function versionDetail(value: unknown): {
  versionId: string;
  message: string;
  sourceSha: string;
  artifactSha256: string;
  scriptEtag: string | null;
  metadataSource: string;
} {
  if (!isRecord(value) || !isRecord(value.result)) {
    throw new Error("Worker version detail is malformed");
  }
  const result = value.result;
  if (typeof result.id !== "string" || !UUID.test(result.id)) {
    throw new Error("Worker version detail ID is invalid");
  }
  if (!isRecord(result.annotations) || typeof result.annotations["workers/message"] !== "string") {
    throw new Error("Worker version detail annotation is missing");
  }
  const message = result.annotations["workers/message"];
  const match = DEPLOYMENT_MESSAGE.exec(message);
  if (!match) {
    throw new Error("Worker version detail annotation is malformed");
  }
  // The official Workers API version representation has no script etag.
  // Preserve the historical decoder for old responses without inventing a digest.
  if (Array.isArray(result.bindings) && typeof result.main_module === "string" && !result.resources) {
    return { versionId: result.id, message, sourceSha: match[1]!, artifactSha256: match[2]!,
      scriptEtag: null, metadataSource: "cf-workers-versions-get" };
  }
  const script = isRecord(result.resources) && isRecord(result.resources.script)
    ? result.resources.script
    : null;
  if (!script || typeof script.etag !== "string" || !SHA256.test(script.etag)) {
    throw new Error("Worker version script etag is invalid");
  }
  const metadataSource = isRecord(result.metadata) && typeof result.metadata.source === "string"
    ? result.metadata.source
    : null;
  if (!metadataSource || !validName(metadataSource)) {
    throw new Error("Worker version metadata source is invalid");
  }
  return {
    versionId: result.id,
    message,
    sourceSha: match[1]!,
    artifactSha256: match[2]!,
    scriptEtag: script.etag,
    metadataSource,
  };
}

function collectArtifactFiles(root: string, directory: string, files: Map<string, string>, outputs?: Record<string, string>): void {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = resolve(directory, entry.name);
    if (entry.isSymbolicLink()) throw new Error("artifact paths must not be symbolic links");
    if (entry.name === ".git") throw new Error("artifact path must not contain Git metadata");
    if (entry.isDirectory()) {
      collectArtifactFiles(root, containedRealPath(root, path, outputs), files, outputs);
      continue;
    }
    if (!entry.isFile()) throw new Error("Worker deployment artifact contains a non-file entry");
    const real = containedRealPath(root, path, outputs);
    const logical = artifactLogicalPath(root, real, outputs);
    files.set(logical, sha256(readFileSync(real)));
  }
}

function containedRealPath(root: string, path: string, outputs?: Record<string, string>): string {
  const real = realpathSync(path);
  if (outputs) {
    const expected = expectedPresentedPath(root, path, outputs);
    if (expected !== undefined) {
      if (expected !== real) throw new Error("artifact path traverses an unqualified output alias");
      return real;
    }
  }
  const logical = relative(root, real);
  if (!logical || logical === ".." || logical.startsWith(`..${sep}`) || isAbsolute(logical)) {
    throw new Error("artifact path must remain inside the repository");
  }
  return real;
}

function artifactLogicalPath(root: string, real: string, outputs?: Record<string, string>): string {
  if (outputs) for (const [alias, target] of Object.entries(outputs).sort((a, b) => b[1].length - a[1].length)) {
    const suffix = relative(target, real);
    if (suffix !== ".." && !suffix.startsWith(`..${sep}`) && !isAbsolute(suffix)) {
      return [alias, suffix].filter(Boolean).join("/").split(sep).join("/");
    }
  }
  return relative(root, real).split(sep).join("/");
}

function requiredString(value: unknown, label: string): string {
  if (typeof value !== "string" || value.length === 0 || value !== value.trim()) {
    throw new Error(`${label} must be a non-empty string`);
  }
  return value;
}

function comparePaths(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function validName(value: string): boolean {
  return value.length > 0 && value === value.trim() && !/[\0-\x1f\x7f]/.test(value);
}

function sha256(value: string | Uint8Array): string {
  return createHash("sha256").update(value).digest("hex");
}

function isRecord(value: unknown): value is Record<string, any> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
