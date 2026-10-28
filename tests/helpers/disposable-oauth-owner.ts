import { closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, writeSync } from "node:fs";
import { join } from "node:path";

export interface DisposableOAuthIdentity {
  runId: string;
  sourceHead: string;
  artifactSha256: string;
  namespaceId?: string;
}

/** An attempt directory is never reusable, including after clean closure. */
export function reserveDisposableOAuthOwner(directory: string, identity: DisposableOAuthIdentity) {
  const namespaceId = identity.namespaceId ?? identity.runId;
  const info = lstatSync(directory);
  if (!info.isDirectory() || info.isSymbolicLink() || (info.mode & 0o777) !== 0o700 || info.uid !== process.getuid?.() ||
      !/^[a-f0-9-]{36}$/.test(identity.runId) || !/^[a-f0-9-]{36}$/.test(namespaceId) ||
      !/^[a-f0-9]{40}$/.test(identity.sourceHead) || !/^[a-f0-9]{64}$/.test(identity.artifactSha256)) {
    throw new Error("invalid_disposable_fixture_owner");
  }
  const path = join(directory, "oauth-attempt.jsonl");
  let state: "reserved" | "active_grant_possible" | "closed" | "uncertain" = "reserved";
  const namespaceDirectory = join(directory, "oauth-kv");
  const record = () => JSON.stringify({ ...identity, namespaceId, pid: process.pid, state, restartPermitted: false }) + "\n";
  const writeRecord = (fd: number) => {
    const bytes = Buffer.from(record());
    for (let offset = 0; offset < bytes.length;) {
      const written = writeSync(fd, bytes, offset, bytes.length - offset);
      if (written <= 0) throw new Error("fixture_owner_journal_write_failed");
      offset += written;
    }
    fsyncSync(fd);
  };
  // An existing or truncated journal holds; never replace, clear or auto-recover it.
  const initial = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  const inode = fstatSync(initial);
  try { writeRecord(initial); } finally { closeSync(initial); }
  const update = (next: typeof state) => {
    if (state === next) return;
    if (state === "uncertain" || (state === "closed" && next !== "uncertain")) throw new Error("fixture_owner_terminal");
    state = next;
    const fd = openSync(path, constants.O_WRONLY | constants.O_APPEND | constants.O_NOFOLLOW);
    try {
      const current = fstatSync(fd);
      if (current.ino !== inode.ino || current.dev !== inode.dev || current.nlink !== 1 || (current.mode & 0o777) !== 0o600) {
        throw new Error("fixture_owner_journal_changed");
      }
      writeRecord(fd);
    } finally { closeSync(fd); }
  };
  return { path, directory, namespaceId, namespaceDirectory,
    openNamespace: () => {
      if (state !== "reserved") throw new Error("fixture_namespace_already_opened");
      update("active_grant_possible");
      mkdirSync(namespaceDirectory, { mode: 0o700 });
    },
    assertNamespace: (selected: string) => {
      if (selected !== namespaceId || state !== "active_grant_possible") throw new Error("fixture_namespace_owner_mismatch");
      const current = lstatSync(path), folder = lstatSync(directory);
      if (current.ino !== inode.ino || current.dev !== inode.dev || current.nlink !== 1 || current.isSymbolicLink() ||
          folder.ino !== info.ino || folder.dev !== info.dev || folder.isSymbolicLink()) throw new Error("fixture_owner_journal_changed");
    },
    activeGrantPossible: () => update("active_grant_possible"), close: () => update("closed"), uncertain: () => update("uncertain") };
}

export type DisposableOAuthOwner = ReturnType<typeof reserveDisposableOAuthOwner>;
