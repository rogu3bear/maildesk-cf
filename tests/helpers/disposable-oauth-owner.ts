import { closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, writeSync } from "node:fs";
import { join } from "node:path";
import type { MiniflareOptions, WorkerOptions } from "miniflare";
import type { LocalOAuthStore } from "./local-oauth-boundary";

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
  let claimedBy: object | undefined, boundStore: LocalOAuthStore | undefined, nativeOpened = false;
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
  const assertNamespace = (selected: string) => {
    if (selected !== namespaceId || state !== "active_grant_possible") throw new Error("fixture_namespace_owner_mismatch");
    const current = lstatSync(path), folder = lstatSync(directory);
    if (current.ino !== inode.ino || current.dev !== inode.dev || current.nlink !== 1 || current.isSymbolicLink() ||
        folder.ino !== info.ino || folder.dev !== info.dev || folder.isSymbolicLink()) throw new Error("fixture_owner_journal_changed");
  };
  const assertBoundStore = (store: LocalOAuthStore) => {
    assertNamespace(store.namespaceId);
    if (store !== boundStore) throw new Error("fixture_store_custody_unproven");
  };
  // The owner constructs the native runtime and its store adapter. A backend
  // cannot establish physical custody by returning a matching string ID.
  const openNativeRuntime = async (options: MiniflareOptions, workerName: string) => {
    assertNamespace(namespaceId);
    if (nativeOpened || boundStore) throw new Error("fixture_namespace_already_opened");
    const workers: WorkerOptions[] | undefined = "workers" in options ? options.workers : undefined;
    if (!workers || workers.filter(worker => worker.name === workerName).length !== 1 ||
        workers.some(worker => worker.name !== workerName && worker.kvNamespaces !== undefined)) {
      throw new Error("fixture_native_namespace_configuration_invalid");
    }
    const controlNames = new Set(workers.filter(worker => worker.name !== workerName).map(worker => worker.name));
    nativeOpened = true;
    const { Miniflare } = await import("miniflare");
    const runtime = new Miniflare({ ...options, kvPersist: namespaceDirectory,
      defaultPersistRoot: join(directory, "state"), unsafeDevRegistryPath: join(directory, "registry"),
      cf: false, telemetry: { enabled: false },
      workers: workers.map(worker => worker.name === workerName ? { ...worker, kvNamespaces: { OAUTH_KV: namespaceId } } : worker) });
    try {
      await runtime.ready;
      const native = await runtime.getKVNamespace("OAUTH_KV", workerName);
      const rows = new Map<string, { value: string; expires: number }>(); let writes = 0;
      const store = { namespaceId, rows, get writes() { return writes; },
        get: (key: string, options?: string | { type?: string }) => native.get(key, options as "text"),
        list: (options?: { prefix?: string; limit?: number; cursor?: string }) => native.list(options),
        async put(key: string, value: string, options?: { expiration?: number; expirationTtl?: number }) {
          writes++; await native.put(key, value, options);
          rows.set(key, { value, expires: options?.expiration ? options.expiration * 1000 : Date.now() + (options?.expirationTtl ?? 86_400) * 1000 });
        },
        async delete(key: string) { writes++; await native.delete(key); rows.delete(key); },
      };
      boundStore = store;
      // Do not export getKVNamespace/getBindings/setOptions or a mutable
      // Miniflare instance. Internal control workers have no storage binding.
      const execution = Object.freeze({
        get ready() { return runtime.ready; },
        dispatchFetch: runtime.dispatchFetch.bind(runtime),
        getControlWorker: (name: string) => {
          if (!controlNames.has(name)) {
            throw new Error("fixture_control_worker_invalid");
          }
          return runtime.getWorker(name);
        },
        dispose: () => runtime.dispose(),
      });
      return { execution, store };
    } catch (error) {
      update("uncertain");
      try { await runtime.dispose(); } catch (cleanup) { throw new AggregateError([error, cleanup], "fixture_native_open_cleanup_failed"); }
      throw error;
    }
  };
  return { path, directory, namespaceId, namespaceDirectory,
    openNamespace: () => {
      if (state !== "reserved") throw new Error("fixture_namespace_already_opened");
      update("active_grant_possible");
      mkdirSync(namespaceDirectory, { mode: 0o700 });
    },
    assertNamespace, assertBoundStore,
    registerMemoryStore: (store: LocalOAuthStore) => {
      assertNamespace(store.namespaceId);
      if (nativeOpened || boundStore) throw new Error("fixture_namespace_already_opened");
      boundStore = store;
    },
    claimBoundary: (boundary: object, store: LocalOAuthStore) => {
      assertBoundStore(store);
      if (claimedBy) throw new Error("fixture_namespace_already_claimed");
      claimedBy = boundary;
    },
    assertBoundary: (boundary: object) => {
      assertNamespace(namespaceId);
      if (claimedBy !== boundary) throw new Error("fixture_boundary_owner_mismatch");
    },
    nativeBackend: () => Object.freeze({ directory, namespaceId, namespaceDirectory, assertNamespace,
      openNativeRuntime, uncertain: () => update("uncertain") }),
    activeGrantPossible: () => update("active_grant_possible"), close: () => update("closed"), uncertain: () => update("uncertain") };
}

export type DisposableOAuthOwner = ReturnType<typeof reserveDisposableOAuthOwner>;
export type NativeOAuthOwner = ReturnType<DisposableOAuthOwner["nativeBackend"]>;
