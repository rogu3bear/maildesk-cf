/** Test-only, single-process admission. This is not a distributed OAuth authority. */
export interface LocalFixtureLimits {
  endsAt: number;
  now?: () => number;
  monotonicNow?: () => number;
  maxRequests?: number;
  maxQueued?: number;
  maxWrites?: number;
  maxWriteBytes?: number;
  maxRecords?: number;
  maxStoredBytes?: number;
  maxStorageCalls?: number;
  maxQueuedStorageCalls?: number;
  maxOperationMs?: number;
}

export class LocalFixtureUnavailable extends Error {}

export interface LocalOAuthStore {
  readonly namespaceId: string;
  get(key: string, options?: string | { type?: string }): Promise<unknown>;
  list(options?: { prefix?: string; limit?: number; cursor?: string }): Promise<{ keys: { name: string }[]; list_complete: boolean; cursor?: string }>;
  put(key: string, value: string, options?: { expiration?: number; expirationTtl?: number }): Promise<void>;
  delete(key: string): Promise<void>;
}

export interface LocalFixtureOwner {
  readonly namespaceId: string;
  assertNamespace(namespaceId: string): void;
  claimBoundary(boundary: object, store: LocalOAuthStore): void;
  assertBoundary(boundary: object): void;
  uncertain(): void;
  close(): void;
}

export interface LocalExecutionContext {
  waitUntil(promise: Promise<unknown>): void;
  passThroughOnException(): void;
  props: Record<string, unknown>;
}

export class FixtureDeferredWork {
  private readonly pending: Promise<unknown>[] = [];
  private finished = false;
  private failure = false;
  constructor(private readonly failed: () => void = () => {},
    private readonly observe: <T>(promise: Promise<T>) => Promise<T> = promise => promise) {}
  waitUntil(promise: Promise<unknown>): void {
    if (this.finished) {
      void Promise.resolve(promise).catch(() => {});
      this.failed(); throw new LocalFixtureUnavailable("late_fixture_work");
    }
    // Attach rejection handling immediately, while retaining the actual outcome.
    const observed = this.observe(Promise.resolve(promise)).catch(() => { this.failure = true; this.failed(); });
    this.pending.push(observed);
    if (this.pending.length > 128) {
      this.failure = true; this.failed(); throw new LocalFixtureUnavailable("deferred_work_limit");
    }
  }
  async drain(): Promise<void> {
    for (let index = 0; index < this.pending.length;) {
      const batch = this.pending.slice(index); index = this.pending.length;
      await Promise.all(batch);
    }
    if (this.failure) throw new LocalFixtureUnavailable("fixture_deferred_write_failed");
  }
  get version(): number { return this.pending.length; }
  finish(): void { this.finished = true; }
}

export class LocalFixtureOperation {
  readonly deferred: FixtureDeferredWork;
  private active = true;
  private io: Promise<unknown> = Promise.resolve();
  constructor(private readonly owner: LocalOAuthBoundary) {
    this.deferred = new FixtureDeferredWork(() => owner.uncertain(), promise => owner.observeWork(promise));
  }
  executionContext(): LocalExecutionContext {
    return { waitUntil: (promise: Promise<unknown>) => this.deferred.waitUntil(promise), passThroughOnException() {}, props: {} };
  }
  private serial<T>(operation: () => Promise<T>): Promise<T> {
    this.owner.reserveStorageCall();
    const result = this.io.then(async () => {
      if (!this.active || !this.owner.operationAuthorityAvailable()) {
        this.owner.uncertain(); throw new LocalFixtureUnavailable("fixture_write_authority_lost");
      }
      return this.owner.observeIo(Promise.resolve().then(operation));
    }).finally(() => this.owner.storageCallSettled());
    this.io = result.catch(error => { this.owner.uncertain(); throw error; });
    // A provider may attach a handler later; do not create an unhandled rejection.
    void this.io.catch(() => {});
    return result;
  }
  store(raw: LocalOAuthStore): LocalOAuthStore {
    this.owner.assertStore(raw);
    return {
      namespaceId: raw.namespaceId,
      get: (key, options) => this.serial(() => raw.get(key, options)),
      list: options => this.serial(() => raw.list(options)),
      put: async (key, value, options) => this.serial(async () => {
        if (typeof value !== "string") throw new LocalFixtureUnavailable("fixture_string_storage_only");
        this.owner.reservePut(key, value); await raw.put(key, value, options);
      }),
      delete: async (key: string) => this.serial(async () => {
        this.owner.reserveDelete(); await raw.delete(key); this.owner.confirmDelete(key);
      }),
    };
  }
  async drain(): Promise<void> {
    // Reach a fixed point: deferred work can enqueue IO and its continuations
    // can register more deferred work. A fixed number of drain passes is unsafe.
    let failed = false;
    for (;;) {
      const version = this.deferred.version, io = this.io;
      // Neither rejection may skip the other already-started branch.
      const settled = await Promise.allSettled([this.deferred.drain(), io]);
      failed ||= settled.some(result => result.status === "rejected");
      await Promise.resolve();
      if (version === this.deferred.version && io === this.io) break;
    }
    if (failed) throw new LocalFixtureUnavailable("fixture_drain_failed");
  }
  finish(): void { this.active = false; this.deferred.finish(); }
}

export class LocalOAuthBoundary {
  private state: "ready" | "closing" | "closed" | "uncertain" = "ready";
  private tail: Promise<unknown> = Promise.resolve();
  private queued = 0;
  private requests = 0;
  private writes = 0;
  private writtenBytes = 0;
  private readonly records = new Map<string, number>();
  private registration: { endsAt: number; monotonicEndsAt: number; spent: boolean } | undefined;
  private store: LocalOAuthStore | undefined;
  private attaching = false;
  private owner: LocalFixtureOwner | undefined;
  private storageCalls = 0;
  private queuedStorageCalls = 0;
  private inFlightIo = 0;
  private pendingWork = 0;
  private readonly clock: () => number;
  private readonly monotonic: () => number;
  private readonly monotonicEndsAt: number;
  readonly limits: Required<LocalFixtureLimits>;
  constructor(limits: LocalFixtureLimits) {
    this.clock = limits.now ?? Date.now;
    this.monotonic = limits.monotonicNow ?? (() => performance.now());
    const now = this.clock(), monotonic = this.monotonic();
    if (!Number.isFinite(now) || !Number.isFinite(monotonic) || !Number.isSafeInteger(limits.endsAt) || limits.endsAt <= now || limits.endsAt - now > 900_000) {
      throw new LocalFixtureUnavailable("invalid_fixture_lease");
    }
    this.monotonicEndsAt = monotonic + limits.endsAt - now;
    this.limits = { maxRequests: 1_000, maxQueued: 8, maxWrites: 512,
      maxStorageCalls: 2_048, maxQueuedStorageCalls: 128, maxOperationMs: 5_000,
      maxWriteBytes: 1_048_576, maxRecords: 128, maxStoredBytes: 262_144, ...limits, now: this.clock, monotonicNow: this.monotonic };
    for (const key of ["maxRequests", "maxQueued", "maxWrites", "maxWriteBytes", "maxRecords", "maxStoredBytes",
      "maxStorageCalls", "maxQueuedStorageCalls", "maxOperationMs"] as const) {
      if (!Number.isSafeInteger(this.limits[key]) || this.limits[key] <= 0) throw new LocalFixtureUnavailable("invalid_fixture_limit");
    }
    if (this.limits.maxOperationMs > 10_000) throw new LocalFixtureUnavailable("invalid_fixture_limit");
  }
  async attachEmptyStore(store: LocalOAuthStore, owner: LocalFixtureOwner): Promise<void> {
    if (this.store || this.attaching || this.queued || !this.writeAuthorityAvailable()) throw new LocalFixtureUnavailable("fixture_store_already_attached");
    this.attaching = true;
    try {
      owner.claimBoundary(this, store);
      this.owner = owner;
      this.reserveStorageCall();
      const listing = this.observeIo(Promise.resolve().then(() => store.list({ limit: 1 })))
        .finally(() => this.storageCallSettled());
      const existing = await this.bounded(listing, this.limits.maxOperationMs);
      if (existing.keys.length || !existing.list_complete) throw new LocalFixtureUnavailable("fixture_store_resume_forbidden");
      this.store = store;
    } catch (error) { this.uncertain(); throw error; }
    finally { this.attaching = false; }
  }
  assertStore(store: LocalOAuthStore): void {
    if (store !== this.store) { this.uncertain(); throw new LocalFixtureUnavailable("foreign_fixture_store"); }
  }
  uncertain(): void {
    if (this.state === "uncertain") return;
    this.state = "uncertain";
    // The pre-existing exclusive journal remains non-resumable if fsync fails.
    try { this.owner?.uncertain(); } catch { /* Admission stays closed. */ }
  }
  private leaseAvailable(): boolean {
    try {
      const now = this.clock(), monotonic = this.monotonic();
      if (!Number.isFinite(now) || !Number.isFinite(monotonic)) this.uncertain();
      else if ((now >= this.limits.endsAt || monotonic >= this.monotonicEndsAt) && this.state !== "closed") this.uncertain();
    } catch { this.uncertain(); }
    return this.state === "ready" || this.state === "closing";
  }
  operationAuthorityAvailable(): boolean {
    if (!this.leaseAvailable()) return false;
    try { this.owner?.assertBoundary(this); }
    catch { this.uncertain(); return false; }
    return true;
  }
  writeAuthorityAvailable(): boolean {
    return this.operationAuthorityAvailable() && this.state === "ready";
  }
  reserveStorageCall(): void {
    if (!this.operationAuthorityAvailable() || this.storageCalls >= this.limits.maxStorageCalls ||
        this.queuedStorageCalls >= this.limits.maxQueuedStorageCalls) {
      this.uncertain(); throw new LocalFixtureUnavailable("fixture_storage_call_budget_exhausted");
    }
    this.storageCalls++; this.queuedStorageCalls++;
  }
  storageCallSettled(): void { this.queuedStorageCalls--; }
  observeIo<T>(promise: Promise<T>): Promise<T> {
    this.inFlightIo++;
    const tracked = promise.finally(() => { this.inFlightIo--; });
    void tracked.catch(() => {}); return tracked;
  }
  observeWork<T>(promise: Promise<T>): Promise<T> {
    this.pendingWork++;
    const tracked = promise.finally(() => { this.pendingWork--; });
    void tracked.catch(() => {}); return tracked;
  }
  private async bounded<T>(promise: Promise<T>, milliseconds: number): Promise<T> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      return await Promise.race([promise, new Promise<never>((_, reject) => {
        timer = setTimeout(() => { this.uncertain(); reject(new LocalFixtureUnavailable("fixture_unresolved_work")); }, Math.max(0, milliseconds));
      })]);
    } finally { clearTimeout(timer); }
  }
  openRegistration(endsAt: number): void {
    if (!this.writeAuthorityAvailable() || this.queued !== 0 || this.registration || !Number.isSafeInteger(endsAt) ||
        endsAt <= this.clock() || endsAt > this.limits.endsAt || endsAt - this.clock() > 60_000) {
      throw new LocalFixtureUnavailable("registration_window_not_available");
    }
    this.registration = { endsAt, monotonicEndsAt: this.monotonic() + endsAt - this.clock(), spent: false };
  }
  private registrationAttempt(): boolean {
    if (!this.registration || this.registration.spent || this.clock() >= this.registration.endsAt || this.monotonic() >= this.registration.monotonicEndsAt) return false;
    // One attempt, even when input is rejected or a write outcome is unknown.
    this.registration.spent = true; return true;
  }
  private reserveWrite(bytes: number): void {
    if (!this.operationAuthorityAvailable() || ++this.writes > this.limits.maxWrites ||
        this.writtenBytes + bytes > this.limits.maxWriteBytes) {
      this.uncertain(); throw new LocalFixtureUnavailable("fixture_storage_budget_exhausted");
    }
    this.writtenBytes += bytes;
  }
  reservePut(key: string, value: string): void {
    const bytes = new TextEncoder().encode(key).byteLength + new TextEncoder().encode(value).byteLength;
    this.reserveWrite(bytes);
    const nextBytes = [...this.records.values()].reduce((sum, value) => sum + value, 0) - (this.records.get(key) ?? 0) + bytes;
    if ((!this.records.has(key) && this.records.size >= this.limits.maxRecords) || nextBytes > this.limits.maxStoredBytes) {
      this.uncertain(); throw new LocalFixtureUnavailable("fixture_record_budget_exhausted");
    }
    // Reserve before writing; uncertainty never restores this capacity.
    this.records.set(key, bytes);
  }
  reserveDelete(): void { this.reserveWrite(0); }
  confirmDelete(key: string): void { this.records.delete(key); }
  async run<T>(operation: (context: LocalFixtureOperation) => Promise<T>): Promise<T> {
    if (this.attaching || !this.writeAuthorityAvailable() || this.requests >= this.limits.maxRequests || this.queued >= this.limits.maxQueued) {
      throw new LocalFixtureUnavailable("fixture_admission_closed");
    }
    this.requests++; this.queued++;
    const result = this.tail.then(async () => {
      if (!this.writeAuthorityAvailable()) throw new LocalFixtureUnavailable("fixture_admission_closed");
      const context = new LocalFixtureOperation(this);
      const remaining = Math.min(this.limits.maxOperationMs, this.limits.endsAt - this.clock(), this.monotonicEndsAt - this.monotonic());
      const completion = (async () => {
        let value: T | undefined, failed = false;
        try { value = await this.observeWork(Promise.resolve().then(() => operation(context))); }
        catch { failed = true; this.uncertain(); }
        try { await context.drain(); }
        catch { failed = true; this.uncertain(); }
        if (failed || !this.writeAuthorityAvailable()) throw new LocalFixtureUnavailable("fixture_outcome_withheld");
        return value as T;
      })();
      // A deadline ends admission, not the underlying effect. Track it until it
      // actually settles, fence its facade, and retain uncertainty for recovery.
      try { return await this.bounded(completion, remaining); }
      finally { context.finish(); }
    }).finally(() => { this.queued--; });
    this.tail = result.then(() => undefined, () => undefined);
    return result;
  }
  async dispatch(request: Request, operation: (context: LocalFixtureOperation) => Promise<Response>): Promise<Response> {
    try {
      return await this.run(async context => {
        if (new URL(request.url).pathname === "/oauth/register" && !this.registrationAttempt()) {
          return Response.json({ error: "fixture_registration_closed" }, { status: 503 });
        }
        return operation(context);
      });
    } catch { return Response.json({ error: "local_fixture_unavailable" }, { status: 503 }); }
  }
  async close(): Promise<{ state: string; quiescent: boolean }> {
    if (this.state === "ready") this.state = "closing";
    try { await this.bounded(this.tail, this.limits.maxOperationMs); } catch { this.uncertain(); }
    const quiescent = this.inFlightIo === 0 && this.pendingWork === 0 && this.queuedStorageCalls === 0 && this.queued === 0;
    if (!quiescent) this.uncertain();
    if (this.state !== "uncertain") {
      this.state = "closed";
      try { this.owner?.close(); } catch { this.uncertain(); }
    }
    return { state: this.state, quiescent };
  }
  snapshot() {
    this.writeAuthorityAvailable();
    return { state: this.state, requests: this.requests, queued: this.queued, writes: this.writes,
      storageCalls: this.storageCalls, queuedStorageCalls: this.queuedStorageCalls, inFlightIo: this.inFlightIo,
      pendingWork: this.pendingWork, quiescent: this.inFlightIo === 0 && this.pendingWork === 0 && this.queuedStorageCalls === 0 && this.queued === 0,
      writtenBytes: this.writtenBytes, records: this.records.size,
      storedBytes: [...this.records.values()].reduce((sum, value) => sum + value, 0),
      registrationOpened: !!this.registration, registrationSpent: this.registration?.spent ?? false, endsAt: this.limits.endsAt };
  }
}
