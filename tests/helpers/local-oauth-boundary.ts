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
}

export class LocalFixtureUnavailable extends Error {}

export interface LocalOAuthStore {
  get(key: string, options?: string | { type?: string }): Promise<unknown>;
  list(options?: { prefix?: string; limit?: number; cursor?: string }): Promise<{ keys: { name: string }[]; list_complete: boolean; cursor?: string }>;
  put(key: string, value: string, options?: { expiration?: number; expirationTtl?: number }): Promise<void>;
  delete(key: string): Promise<void>;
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
  constructor(private readonly failed: () => void = () => {}) {}
  waitUntil(promise: Promise<unknown>): void {
    if (this.finished) {
      void Promise.resolve(promise).catch(() => {});
      this.failed(); throw new LocalFixtureUnavailable("late_fixture_work");
    }
    // Attach rejection handling immediately, while retaining the actual outcome.
    const observed = Promise.resolve(promise).catch(() => { this.failure = true; this.failed(); });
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
    this.deferred = new FixtureDeferredWork(() => owner.uncertain());
  }
  executionContext(): LocalExecutionContext {
    return { waitUntil: (promise: Promise<unknown>) => this.deferred.waitUntil(promise), passThroughOnException() {}, props: {} };
  }
  private serial<T>(operation: () => Promise<T>): Promise<T> {
    const result = this.io.then(async () => {
      if (!this.active || !this.owner.operationAuthorityAvailable()) {
        this.owner.uncertain(); throw new LocalFixtureUnavailable("fixture_write_authority_lost");
      }
      return operation();
    });
    this.io = result.catch(error => { this.owner.uncertain(); throw error; });
    // A provider may attach a handler later; do not create an unhandled rejection.
    void this.io.catch(() => {});
    return result;
  }
  store(raw: LocalOAuthStore): LocalOAuthStore {
    this.owner.assertStore(raw);
    return {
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
    for (;;) {
      const version = this.deferred.version, io = this.io;
      await this.deferred.drain(); await io; await Promise.resolve();
      if (version === this.deferred.version && io === this.io) return;
    }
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
      maxWriteBytes: 1_048_576, maxRecords: 128, maxStoredBytes: 262_144, ...limits, now: this.clock, monotonicNow: this.monotonic };
    for (const key of ["maxRequests", "maxQueued", "maxWrites", "maxWriteBytes", "maxRecords", "maxStoredBytes"] as const) {
      if (!Number.isSafeInteger(this.limits[key]) || this.limits[key] <= 0) throw new LocalFixtureUnavailable("invalid_fixture_limit");
    }
  }
  async attachEmptyStore(store: LocalOAuthStore): Promise<void> {
    if (this.store || this.attaching || this.queued || !this.writeAuthorityAvailable()) throw new LocalFixtureUnavailable("fixture_store_already_attached");
    this.attaching = true;
    try {
      const existing = await store.list({ limit: 1 });
      if (existing.keys.length || !existing.list_complete) throw new LocalFixtureUnavailable("fixture_store_resume_forbidden");
      this.store = store;
    } catch (error) { this.uncertain(); throw error; }
    finally { this.attaching = false; }
  }
  assertStore(store: LocalOAuthStore): void {
    if (store !== this.store) { this.uncertain(); throw new LocalFixtureUnavailable("foreign_fixture_store"); }
  }
  uncertain(): void { this.state = "uncertain"; }
  operationAuthorityAvailable(): boolean { return this.state === "ready" || this.state === "closing"; }
  writeAuthorityAvailable(): boolean {
    try {
      const now = this.clock(), monotonic = this.monotonic();
      if (!Number.isFinite(now) || !Number.isFinite(monotonic)) this.uncertain();
      else if ((now >= this.limits.endsAt || monotonic >= this.monotonicEndsAt) && this.state === "ready") this.state = "closing";
    } catch { this.uncertain(); }
    return this.state === "ready";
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
      let value: T | undefined, failure: unknown;
      try { value = await operation(context); }
      catch (error) { failure = error; this.uncertain(); }
      try { await context.drain(); }
      catch (error) { failure ??= error; this.uncertain(); }
      finally { context.finish(); }
      if (failure || !this.writeAuthorityAvailable()) throw new LocalFixtureUnavailable("fixture_outcome_withheld");
      return value as T;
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
  async close(): Promise<void> {
    if (this.state === "ready") this.state = "closing";
    await this.tail;
    if (this.state !== "uncertain") this.state = "closed";
  }
  snapshot() {
    this.writeAuthorityAvailable();
    return { state: this.state, requests: this.requests, queued: this.queued, writes: this.writes,
      writtenBytes: this.writtenBytes, records: this.records.size,
      storedBytes: [...this.records.values()].reduce((sum, value) => sum + value, 0),
      registrationOpened: !!this.registration, registrationSpent: this.registration?.spent ?? false, endsAt: this.limits.endsAt };
  }
}
