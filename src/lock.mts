import { randomBytes } from "node:crypto";
import { open, readFile, unlink } from "node:fs/promises";
import { hostname } from "node:os";
import { dirname } from "node:path";
import { Duration, Effect, Schema } from "effect";
import { UserError } from "./domain.mts";
import { ensurePrivateDir, errorMessage, isErrnoCode } from "./paths.mts";

export const LockPayloadSchema = Schema.Struct({
  pid: Schema.Number,
  startedAt: Schema.Number,
  host: Schema.String,
  nonce: Schema.String,
});

export type LockPayload = Schema.Schema.Type<typeof LockPayloadSchema>;
const LockPayloadJsonSchema = Schema.fromJsonString(LockPayloadSchema);

export interface LockOptions {
  readonly timeoutMs?: number;
  readonly staleTtlMs?: number;
  readonly retryBaseMs?: number;
  readonly retryMaxMs?: number;
}

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_STALE_TTL_MS = 60_000;
const DEFAULT_RETRY_BASE_MS = 15;
const DEFAULT_RETRY_MAX_MS = 150;

const isPidAlive = (pid: number): boolean =>
  Effect.runSync(
    Effect.try({
      try: () => {
        process.kill(pid, 0);
        return true;
      },
      catch: (cause) => isErrnoCode(cause, "EPERM"),
    }).pipe(Effect.catch((alive) => Effect.succeed(alive))),
  );

const readLockPayload = (lockPath: string): Effect.Effect<LockPayload | undefined> =>
  Effect.tryPromise({
    try: () => readFile(lockPath, "utf8"),
    catch: () => undefined,
  }).pipe(
    Effect.flatMap((raw) =>
      raw === undefined
        ? Effect.succeed(undefined)
        : Schema.decodeUnknownEffect(LockPayloadJsonSchema)(raw).pipe(
            Effect.catch(() => Effect.succeed(undefined)),
          ),
    ),
    Effect.catch(() => Effect.succeed(undefined)),
  );

const isStale = (payload: LockPayload, nowMs: number, staleTtlMs: number): boolean => {
  if (nowMs - payload.startedAt >= staleTtlMs) {
    return true;
  }
  if (payload.host === hostname()) {
    return !Number.isInteger(payload.pid) || payload.pid <= 0 || !isPidAlive(payload.pid);
  }
  return false;
};

const tryCreateExclusive = (
  lockPath: string,
  payload: string,
): Effect.Effect<"acquired" | "exists", UserError> =>
  Effect.tryPromise({
    try: async () => {
      const handle = await open(lockPath, "wx", 0o600);
      await handle.writeFile(payload, "utf8");
      await handle.sync();
      await handle.close();
      return "acquired" as const;
    },
    catch: (cause) =>
      isErrnoCode(cause, "EEXIST")
        ? ("exists" as const)
        : new UserError({ message: `failed to acquire lock ${lockPath}: ${errorMessage(cause)}` }),
  }).pipe(
    Effect.catch((err) =>
      err === "exists" ? Effect.succeed("exists" as const) : Effect.fail(err),
    ),
  );

const reclaimIfStale = (
  lockPath: string,
  staleTtlMs: number,
  nowMs: number,
): Effect.Effect<boolean> =>
  Effect.gen(function* () {
    const inspected = yield* readLockPayload(lockPath);
    if (inspected === undefined) {
      return false;
    }
    if (!isStale(inspected, nowMs, staleTtlMs)) {
      return false;
    }
    const reclaimPath = `${lockPath}.reclaim`;
    const reclaimPayload = yield* Schema.encodeUnknownEffect(LockPayloadJsonSchema)({
      pid: process.pid,
      startedAt: nowMs,
      host: hostname(),
      nonce: randomBytes(12).toString("hex"),
    }).pipe(Effect.catch(() => Effect.succeed("")));
    if (reclaimPayload.length === 0) {
      return false;
    }
    const claimed = yield* tryCreateExclusive(reclaimPath, reclaimPayload).pipe(
      Effect.catch(() => Effect.succeed("exists" as const)),
    );
    if (claimed !== "acquired") {
      return false;
    }
    const rechecked = yield* readLockPayload(lockPath);
    let reaped = false;
    if (
      rechecked !== undefined &&
      rechecked.nonce === inspected.nonce &&
      isStale(rechecked, nowMs, staleTtlMs)
    ) {
      reaped = yield* Effect.tryPromise({
        try: () => unlink(lockPath).then(() => true),
        catch: () => false,
      }).pipe(Effect.catch(() => Effect.succeed(false)));
    }
    yield* Effect.tryPromise({
      try: () => unlink(reclaimPath),
      catch: () => undefined,
    }).pipe(Effect.ignore);
    return reaped;
  });

const acquireLock = (
  lockPath: string,
  options?: LockOptions,
): Effect.Effect<LockPayload, UserError> =>
  Effect.gen(function* () {
    const timeoutMs = options?.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const staleTtlMs = options?.staleTtlMs ?? DEFAULT_STALE_TTL_MS;
    const retryBaseMs = options?.retryBaseMs ?? DEFAULT_RETRY_BASE_MS;
    const retryMaxMs = options?.retryMaxMs ?? DEFAULT_RETRY_MAX_MS;

    yield* ensurePrivateDir(dirname(lockPath));
    const nonce = randomBytes(16).toString("hex");
    const startedAt = Date.now();
    const token: LockPayload = {
      pid: process.pid,
      startedAt,
      host: hostname(),
      nonce,
    };
    const encoded = yield* Schema.encodeUnknownEffect(LockPayloadJsonSchema)(token).pipe(
      Effect.mapError((cause) => new UserError({ message: errorMessage(cause) })),
    );

    const deadline = startedAt + timeoutMs;
    let attempt = 0;

    while (true) {
      const outcome = yield* tryCreateExclusive(lockPath, encoded);
      if (outcome === "acquired") {
        return token;
      }
      const now = Date.now();
      const reaped = yield* reclaimIfStale(lockPath, staleTtlMs, now);
      if (reaped) {
        continue;
      }
      if (now >= deadline) {
        return yield* new UserError({
          message: `timed out acquiring backend lock ${lockPath} after ${String(timeoutMs)}ms`,
        });
      }
      const exp = Math.min(retryMaxMs, retryBaseMs * 2 ** Math.min(attempt, 6));
      const jitter = Math.floor(Math.random() * retryBaseMs);
      yield* Effect.sleep(Duration.millis(Math.min(retryMaxMs, exp + jitter)));
      attempt += 1;
    }
  });

const releaseLock = (lockPath: string, token: LockPayload): Effect.Effect<void> =>
  Effect.gen(function* () {
    const current = yield* readLockPayload(lockPath);
    if (current === undefined || current.nonce !== token.nonce) {
      return;
    }
    yield* Effect.tryPromise({
      try: () => unlink(lockPath),
      catch: () => undefined,
    }).pipe(Effect.ignore);
  });

export const withBackendLock = <A, E, R>(
  lockPath: string,
  effect: Effect.Effect<A, E, R>,
  options?: LockOptions,
): Effect.Effect<A, E | UserError, R> =>
  Effect.acquireUseRelease(
    acquireLock(lockPath, options),
    () => effect,
    (token) => releaseLock(lockPath, token),
  );
