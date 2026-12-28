import { randomBytes } from "node:crypto";
import { chmod, link, open, readFile, stat, unlink } from "node:fs/promises";
import { hostname } from "node:os";
import { dirname } from "node:path";
import { Duration, Effect, Match, Schema } from "effect";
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
  readonly malformedGraceMs?: number;
  readonly retryBaseMs?: number;
  readonly retryMaxMs?: number;
}

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_STALE_TTL_MS = 60_000;
const DEFAULT_MALFORMED_GRACE_MS = 5_000;
const DEFAULT_RETRY_BASE_MS = 15;
const DEFAULT_RETRY_MAX_MS = 150;

type InspectedLock =
  | { readonly _tag: "missing" }
  | {
      readonly _tag: "valid";
      readonly payload: LockPayload;
      readonly ino: number;
      readonly dev: number;
      readonly stale: boolean;
    }
  | {
      readonly _tag: "corrupt";
      readonly ino: number;
      readonly dev: number;
      readonly stale: boolean;
    };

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
  if (payload.host === hostname()) {
    if (!Number.isInteger(payload.pid) || payload.pid <= 0) {
      return true;
    }
    return !isPidAlive(payload.pid);
  }
  return nowMs - payload.startedAt >= staleTtlMs;
};

const inspectLock = (
  lockPath: string,
  staleTtlMs: number,
  malformedGraceMs: number,
  nowMs: number,
): Effect.Effect<InspectedLock> =>
  Effect.gen(function* () {
    const info = yield* Effect.tryPromise({
      try: () => stat(lockPath),
      catch: () => undefined,
    }).pipe(Effect.catch(() => Effect.succeed(undefined)));
    if (info === undefined) {
      return { _tag: "missing" } as const;
    }
    const payload = yield* readLockPayload(lockPath);
    if (payload === undefined) {
      return {
        _tag: "corrupt",
        ino: info.ino,
        dev: info.dev,
        stale: nowMs - info.mtimeMs >= malformedGraceMs,
      } as const;
    }
    return {
      _tag: "valid",
      payload,
      ino: info.ino,
      dev: info.dev,
      stale: isStale(payload, nowMs, staleTtlMs),
    } as const;
  });

const sameInspectedEntry = (left: InspectedLock, right: InspectedLock): boolean =>
  Match.valueTags(left, {
    missing: () => false,
    valid: (l) =>
      Match.valueTags(right, {
        missing: () => false,
        corrupt: () => false,
        valid: (r) => l.payload.nonce === r.payload.nonce && l.ino === r.ino && l.dev === r.dev,
      }),
    corrupt: (l) =>
      Match.valueTags(right, {
        missing: () => false,
        valid: () => false,
        corrupt: (r) => l.ino === r.ino && l.dev === r.dev,
      }),
  });

const isStaleEntry = (entry: InspectedLock): boolean =>
  Match.valueTags(entry, {
    missing: () => false,
    valid: (v) => v.stale,
    corrupt: (c) => c.stale,
  });

const isMissingEntry = (entry: InspectedLock): boolean =>
  Match.valueTags(entry, {
    missing: () => true,
    valid: () => false,
    corrupt: () => false,
  });

const unlinkQuietly = (path: string): Effect.Effect<boolean> =>
  Effect.tryPromise({
    try: () => unlink(path).then(() => true),
    catch: () => false,
  }).pipe(Effect.catch(() => Effect.succeed(false)));

const tryCreateExclusive = (
  lockPath: string,
  payload: string,
): Effect.Effect<"acquired" | "exists", UserError> => {
  const tmpPath = `${lockPath}.tmp-${String(process.pid)}-${randomBytes(8).toString("hex")}`;
  return Effect.gen(function* () {
    yield* Effect.acquireUseRelease(
      Effect.tryPromise({
        try: () => open(tmpPath, "wx", 0o600),
        catch: (cause) =>
          new UserError({ message: `failed to stage lock ${lockPath}: ${errorMessage(cause)}` }),
      }),
      (handle) =>
        Effect.tryPromise({
          try: async () => {
            await handle.writeFile(payload, "utf8");
            await handle.sync();
          },
          catch: (cause) =>
            new UserError({ message: `failed to write lock ${lockPath}: ${errorMessage(cause)}` }),
        }),
      (handle) =>
        Effect.tryPromise({
          try: () => handle.close(),
          catch: () => undefined,
        }).pipe(Effect.ignore),
    );
    yield* Effect.tryPromise({
      try: () => chmod(tmpPath, 0o600),
      catch: (cause) =>
        new UserError({ message: `failed to secure lock ${lockPath}: ${errorMessage(cause)}` }),
    });
    return yield* Effect.tryPromise({
      try: () => link(tmpPath, lockPath).then(() => "acquired" as const),
      catch: (cause) =>
        isErrnoCode(cause, "EEXIST")
          ? ("exists" as const)
          : new UserError({
              message: `failed to acquire lock ${lockPath}: ${errorMessage(cause)}`,
            }),
    }).pipe(
      Effect.catch((err) =>
        err === "exists" ? Effect.succeed("exists" as const) : Effect.fail(err),
      ),
    );
  }).pipe(Effect.ensuring(unlinkQuietly(tmpPath).pipe(Effect.asVoid)));
};

const releaseLock = (lockPath: string, token: LockPayload): Effect.Effect<void> =>
  Effect.gen(function* () {
    const current = yield* readLockPayload(lockPath);
    if (current === undefined || current.nonce !== token.nonce) {
      return;
    }
    yield* unlinkQuietly(lockPath).pipe(Effect.asVoid);
  });

const acquireReclaimToken = (
  reclaimPath: string,
  token: LockPayload,
  staleTtlMs: number,
  malformedGraceMs: number,
  nowMs: number,
): Effect.Effect<boolean> =>
  Effect.gen(function* () {
    const encoded = yield* Schema.encodeUnknownEffect(LockPayloadJsonSchema)(token).pipe(
      Effect.catch(() => Effect.succeed("")),
    );
    if (encoded.length === 0) {
      return false;
    }
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const claimed = yield* tryCreateExclusive(reclaimPath, encoded).pipe(
        Effect.catch(() => Effect.succeed("exists" as const)),
      );
      if (claimed === "acquired") {
        return true;
      }
      const inspected = yield* inspectLock(reclaimPath, staleTtlMs, malformedGraceMs, nowMs);
      if (isMissingEntry(inspected)) {
        continue;
      }
      if (!isStaleEntry(inspected)) {
        return false;
      }
      const rechecked = yield* inspectLock(reclaimPath, staleTtlMs, malformedGraceMs, nowMs);
      if (isStaleEntry(rechecked) && sameInspectedEntry(inspected, rechecked)) {
        yield* unlinkQuietly(reclaimPath);
        continue;
      }
      return false;
    }
    return false;
  });

const reclaimIfStale = (
  lockPath: string,
  staleTtlMs: number,
  malformedGraceMs: number,
  nowMs: number,
): Effect.Effect<boolean> =>
  Effect.gen(function* () {
    const inspected = yield* inspectLock(lockPath, staleTtlMs, malformedGraceMs, nowMs);
    if (!isStaleEntry(inspected)) {
      return false;
    }
    const reclaimPath = `${lockPath}.reclaim`;
    const reclaimToken: LockPayload = {
      pid: process.pid,
      startedAt: nowMs,
      host: hostname(),
      nonce: randomBytes(12).toString("hex"),
    };
    const acquired = yield* acquireReclaimToken(
      reclaimPath,
      reclaimToken,
      staleTtlMs,
      malformedGraceMs,
      nowMs,
    );
    if (!acquired) {
      return false;
    }
    return yield* Effect.gen(function* () {
      const rechecked = yield* inspectLock(lockPath, staleTtlMs, malformedGraceMs, nowMs);
      if (isStaleEntry(rechecked) && sameInspectedEntry(inspected, rechecked)) {
        return yield* unlinkQuietly(lockPath);
      }
      return false;
    }).pipe(Effect.ensuring(releaseLock(reclaimPath, reclaimToken)));
  });

const acquireLock = (
  lockPath: string,
  options?: LockOptions,
): Effect.Effect<LockPayload, UserError> =>
  Effect.gen(function* () {
    const timeoutMs = options?.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const staleTtlMs = options?.staleTtlMs ?? DEFAULT_STALE_TTL_MS;
    const malformedGraceMs = options?.malformedGraceMs ?? DEFAULT_MALFORMED_GRACE_MS;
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
      const reaped = yield* reclaimIfStale(lockPath, staleTtlMs, malformedGraceMs, now);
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
