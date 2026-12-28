import { randomBytes } from "node:crypto";
import {
  chmod,
  link,
  lstat,
  mkdtemp,
  open,
  readdir,
  readFile,
  rename,
  rm,
  rmdir,
  unlink,
} from "node:fs/promises";
import { hostname } from "node:os";
import { dirname, join } from "node:path";
import { Duration, Effect, Exit, Match, Schema } from "effect";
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
  readonly readText?: (path: string) => Effect.Effect<string, unknown>;
}

type LockReadResult =
  | { readonly _tag: "Missing" }
  | { readonly _tag: "ReadError"; readonly message: string }
  | { readonly _tag: "Corrupt" }
  | { readonly _tag: "Valid"; readonly payload: LockPayload };

const defaultReadText = (path: string): Effect.Effect<string, unknown> =>
  Effect.tryPromise({
    try: () => readFile(path, "utf8"),
    catch: (cause) => cause,
  });

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_STALE_TTL_MS = 60_000;
const DEFAULT_MALFORMED_GRACE_MS = 2_000;
const DEFAULT_RETRY_BASE_MS = 5;
const DEFAULT_RETRY_MAX_MS = 50;

const isPidDead = (pid: number): boolean =>
  Effect.runSync(
    Effect.try({
      try: () => {
        process.kill(pid, 0);
        return false;
      },
      catch: (cause) => isErrnoCode(cause, "ESRCH"),
    }).pipe(Effect.catch((dead) => Effect.succeed(dead))),
  );

const lstatQuietly = (path: string) =>
  Effect.tryPromise({
    try: () => lstat(path),
    catch: () => undefined,
  }).pipe(Effect.catch(() => Effect.succeed(undefined)));

const readLockPayload = (
  lockPath: string,
  readText: (path: string) => Effect.Effect<string, unknown> = defaultReadText,
): Effect.Effect<LockReadResult> =>
  readText(lockPath).pipe(
    Effect.mapError((cause): LockReadResult =>
      isErrnoCode(cause, "ENOENT")
        ? { _tag: "Missing" }
        : { _tag: "ReadError", message: errorMessage(cause) },
    ),
    Effect.flatMap((raw) =>
      Schema.decodeUnknownEffect(LockPayloadJsonSchema)(raw).pipe(
        Effect.map((payload): LockReadResult => ({ _tag: "Valid", payload })),
        Effect.catch(() => Effect.succeed<LockReadResult>({ _tag: "Corrupt" })),
      ),
    ),
    Effect.catch((result) => Effect.succeed(result)),
  );

const isAbandoned = (
  filePath: string,
  expectedNonce: string | undefined,
  nowMs: number,
  staleTtlMs: number,
  malformedGraceMs: number,
  readText?: (path: string) => Effect.Effect<string, unknown>,
): Effect.Effect<boolean, UserError> =>
  Effect.gen(function* () {
    const info = yield* lstatQuietly(filePath);
    if (info === undefined || !info.isFile()) {
      return false;
    }
    const read = yield* readLockPayload(filePath, readText);
    return yield* Match.value(read).pipe(
      Match.tag("Missing", () => Effect.succeed(false)),
      Match.tag("ReadError", ({ message }) =>
        Effect.fail(new UserError({ message: `failed to read lock ${filePath}: ${message}` })),
      ),
      Match.tag("Corrupt", () => Effect.succeed(nowMs - info.mtimeMs >= malformedGraceMs)),
      Match.tag("Valid", ({ payload: owner }) => {
        if (
          !Number.isSafeInteger(owner.pid) ||
          owner.pid <= 0 ||
          owner.host.length === 0 ||
          owner.nonce.length === 0 ||
          (expectedNonce !== undefined && owner.nonce !== expectedNonce)
        ) {
          return Effect.succeed(nowMs - info.mtimeMs >= malformedGraceMs);
        }
        if (owner.host !== hostname()) {
          return Effect.succeed(nowMs - owner.startedAt >= staleTtlMs);
        }
        return Effect.succeed(isPidDead(owner.pid));
      }),
      Match.exhaustive,
    );
  });

const unlinkStatus = (path: string): Effect.Effect<"removed" | "missing" | "failed"> =>
  Effect.tryPromise({
    try: () => unlink(path).then(() => "removed" as const),
    catch: (cause) => (isErrnoCode(cause, "ENOENT") ? ("missing" as const) : ("failed" as const)),
  }).pipe(Effect.catch((status) => Effect.succeed(status)));

const removeDirQuietly = (dir: string): Effect.Effect<void> =>
  Effect.tryPromise({
    try: () => rm(dir, { recursive: true, force: true }),
    catch: () => undefined,
  }).pipe(Effect.ignore);

const rmdirQuietly = (dir: string): Effect.Effect<void> =>
  Effect.tryPromise({
    try: () => rmdir(dir),
    catch: () => undefined,
  }).pipe(Effect.ignore);

const releaseDirTicket = (dir: string, nonce: string): Effect.Effect<void> =>
  // A concurrent reaper can only unlink this ticket, never a successor's.
  Effect.tryPromise({
    try: () => rm(join(dir, nonce), { force: true }),
    catch: () => undefined,
  }).pipe(Effect.ignore, Effect.andThen(rmdirQuietly(dir)));

const recoverDir = (
  dir: string,
  nowMs: number,
  staleTtlMs: number,
  malformedGraceMs: number,
  readText?: (path: string) => Effect.Effect<string, unknown>,
): Effect.Effect<void, UserError> =>
  Effect.gen(function* () {
    const info = yield* lstatQuietly(dir);
    if (info === undefined) {
      return;
    }
    if (!info.isDirectory() || info.isSymbolicLink()) {
      return yield* new UserError({ message: `invalid lock ${dir}` });
    }
    const entries = yield* Effect.tryPromise({
      try: () => readdir(dir),
      catch: () => [] as ReadonlyArray<string>,
    }).pipe(Effect.catch(() => Effect.succeed([] as ReadonlyArray<string>)));
    if (entries.length === 0) {
      yield* rmdirQuietly(dir);
      return;
    }
    for (const nonce of entries) {
      if (
        yield* isAbandoned(join(dir, nonce), nonce, nowMs, staleTtlMs, malformedGraceMs, readText)
      ) {
        yield* releaseDirTicket(dir, nonce);
      }
    }
  });

const writeTicket = (ticketPath: string, payload: string): Effect.Effect<void, UserError> =>
  Effect.gen(function* () {
    yield* Effect.acquireUseRelease(
      Effect.tryPromise({
        try: () => open(ticketPath, "wx", 0o600),
        catch: (cause) =>
          new UserError({ message: `failed to stage lock ${ticketPath}: ${errorMessage(cause)}` }),
      }),
      (handle) =>
        Effect.tryPromise({
          try: async () => {
            await handle.writeFile(payload, "utf8");
            await handle.sync();
          },
          catch: (cause) =>
            new UserError({
              message: `failed to write lock ${ticketPath}: ${errorMessage(cause)}`,
            }),
        }),
      (handle) =>
        Effect.tryPromise({
          try: () => handle.close(),
          catch: () => undefined,
        }).pipe(Effect.ignore),
    );
    yield* Effect.tryPromise({
      try: () => chmod(ticketPath, 0o600),
      catch: (cause) =>
        new UserError({ message: `failed to secure lock ${ticketPath}: ${errorMessage(cause)}` }),
    });
  });

const tryRenameDir = (
  stage: string,
  dir: string,
  lockPath: string,
): Effect.Effect<"acquired" | "exists", UserError> =>
  Effect.tryPromise({
    try: () => rename(stage, dir).then(() => "acquired" as const),
    catch: (cause) =>
      isErrnoCode(cause, "EEXIST") || isErrnoCode(cause, "ENOTEMPTY")
        ? ("exists" as const)
        : new UserError({
            message: `cannot acquire ${lockPath}: ${errorMessage(cause)}`,
          }),
  }).pipe(
    Effect.catch((err) =>
      err === "exists" ? Effect.succeed("exists" as const) : Effect.fail(err),
    ),
  );

const tryLinkTicket = (
  ticketPath: string,
  lockPath: string,
): Effect.Effect<"acquired" | "exists", UserError> =>
  Effect.tryPromise({
    try: () => link(ticketPath, lockPath).then(() => "acquired" as const),
    catch: (cause) =>
      isErrnoCode(cause, "EEXIST")
        ? ("exists" as const)
        : new UserError({
            message: `cannot publish ${lockPath}: ${errorMessage(cause)}`,
          }),
  }).pipe(
    Effect.catch((err) =>
      err === "exists" ? Effect.succeed("exists" as const) : Effect.fail(err),
    ),
  );

const releaseLock = (
  lockPath: string,
  token: LockPayload,
  readText?: (path: string) => Effect.Effect<string, unknown>,
): Effect.Effect<void> =>
  Effect.gen(function* () {
    const current = yield* readLockPayload(lockPath, readText);
    const ownsLock = Match.value(current).pipe(
      Match.tag("Valid", ({ payload }) => payload.nonce === token.nonce),
      Match.tag("Missing", () => false),
      Match.tag("ReadError", () => false),
      Match.tag("Corrupt", () => false),
      Match.exhaustive,
    );
    if (ownsLock) {
      yield* unlinkStatus(lockPath);
    }
    yield* releaseDirTicket(`${lockPath}.d`, token.nonce);
  });

const retryDelay = (retryBaseMs: number, retryMaxMs: number, attempt: number) => {
  const exp = Math.min(retryMaxMs, retryBaseMs * 2 ** Math.min(attempt, 6));
  const jitter = Math.floor(Math.random() * retryBaseMs);
  return Duration.millis(Math.min(retryMaxMs, exp + jitter));
};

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
    const dir = `${lockPath}.d`;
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
    const stage = yield* Effect.tryPromise({
      try: () => mkdtemp(`${lockPath}.claim-`),
      catch: (cause) =>
        new UserError({ message: `failed to stage lock ${lockPath}: ${errorMessage(cause)}` }),
    });

    let published = false;
    const deadline = startedAt + timeoutMs;

    const cleanupOnFailure = (): Effect.Effect<void> =>
      published ? releaseDirTicket(dir, nonce) : removeDirQuietly(stage);

    return yield* Effect.uninterruptibleMask((restore) =>
      Effect.gen(function* () {
        // O_EXCL creates a complete ticket before rename publishes the nonempty directory.
        yield* writeTicket(join(stage, nonce), encoded);

        let attempt = 0;
        while (true) {
          const outcome = yield* tryRenameDir(stage, dir, lockPath);
          if (outcome === "acquired") {
            published = true;
            break;
          }
          yield* recoverDir(dir, Date.now(), staleTtlMs, malformedGraceMs, options?.readText);
          const now = Date.now();
          if (now >= deadline) {
            const dirInfo = yield* lstatQuietly(dir);
            if (dirInfo !== undefined || now >= deadline + 100) {
              return yield* new UserError({
                message: `timed out acquiring backend lock ${lockPath} after ${String(timeoutMs)}ms`,
              });
            }
          }
          yield* restore(Effect.sleep(retryDelay(retryBaseMs, retryMaxMs, attempt)));
          attempt += 1;
        }

        // The directory serializes reapers. Publish the complete ticket at the
        // interoperable lock path without ever replacing a live exclusive creator.
        let linkAttempt = 0;
        while (true) {
          const claim = yield* tryLinkTicket(join(dir, nonce), lockPath);
          if (claim === "acquired") {
            return token;
          }
          const abandoned = yield* isAbandoned(
            lockPath,
            undefined,
            Date.now(),
            staleTtlMs,
            malformedGraceMs,
            options?.readText,
          );
          if (abandoned) {
            const removed = yield* unlinkStatus(lockPath);
            if (removed !== "failed" && Date.now() < deadline + 5_000) {
              continue;
            }
          }
          const now = Date.now();
          if (now >= deadline) {
            return yield* new UserError({
              message: `timed out acquiring backend lock ${lockPath} after ${String(timeoutMs)}ms`,
            });
          }
          yield* restore(Effect.sleep(retryDelay(retryBaseMs, retryMaxMs, linkAttempt)));
          linkAttempt += 1;
        }
      }).pipe(Effect.onExit((exit) => (Exit.isFailure(exit) ? cleanupOnFailure() : Effect.void))),
    );
  });

export const withBackendLock = <A, E, R>(
  lockPath: string,
  effect: Effect.Effect<A, E, R>,
  options?: LockOptions,
): Effect.Effect<A, E | UserError, R> =>
  Effect.acquireUseRelease(
    acquireLock(lockPath, options),
    () => effect,
    (token) => releaseLock(lockPath, token, options?.readText),
  );
