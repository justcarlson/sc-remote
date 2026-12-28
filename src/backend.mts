import { readdir } from "node:fs/promises";
import { dirname, join } from "node:path";
import {
  causeFromError,
  createEffectActor,
  createEffectLogic,
  setupEffect,
  waitFor,
} from "@xstate/effect";
import { Cause, Effect, Option, Schema } from "effect";
import {
  type FleetConfig,
  type Settings,
  UserError,
  reprString,
  validateBackendUrl,
} from "./domain.mts";
import { withBackendLock } from "./lock.mts";
import {
  backendDir,
  backendFleetPath,
  backendLockPath,
  ensurePrivateDir,
  errorMessage,
  expandHome,
  fileExists,
  isDir,
  loadFleet,
  loadSettings,
  localFleetPath,
  pathExists,
  saveFleet,
  stateDir,
} from "./paths.mts";
import { type CommandResult, runCaptured, shellQuote } from "./process.mts";

export interface SyncResult {
  readonly backend: string;
  readonly branch: string;
  readonly revision: string;
  readonly committed: boolean;
  readonly pulled: boolean;
  readonly fleet_path: string;
}

export const runGit = (
  args: ReadonlyArray<string>,
  cwd?: string,
  check = true,
): Effect.Effect<CommandResult, UserError> =>
  Effect.gen(function* () {
    const env: NodeJS.ProcessEnv = { ...process.env };
    const settings = yield* loadSettings();
    if (settings.backend_ssh_key.length > 0) {
      const keyPath = expandHome(settings.backend_ssh_key);
      const exists = yield* fileExists(keyPath);
      if (!exists) {
        return yield* new UserError({
          message: `configured backend SSH key does not exist: ${keyPath}`,
        });
      }
      const backendKnownHosts = join(stateDir(), "known_hosts.backend");
      yield* ensurePrivateDir(dirname(backendKnownHosts));
      env["GIT_SSH_COMMAND"] =
        `ssh -i ${shellQuote(keyPath)} -o IdentitiesOnly=yes -o BatchMode=yes ` +
        `-o StrictHostKeyChecking=accept-new ` +
        `-o UserKnownHostsFile=${shellQuote(backendKnownHosts)}`;
    }
    const result = yield* runCaptured("git", args, cwd === undefined ? { env } : { cwd, env });
    if (check && result.code !== 0) {
      const detail = result.stderr.trim() || result.stdout.trim() || `exit ${String(result.code)}`;
      return yield* new UserError({ message: `git ${args.join(" ")} failed: ${detail}` });
    }
    return result;
  });

const dirHasEntries = (path: string): Effect.Effect<boolean> =>
  Effect.tryPromise({
    try: () => readdir(path).then((entries) => entries.length > 0),
    catch: () => false,
  }).pipe(Effect.catch(() => Effect.succeed(false)));

export const ensureBackendCheckout = (settings: Settings): Effect.Effect<string, UserError> =>
  Effect.gen(function* () {
    yield* validateBackendUrl(settings.backend_url);
    const checkout = backendDir();
    const hasGit = yield* isDir(join(checkout, ".git"));
    if (hasGit) {
      const current = (yield* runGit(["remote", "get-url", "origin"], checkout)).stdout.trim();
      if (current !== settings.backend_url) {
        return yield* new UserError({
          message:
            `backend checkout uses ${reprString(current)}, not configured ${reprString(settings.backend_url)}; ` +
            "run 'sc-remote backend reset-checkout'",
        });
      }
      return checkout;
    }
    const exists = yield* pathExists(checkout);
    const nonEmpty = exists ? yield* dirHasEntries(checkout) : false;
    if (nonEmpty) {
      return yield* new UserError({
        message: `backend path ${checkout} exists and is not an sc-remote Git checkout`,
      });
    }
    yield* ensurePrivateDir(dirname(checkout));
    const cloned = yield* runGit(["clone", settings.backend_url, checkout], undefined, false);
    if (cloned.code !== 0) {
      const detail = cloned.stderr.trim() || cloned.stdout.trim();
      return yield* new UserError({
        message: `could not clone backend ${reprString(settings.backend_url)}: ${detail}`,
      });
    }
    return checkout;
  });

const gitHasHead = (checkout: string): Effect.Effect<boolean, UserError> =>
  runGit(["rev-parse", "--verify", "HEAD"], checkout, false).pipe(
    Effect.map((result) => result.code === 0),
  );

const gitBranch = (checkout: string): Effect.Effect<string, UserError> =>
  runGit(["branch", "--show-current"], checkout).pipe(
    Effect.map((result) => {
      const name = result.stdout.trim();
      return name.length > 0 ? name : "main";
    }),
  );

const backendDirtyPaths = (checkout: string): Effect.Effect<ReadonlyArray<string>, UserError> =>
  runGit(["status", "--porcelain"], checkout).pipe(
    Effect.map((result) =>
      result.stdout
        .split(/\r?\n/)
        .filter((line) => line.length > 3)
        .map((line) => line.slice(3)),
    ),
  );

export const copyLocalFleetIntoEmptyBackend = (checkout: string): Effect.Effect<void, UserError> =>
  Effect.gen(function* () {
    const destination = join(checkout, "fleet.json");
    if (yield* pathExists(destination)) {
      return;
    }
    const source = localFleetPath();
    if (yield* fileExists(source)) {
      const fleet = yield* loadFleet(source);
      yield* saveFleet(destination, fleet);
    }
  });

const commitPendingFleet = (checkout: string, message: string): Effect.Effect<boolean, UserError> =>
  Effect.gen(function* () {
    const dirty = yield* backendDirtyPaths(checkout);
    const unexpected = dirty.filter((path) => path !== "fleet.json");
    if (unexpected.length > 0) {
      return yield* new UserError({
        message: `backend checkout contains unexpected changes: ${unexpected.join(", ")}`,
      });
    }
    const fleetPath = join(checkout, "fleet.json");
    if (!(yield* fileExists(fleetPath))) {
      return false;
    }
    yield* loadFleet(fleetPath);
    yield* runGit(["add", "--", "fleet.json"], checkout);
    const staged = yield* runGit(["diff", "--cached", "--quiet"], checkout, false);
    if (staged.code === 0) {
      return false;
    }
    if (staged.code !== 1) {
      return yield* new UserError({ message: "could not inspect staged backend changes" });
    }
    yield* runGit(
      [
        "-c",
        "user.name=sc-remote",
        "-c",
        "user.email=sc-remote@localhost",
        "commit",
        "-m",
        message,
      ],
      checkout,
    );
    return true;
  });

const remoteBranchExists = (checkout: string, branch: string): Effect.Effect<boolean, UserError> =>
  runGit(["ls-remote", "--exit-code", "--heads", "origin", branch], checkout, false).pipe(
    Effect.map((result) => result.code === 0),
  );

export const persistLocalCacheAfterPush = (fleet: FleetConfig): Effect.Effect<void, UserError> =>
  saveFleet(localFleetPath(), fleet);

export const syncBackendUnlocked = (
  message = "Update fleet state",
): Effect.Effect<SyncResult, UserError> =>
  Effect.gen(function* () {
    const settings = yield* loadSettings();
    if (settings.backend_url.length === 0) {
      return yield* new UserError({
        message: "no backend configured; run 'sc-remote backend set URL'",
      });
    }
    const checkout = yield* ensureBackendCheckout(settings);
    yield* copyLocalFleetIntoEmptyBackend(checkout);
    let branch = yield* gitBranch(checkout);
    if (!(yield* gitHasHead(checkout)) && branch !== "main") {
      yield* runGit(["checkout", "-B", "main"], checkout);
      branch = "main";
    }
    const committed = yield* commitPendingFleet(checkout, message);
    let pulled = false;
    if (yield* remoteBranchExists(checkout, branch)) {
      const pull = yield* runGit(["pull", "--rebase", "origin", branch], checkout, false);
      if (pull.code !== 0) {
        yield* runGit(["rebase", "--abort"], checkout, false);
        const detail = pull.stderr.trim() || pull.stdout.trim();
        return yield* new UserError({
          message:
            "backend changed concurrently; rebase was aborted and local fleet state was restored. " +
            `Resolve the competing update or repeat the original mutation. Git said: ${detail}`,
        });
      }
      pulled = true;
    }
    const fleetPath = join(checkout, "fleet.json");
    if (!(yield* fileExists(fleetPath))) {
      return yield* new UserError({
        message: "backend has no fleet.json and no local fleet exists; run 'sc-remote init' first",
      });
    }
    const fleet = yield* loadFleet(fleetPath);
    yield* runGit(["push", "-u", "origin", `HEAD:${branch}`], checkout);
    yield* persistLocalCacheAfterPush(fleet);
    const revision = (yield* runGit(["rev-parse", "--short", "HEAD"], checkout)).stdout.trim();
    return {
      backend: settings.backend_url,
      branch,
      revision,
      committed,
      pulled,
      fleet_path: fleetPath,
    };
  });

export const syncBackend = (message = "Update fleet state"): Effect.Effect<SyncResult, UserError> =>
  withBackendLock(backendLockPath(), syncBackendUnlocked(message));

const extractFailureMessage = (failure: unknown): string => {
  const found = Cause.findErrorOption(causeFromError(failure));
  return errorMessage(Option.isSome(found) ? found.value : failure);
};

interface PushAttemptInput {
  readonly checkout: string;
  readonly branch: string;
  readonly message: string;
  readonly attempt: number;
  readonly maxAttempts: number;
}

const PushAttemptOutcomeSchema = Schema.Union([
  Schema.Struct({
    status: Schema.Literal("pushed"),
    fleet: Schema.Unknown,
  }),
  Schema.Struct({
    status: Schema.Literal("retry"),
    detail: Schema.String,
  }),
]);

type PushAttemptOutcome = Schema.Schema.Type<typeof PushAttemptOutcomeSchema>;

const MachineInputSchema = Schema.Struct({
  checkout: Schema.String,
  branch: Schema.String,
  message: Schema.String,
  maxAttempts: Schema.Number,
});

const MachineContextSchema = Schema.Struct({
  checkout: Schema.String,
  branch: Schema.String,
  message: Schema.String,
  attempt: Schema.Number,
  maxAttempts: Schema.Number,
  updated: Schema.optional(Schema.Unknown),
  failureMessage: Schema.optional(Schema.String),
});

const makeAttemptMachine = (
  operation: (fleet: FleetConfig) => Effect.Effect<FleetConfig, UserError>,
) => {
  const attemptLogic = createEffectLogic({
    schemas: {
      input: Schema.Struct({
        checkout: Schema.String,
        branch: Schema.String,
        message: Schema.String,
        attempt: Schema.Number,
        maxAttempts: Schema.Number,
      }),
    },
    effect: ({ input }): Effect.Effect<PushAttemptOutcome, UserError> =>
      Effect.gen(function* () {
        yield* runGit(["fetch", "origin", input.branch], input.checkout);
        if (yield* remoteBranchExists(input.checkout, input.branch)) {
          const localRevision = (yield* runGit(
            ["rev-parse", "HEAD"],
            input.checkout,
          )).stdout.trim();
          const remoteRevision = (yield* runGit(
            ["rev-parse", `origin/${input.branch}`],
            input.checkout,
          )).stdout.trim();
          if (localRevision !== remoteRevision) {
            const dirty = yield* backendDirtyPaths(input.checkout);
            if (dirty.length > 0) {
              return yield* new UserError({
                message: `backend checkout has pending changes: ${dirty.join(", ")}`,
              });
            }
            yield* runGit(["reset", "--hard", `origin/${input.branch}`], input.checkout);
          }
        }
        const fleetPath = join(input.checkout, "fleet.json");
        const latest = yield* loadFleet(fleetPath);
        const updated = yield* operation(latest);
        yield* saveFleet(fleetPath, updated);
        yield* commitPendingFleet(input.checkout, input.message);
        const push = yield* runGit(
          ["push", "origin", `HEAD:${input.branch}`],
          input.checkout,
          false,
        );
        if (push.code === 0) {
          return { status: "pushed", fleet: updated } as const;
        }
        const detail = push.stderr.trim() || push.stdout.trim();
        if (input.attempt >= input.maxAttempts) {
          return yield* new UserError({
            message: `backend changed during ${String(input.maxAttempts)} mutation attempts: ${detail}`,
          });
        }
        return { status: "retry", detail } as const;
      }),
  });

  const persistLogic = createEffectLogic({
    schemas: {
      input: Schema.Struct({
        fleet: Schema.Unknown,
      }),
    },
    effect: ({ input }): Effect.Effect<void, UserError> =>
      persistLocalCacheAfterPush(input.fleet as FleetConfig),
  });

  return setupEffect({
    schemas: {
      input: MachineInputSchema,
      context: MachineContextSchema,
    },
    actors: {
      attemptPush: attemptLogic,
      persistCache: persistLogic,
    },
  }).createMachine({
    context: ({ input }) => ({
      checkout: input.checkout,
      branch: input.branch,
      message: input.message,
      attempt: 1,
      maxAttempts: input.maxAttempts,
    }),
    initial: "attempting",
    states: {
      attempting: {
        invoke: {
          src: "attemptPush",
          input: ({ context }): PushAttemptInput => ({
            checkout: context.checkout,
            branch: context.branch,
            message: context.message,
            attempt: context.attempt,
            maxAttempts: context.maxAttempts,
          }),
          onDone: ({ context, event }) =>
            event.output.status === "pushed"
              ? {
                  target: "persistingCache",
                  context: {
                    ...context,
                    updated: event.output.fleet,
                  },
                }
              : {
                  target: "retrying",
                  context: {
                    ...context,
                    attempt: context.attempt + 1,
                  },
                },
          onError: {
            target: "failed",
            context: ({ context, event }) => ({
              ...context,
              failureMessage: extractFailureMessage(event.error),
            }),
          },
        },
      },
      retrying: {
        always: { target: "attempting" },
      },
      persistingCache: {
        invoke: {
          src: "persistCache",
          input: ({ context }) => ({ fleet: context.updated }),
          onDone: { target: "done" },
          onError: {
            target: "failed",
            context: ({ context, event }) => ({
              ...context,
              failureMessage: extractFailureMessage(event.error),
            }),
          },
        },
      },
      done: { type: "final" },
      failed: { type: "final" },
    },
  });
};

const mutateSyncedBackendUnlocked = (
  message: string,
  operation: (fleet: FleetConfig) => Effect.Effect<FleetConfig, UserError>,
  attempts = 3,
): Effect.Effect<FleetConfig, UserError> =>
  Effect.scoped(
    Effect.gen(function* () {
      const settings = yield* loadSettings();
      const checkout = yield* ensureBackendCheckout(settings);
      yield* copyLocalFleetIntoEmptyBackend(checkout);
      yield* syncBackendUnlocked("Synchronize fleet state");
      const branch = yield* gitBranch(backendDir());
      const machine = makeAttemptMachine(operation);
      const actor = yield* createEffectActor(machine, {
        input: {
          checkout: backendDir(),
          branch,
          message,
          maxAttempts: attempts,
        },
      });
      const settled = yield* waitFor(
        actor,
        (snapshot) => snapshot.matches("done") || snapshot.matches("failed"),
      ).pipe(Effect.mapError((failure) => new UserError({ message: errorMessage(failure) })));
      if (settled.matches("failed") || settled.context.updated === undefined) {
        return yield* new UserError({
          message: settled.context.failureMessage ?? "backend mutation failed",
        });
      }
      return settled.context.updated as FleetConfig;
    }),
  );

export const mutateSyncedBackend = (
  message: string,
  operation: (fleet: FleetConfig) => Effect.Effect<FleetConfig, UserError>,
  attempts = 3,
): Effect.Effect<FleetConfig, UserError> =>
  withBackendLock(backendLockPath(), mutateSyncedBackendUnlocked(message, operation, attempts));

export const prepareMutationUnlocked = (
  settings: Settings,
  shouldSync: boolean,
): Effect.Effect<string, UserError> =>
  Effect.gen(function* () {
    if (settings.backend_url.length === 0) {
      return localFleetPath();
    }
    if (shouldSync) {
      yield* syncBackendUnlocked("Synchronize fleet state");
    } else {
      const checkout = yield* ensureBackendCheckout(settings);
      yield* copyLocalFleetIntoEmptyBackend(checkout);
    }
    return backendFleetPath();
  });

export const prepareMutation = (
  explicit: string | undefined,
  shouldSync: boolean,
): Effect.Effect<string, UserError> =>
  explicit !== undefined
    ? Effect.succeed(expandHome(explicit))
    : withBackendLock(
        backendLockPath(),
        Effect.gen(function* () {
          const settings = yield* loadSettings();
          return yield* prepareMutationUnlocked(settings, shouldSync);
        }),
      );

export const mutateFleet = (
  explicit: string | undefined,
  shouldSync: boolean,
  message: string,
  operation: (fleet: FleetConfig) => Effect.Effect<FleetConfig, UserError>,
): Effect.Effect<FleetConfig, UserError> => {
  if (explicit !== undefined) {
    const path = expandHome(explicit);
    return Effect.gen(function* () {
      const fleet = yield* loadFleet(path);
      const updated = yield* operation(fleet);
      yield* saveFleet(path, updated);
      return updated;
    });
  }
  return withBackendLock(
    backendLockPath(),
    Effect.gen(function* () {
      const settings = yield* loadSettings();
      if (settings.backend_url.length > 0 && shouldSync) {
        return yield* mutateSyncedBackendUnlocked(message, operation);
      }
      const path = yield* prepareMutationUnlocked(settings, shouldSync);
      const fleet = yield* loadFleet(path);
      const updated = yield* operation(fleet);
      yield* saveFleet(path, updated);
      return updated;
    }),
  );
};
