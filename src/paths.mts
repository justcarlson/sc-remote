import { randomBytes } from "node:crypto";
import { chmod, mkdir, open, readFile, realpath, rename, stat, unlink } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { Effect, Option, Predicate, Schema } from "effect";
import {
  EMPTY_SETTINGS,
  type FleetConfig,
  type Settings,
  SettingsJsonSchema,
  type SourceProfile,
  UnknownJsonSchema,
  UserError,
  fleetFromUnknown,
  fleetToDict,
  formatJson,
} from "./domain.mts";

export const expandHome = (raw: string): string => {
  if (raw === "~") {
    return process.env["HOME"] ?? homedir();
  }
  if (raw.startsWith("~/")) {
    const home = process.env["HOME"] ?? homedir();
    return join(home, raw.slice(2));
  }
  return raw;
};

const envHome = (): string => process.env["HOME"] ?? homedir();

const xdgPath = (variable: string, fallback: string): string => {
  const configured = process.env[variable];
  return configured !== undefined && configured.length > 0 ? expandHome(configured) : fallback;
};

export const configDir = (): string =>
  join(xdgPath("XDG_CONFIG_HOME", join(envHome(), ".config")), "sc-remote");

export const dataDir = (): string =>
  join(xdgPath("XDG_DATA_HOME", join(envHome(), ".local", "share")), "sc-remote");

export const stateDir = (): string =>
  join(xdgPath("XDG_STATE_HOME", join(envHome(), ".local", "state")), "sc-remote");

export const settingsPath = (): string => join(configDir(), "config.json");

export const localFleetPath = (): string => {
  const configured = process.env["SC_REMOTE_FLEET"];
  return configured !== undefined && configured.length > 0
    ? expandHome(configured)
    : join(dataDir(), "fleet.json");
};

export const backendDir = (): string => join(stateDir(), "backend");
export const backendFleetPath = (): string => join(backendDir(), "fleet.json");
export const backendLockPath = (): string => join(stateDir(), "backend.lock");
export const knownHostsPath = (source: SourceProfile): string =>
  join(stateDir(), `known_hosts.${source.name}`);

const MessageObjectSchema = Schema.Struct({
  message: Schema.String,
});

const decodeMessage = Schema.decodeUnknownOption(MessageObjectSchema);

export const errorMessage = (value: unknown): string => {
  const matched = decodeMessage(value);
  if (Option.isSome(matched)) {
    return matched.value.message;
  }
  return String(value);
};

export const isErrnoCode = (cause: unknown, code: string): boolean =>
  Predicate.isObject(cause) && cause["code"] === code;

export const fileExists = (path: string): Effect.Effect<boolean> =>
  Effect.tryPromise({
    try: () => stat(path).then((info) => info.isFile()),
    catch: () => false,
  }).pipe(Effect.catch(() => Effect.succeed(false)));

export const pathExists = (path: string): Effect.Effect<boolean> =>
  Effect.tryPromise({
    try: () => stat(path).then(() => true),
    catch: () => false,
  }).pipe(Effect.catch(() => Effect.succeed(false)));

export const isDir = (path: string): Effect.Effect<boolean> =>
  Effect.tryPromise({
    try: () => stat(path).then((info) => info.isDirectory()),
    catch: () => false,
  }).pipe(Effect.catch(() => Effect.succeed(false)));

export const ensurePrivateDir = (dir: string): Effect.Effect<void, UserError> =>
  Effect.tryPromise({
    try: () => mkdir(dir, { recursive: true, mode: 0o700 }),
    catch: (cause) => new UserError({ message: errorMessage(cause) }),
  });

export const resolveRealPath = (path: string): Effect.Effect<string, UserError> =>
  Effect.tryPromise({
    try: () => realpath(path),
    catch: (cause) => new UserError({ message: errorMessage(cause) }),
  });

export const fileMode = (path: string): Effect.Effect<number, UserError> =>
  Effect.tryPromise({
    try: () => stat(path).then((info) => info.mode),
    catch: (cause) => new UserError({ message: errorMessage(cause) }),
  });

export const atomicWriteText = (path: string, payload: string): Effect.Effect<void, UserError> =>
  Effect.gen(function* () {
    const parent = dirname(path);
    yield* ensurePrivateDir(parent);
    const tmp = join(parent, `.tmp-${String(process.pid)}-${randomBytes(8).toString("hex")}`);
    yield* Effect.tryPromise({
      try: async () => {
        const handle = await open(tmp, "wx", 0o600);
        await handle.writeFile(payload, "utf8");
        await handle.sync();
        await handle.close();
        await chmod(tmp, 0o600);
        await rename(tmp, path);
      },
      catch: (cause) => new UserError({ message: errorMessage(cause) }),
    }).pipe(
      Effect.onError(() =>
        Effect.tryPromise({
          try: () => unlink(tmp),
          catch: () => undefined,
        }).pipe(Effect.ignore),
      ),
    );
  });

export const atomicWriteJson = (path: string, data: unknown): Effect.Effect<void, UserError> =>
  atomicWriteText(path, formatJson(data));

export const loadSettings = (): Effect.Effect<Settings, UserError> =>
  Effect.gen(function* () {
    const path = settingsPath();
    const exists = yield* fileExists(path);
    if (!exists) {
      return EMPTY_SETTINGS;
    }
    const text = yield* Effect.tryPromise({
      try: () => readFile(path, "utf8"),
      catch: (cause) => new UserError({ message: errorMessage(cause) }),
    });
    const parsed = yield* Schema.decodeUnknownEffect(SettingsJsonSchema)(text).pipe(
      Effect.mapError((cause) => new UserError({ message: `${path}: ${errorMessage(cause)}` })),
    );
    return {
      backend_url: parsed.backend_url ?? "",
      backend_ssh_key: parsed.backend_ssh_key ?? "",
    };
  });

export const saveSettings = (settings: Settings): Effect.Effect<void, UserError> =>
  atomicWriteJson(settingsPath(), {
    backend_url: settings.backend_url,
    backend_ssh_key: settings.backend_ssh_key,
  });

export const loadFleet = (path: string): Effect.Effect<FleetConfig, UserError> =>
  Effect.gen(function* () {
    const exists = yield* fileExists(path);
    if (!exists) {
      return yield* new UserError({
        message: `fleet state not found at ${path}; run 'sc-remote init' or configure a backend`,
      });
    }
    const text = yield* Effect.tryPromise({
      try: () => readFile(path, "utf8"),
      catch: (cause) => new UserError({ message: errorMessage(cause) }),
    });
    const data = yield* Schema.decodeUnknownEffect(UnknownJsonSchema)(text).pipe(
      Effect.mapError(
        (cause) => new UserError({ message: `invalid JSON in ${path}: ${errorMessage(cause)}` }),
      ),
    );
    return yield* fleetFromUnknown(data);
  });

export const saveFleet = (path: string, fleet: FleetConfig): Effect.Effect<void, UserError> =>
  Effect.gen(function* () {
    const encoded = yield* fleetToDict(fleet);
    yield* atomicWriteJson(path, encoded);
  });

export const selectedFleetPath = (explicit: string | undefined): Effect.Effect<string, UserError> =>
  Effect.gen(function* () {
    if (explicit !== undefined) {
      return expandHome(explicit);
    }
    const settings = yield* loadSettings();
    const backendExists = yield* fileExists(backendFleetPath());
    if (settings.backend_url.length > 0 && backendExists) {
      return backendFleetPath();
    }
    return localFleetPath();
  });
