import { rm } from "node:fs/promises";
import { hostname } from "node:os";
import { dirname } from "node:path";
import { Effect, Match } from "effect";
import {
  mutateFleet,
  prepareMutationUnlocked,
  syncBackend,
  syncBackendUnlocked,
} from "./backend.mts";
import { withBackendLock } from "./lock.mts";
import {
  DEFAULT_CONNECT_TIMEOUT,
  type FleetConfig,
  type FleetTarget,
  type SourceProfile,
  UserError,
  VERSION,
  fleetToDict,
  formatJson,
  replaceSource,
  reprString,
  requireSourceExact,
  routeEndpoint,
  routeFor,
  routeKind,
  routeRecord,
  shortHostname,
  sortedUnique,
  sourceByName,
  targetByName,
  validateBackendUrl,
  validateEndpoint,
  validateName,
} from "./domain.mts";
import {
  atomicWriteText,
  backendDir,
  backendLockPath,
  ensurePrivateDir,
  errorMessage,
  expandHome,
  fileExists,
  fileMode,
  isDir,
  knownHostsPath,
  loadFleet,
  loadSettings,
  pathExists,
  resolveRealPath,
  saveFleet,
  saveSettings,
  selectedFleetPath,
} from "./paths.mts";
import { resolveSsh, routeCommand, runInherited, sshCommand } from "./process.mts";

export type CliCommand =
  | { readonly _tag: "version" }
  | { readonly _tag: "help"; readonly topic: string | undefined }
  | {
      readonly _tag: "init";
      readonly fleet: string | undefined;
      readonly initSource: string;
      readonly role: string;
      readonly localTarget: string | undefined;
      readonly endpoint: string;
      readonly detectHostnames: ReadonlyArray<string>;
      readonly herdr: boolean;
      readonly force: boolean;
    }
  | {
      readonly _tag: "source";
      readonly fleet: string | undefined;
      readonly source: string | undefined;
    }
  | {
      readonly _tag: "list";
      readonly fleet: string | undefined;
      readonly source: string | undefined;
      readonly json: boolean;
    }
  | {
      readonly _tag: "resolve";
      readonly fleet: string | undefined;
      readonly source: string | undefined;
      readonly target: string;
      readonly json: boolean;
    }
  | {
      readonly _tag: "check";
      readonly fleet: string | undefined;
      readonly source: string | undefined;
      readonly target: string;
      readonly timeout: number;
    }
  | {
      readonly _tag: "run";
      readonly fleet: string | undefined;
      readonly source: string | undefined;
      readonly target: string;
      readonly timeout: number;
      readonly command: ReadonlyArray<string>;
    }
  | {
      readonly _tag: "shell";
      readonly fleet: string | undefined;
      readonly source: string | undefined;
      readonly target: string;
    }
  | {
      readonly _tag: "herdr";
      readonly fleet: string | undefined;
      readonly source: string | undefined;
      readonly target: string;
      readonly session: string;
    }
  | { readonly _tag: "sync"; readonly fleet: string | undefined; readonly json: boolean }
  | { readonly _tag: "backend-set"; readonly url: string; readonly sshKey: string | undefined }
  | { readonly _tag: "backend-status" }
  | { readonly _tag: "backend-clear" }
  | { readonly _tag: "backend-reset-checkout" }
  | {
      readonly _tag: "host-add";
      readonly fleet: string | undefined;
      readonly source: string | undefined;
      readonly alias: string;
      readonly endpoint: string;
      readonly role: string;
      readonly platform: string;
      readonly herdr: boolean;
      readonly directFrom: ReadonlyArray<string>;
      readonly noDirect: boolean;
      readonly replace: boolean;
      readonly sync: boolean;
    }
  | {
      readonly _tag: "host-remove";
      readonly fleet: string | undefined;
      readonly alias: string;
      readonly sync: boolean;
    }
  | {
      readonly _tag: "sources-add";
      readonly fleet: string | undefined;
      readonly name: string;
      readonly localTarget: string;
      readonly role: string;
      readonly detectHostnames: ReadonlyArray<string>;
      readonly fallbackBastion: string;
      readonly aliasMode: "target_endpoint" | "target_name";
      readonly sync: boolean;
    }
  | {
      readonly _tag: "sources-remove";
      readonly fleet: string | undefined;
      readonly name: string;
      readonly sync: boolean;
    }
  | {
      readonly _tag: "sources-route-add";
      readonly fleet: string | undefined;
      readonly sourceName: string;
      readonly target: string;
      readonly endpoint: string | undefined;
      readonly sync: boolean;
    }
  | {
      readonly _tag: "sources-route-remove";
      readonly fleet: string | undefined;
      readonly sourceName: string;
      readonly target: string;
      readonly sync: boolean;
    }
  | {
      readonly _tag: "sources-set-bastion";
      readonly fleet: string | undefined;
      readonly sourceName: string;
      readonly bastion: string;
      readonly sync: boolean;
    }
  | {
      readonly _tag: "sources-clear-bastion";
      readonly fleet: string | undefined;
      readonly sourceName: string;
      readonly sync: boolean;
    }
  | {
      readonly _tag: "fleet-import";
      readonly fleet: string | undefined;
      readonly path: string;
      readonly force: boolean;
      readonly sync: boolean;
    }
  | {
      readonly _tag: "fleet-export";
      readonly fleet: string | undefined;
      readonly output: string | undefined;
    };

export interface CliIo {
  readonly stdout: (text: string) => void;
  readonly stderr: (text: string) => void;
}

const DEFAULT_IO: CliIo = {
  stdout: (text) => {
    process.stdout.write(text);
  },
  stderr: (text) => {
    process.stderr.write(text);
  },
};

const HELP_TEXT = [
  "usage: sc-remote [--version] [--fleet PATH] [--source SOURCE] <command> ...",
  "",
  "commands:",
  "  init, source, list, resolve, check, run, shell, herdr, sync,",
  "  backend {set,status,clear,reset-checkout},",
  "  host {add,remove},",
  "  sources {add,remove,route-add,route-remove,set-bastion,clear-bastion},",
  "  fleet {import,export}",
  "",
].join("\n");

const HELP_TOPICS: ReadonlyMap<string, string> = new Map([
  [
    "init",
    "usage: sc-remote init [-h] --source SOURCE [--role ROLE] [--local-target TARGET] [--endpoint ENDPOINT] [--detect-hostname NAME] [--herdr] [--force]\n",
  ],
  ["source", "usage: sc-remote source [-h]\n"],
  ["list", "usage: sc-remote list [-h] [--json]\n"],
  ["resolve", "usage: sc-remote resolve [-h] [--json] target\n"],
  ["check", "usage: sc-remote check [-h] [--timeout TIMEOUT] target\n"],
  ["run", "usage: sc-remote run [-h] [--timeout TIMEOUT] target ...\n"],
  ["shell", "usage: sc-remote shell [-h] target\n"],
  ["herdr", "usage: sc-remote herdr [-h] [--session SESSION] target\n"],
  ["sync", "usage: sc-remote sync [-h] [--json]\n"],
  ["backend", "usage: sc-remote backend [-h] {set,status,clear,reset-checkout} ...\n"],
  ["backend set", "usage: sc-remote backend set [-h] [--ssh-key SSH_KEY] url\n"],
  ["backend status", "usage: sc-remote backend status [-h]\n"],
  ["backend clear", "usage: sc-remote backend clear [-h]\n"],
  ["backend reset-checkout", "usage: sc-remote backend reset-checkout [-h]\n"],
  ["host", "usage: sc-remote host [-h] {add,remove} ...\n"],
  [
    "host add",
    "usage: sc-remote host add [-h] --endpoint ENDPOINT [--role ROLE] [--platform PLATFORM] [--herdr] [--direct-from SOURCE] [--no-direct] [--replace] [--sync | --no-sync] alias\n",
  ],
  ["host remove", "usage: sc-remote host remove [-h] [--sync | --no-sync] alias\n"],
  [
    "sources",
    "usage: sc-remote sources [-h] {add,remove,route-add,route-remove,set-bastion,clear-bastion} ...\n",
  ],
  [
    "sources add",
    "usage: sc-remote sources add [-h] --local-target TARGET [--role ROLE] [--detect-hostname NAME] [--fallback-bastion BASTION] [--alias-mode {target_endpoint,target_name}] [--sync | --no-sync] name\n",
  ],
  ["sources remove", "usage: sc-remote sources remove [-h] [--sync | --no-sync] name\n"],
  [
    "sources route-add",
    "usage: sc-remote sources route-add [-h] [--endpoint ENDPOINT] [--sync | --no-sync] source target\n",
  ],
  [
    "sources route-remove",
    "usage: sc-remote sources route-remove [-h] [--sync | --no-sync] source target\n",
  ],
  [
    "sources set-bastion",
    "usage: sc-remote sources set-bastion [-h] [--sync | --no-sync] source bastion\n",
  ],
  [
    "sources clear-bastion",
    "usage: sc-remote sources clear-bastion [-h] [--sync | --no-sync] source\n",
  ],
  ["fleet", "usage: sc-remote fleet [-h] {import,export} ...\n"],
  ["fleet import", "usage: sc-remote fleet import [-h] [--force] [--sync | --no-sync] path\n"],
  ["fleet export", "usage: sc-remote fleet export [-h] [--output OUTPUT]\n"],
]);

const parseIntFlag = (raw: string, flag: string): Effect.Effect<number, UserError> => {
  if (!/^-?\d+$/.test(raw)) {
    return Effect.fail(
      new UserError({ message: `argument ${flag}: invalid int value: ${reprString(raw)}` }),
    );
  }
  return Effect.succeed(Number.parseInt(raw, 10));
};

const isMissingFlagValue = (value: string | undefined): boolean =>
  value === undefined || value === "-h" || value === "--" || /^--[A-Za-z0-9]/.test(value);

const consumeValue = (
  args: ReadonlyArray<string>,
  index: number,
  flag: string,
): Effect.Effect<{ readonly value: string; readonly next: number }, UserError> => {
  const current = args[index] ?? "";
  const eq = current.indexOf("=");
  if (eq !== -1) {
    return Effect.succeed({ value: current.slice(eq + 1), next: index + 1 });
  }
  const value = args[index + 1];
  if (isMissingFlagValue(value) || value === undefined) {
    return Effect.fail(new UserError({ message: `argument ${flag}: expected one argument` }));
  }
  return Effect.succeed({ value, next: index + 2 });
};

const flagName = (token: string): string => {
  const eq = token.indexOf("=");
  return eq === -1 ? token : token.slice(0, eq);
};

interface ParsedOptions {
  readonly flags: ReadonlyMap<string, ReadonlyArray<string>>;
  readonly positionals: ReadonlyArray<string>;
  readonly remainder: ReadonlyArray<string>;
}

const parseOptionBag = (
  args: ReadonlyArray<string>,
  valueFlags: ReadonlySet<string>,
  boolFlags: ReadonlySet<string>,
  allowRemainder: boolean,
): Effect.Effect<ParsedOptions, UserError> =>
  Effect.gen(function* () {
    const flags = new Map<string, Array<string>>();
    const positionals: Array<string> = [];
    const remainder: Array<string> = [];
    let index = 0;

    const record = (name: string, value: string): void => {
      const existing = flags.get(name);
      if (existing === undefined) {
        flags.set(name, [value]);
      } else {
        existing.push(value);
      }
    };

    while (index < args.length) {
      const token = args[index];
      if (token === undefined) {
        break;
      }
      if (token === "--") {
        if (allowRemainder) {
          remainder.push(...args.slice(index));
          break;
        }
        positionals.push(...args.slice(index + 1));
        break;
      }
      if (token.startsWith("--")) {
        const name = flagName(token);
        if (boolFlags.has(name)) {
          if (token.includes("=")) {
            return yield* new UserError({
              message: `argument ${name}: ignored explicit argument`,
            });
          }
          record(name, "true");
          index += 1;
          continue;
        }
        if (valueFlags.has(name)) {
          const consumed = yield* consumeValue(args, index, name);
          record(name, consumed.value);
          index = consumed.next;
          continue;
        }
        return yield* new UserError({ message: `unrecognized arguments: ${token}` });
      }
      positionals.push(token);
      index += 1;
    }

    return { flags, positionals, remainder };
  });

const lastFlag = (bag: ParsedOptions, name: string): string | undefined => {
  const values = bag.flags.get(name);
  return values === undefined ? undefined : values[values.length - 1];
};

const hasFlag = (bag: ParsedOptions, name: string): boolean => bag.flags.has(name);
const listFlag = (bag: ParsedOptions, name: string): ReadonlyArray<string> =>
  bag.flags.get(name) ?? [];

const resolveSyncFlag = (bag: ParsedOptions): Effect.Effect<boolean, UserError> => {
  const hasSync = hasFlag(bag, "--sync");
  const hasNoSync = hasFlag(bag, "--no-sync");
  if (hasSync && hasNoSync) {
    return Effect.fail(
      new UserError({ message: "argument --no-sync: not allowed with argument --sync" }),
    );
  }
  return Effect.succeed(!hasNoSync);
};

const requirePositional = (
  bag: ParsedOptions,
  index: number,
  label: string,
): Effect.Effect<string, UserError> => {
  const value = bag.positionals[index];
  if (value === undefined) {
    return Effect.fail(
      new UserError({ message: `the following arguments are required: ${label}` }),
    );
  }
  return Effect.succeed(value);
};

const rejectExtraPositionals = (
  bag: ParsedOptions,
  expected: number,
): Effect.Effect<void, UserError> => {
  if (bag.positionals.length > expected) {
    return Effect.fail(
      new UserError({
        message: `unrecognized arguments: ${bag.positionals.slice(expected).join(" ")}`,
      }),
    );
  }
  return Effect.void;
};

const EMPTY_FLAGS: ReadonlySet<string> = new Set();

const ACTION_VALUE_FLAGS: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  ["init", new Set(["--source", "--role", "--local-target", "--endpoint", "--detect-hostname"])],
  ["check", new Set(["--timeout"])],
  ["herdr", new Set(["--session"])],
  ["backend set", new Set(["--ssh-key"])],
  ["host add", new Set(["--endpoint", "--role", "--platform", "--direct-from"])],
  [
    "sources add",
    new Set([
      "--local-target",
      "--role",
      "--detect-hostname",
      "--fallback-bastion",
      "--alias-mode",
    ]),
  ],
  ["sources route-add", new Set(["--endpoint"])],
  ["fleet export", new Set(["--output"])],
]);

const hasHelpFlag = (args: ReadonlyArray<string>, valueFlags: ReadonlySet<string>): boolean => {
  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (token === undefined || token === "--") {
      return false;
    }
    if (token === "-h" || token === "--help") {
      return true;
    }
    if (valueFlags.has(token)) {
      if (isMissingFlagValue(args[i + 1])) {
        return false;
      }
      i += 1;
    }
  }
  return false;
};

export const parseArgs = (argv: ReadonlyArray<string>): Effect.Effect<CliCommand, UserError> =>
  Effect.gen(function* () {
    let fleet: string | undefined;
    let source: string | undefined;
    let index = 0;

    while (index < argv.length) {
      const token = argv[index];
      if (token === undefined) {
        break;
      }
      if (token === "--version") {
        return { _tag: "version" } as const;
      }
      if (token === "-h" || token === "--help") {
        return { _tag: "help", topic: undefined } as const;
      }
      const name = flagName(token);
      if (name === "--fleet") {
        const consumed = yield* consumeValue(argv, index, "--fleet");
        fleet = consumed.value;
        index = consumed.next;
        continue;
      }
      if (name === "--source") {
        const consumed = yield* consumeValue(argv, index, "--source");
        source = consumed.value;
        index = consumed.next;
        continue;
      }
      if (token.startsWith("-")) {
        return yield* new UserError({ message: `unrecognized arguments: ${token}` });
      }
      break;
    }

    const action = argv[index];
    if (action === undefined) {
      return yield* new UserError({ message: "the following arguments are required: action" });
    }
    const rest = argv.slice(index + 1);
    if (action !== "run") {
      const sub = rest[0];
      const nestedKey = sub !== undefined && !sub.startsWith("-") ? `${action} ${sub}` : undefined;
      if (nestedKey !== undefined && HELP_TOPICS.has(nestedKey)) {
        const nestedFlags = ACTION_VALUE_FLAGS.get(nestedKey) ?? EMPTY_FLAGS;
        if (hasHelpFlag(rest.slice(1), nestedFlags)) {
          return { _tag: "help", topic: nestedKey } as const;
        }
      } else {
        const actionFlags = ACTION_VALUE_FLAGS.get(action) ?? EMPTY_FLAGS;
        if (hasHelpFlag(rest, actionFlags)) {
          return { _tag: "help", topic: HELP_TOPICS.has(action) ? action : undefined } as const;
        }
      }
    }

    if (action === "init") {
      const bag = yield* parseOptionBag(
        rest,
        ACTION_VALUE_FLAGS.get("init") ?? EMPTY_FLAGS,
        new Set(["--herdr", "--force"]),
        false,
      );
      yield* rejectExtraPositionals(bag, 0);
      const initSource = lastFlag(bag, "--source");
      if (initSource === undefined) {
        return yield* new UserError({
          message: "the following arguments are required: --source",
        });
      }
      return {
        _tag: "init",
        fleet,
        initSource,
        role: lastFlag(bag, "--role") ?? "workstation",
        localTarget: lastFlag(bag, "--local-target"),
        endpoint: lastFlag(bag, "--endpoint") ?? "",
        detectHostnames: listFlag(bag, "--detect-hostname"),
        herdr: hasFlag(bag, "--herdr"),
        force: hasFlag(bag, "--force"),
      } as const;
    }

    if (action === "source") {
      const bag = yield* parseOptionBag(rest, new Set(), new Set(), false);
      yield* rejectExtraPositionals(bag, 0);
      return { _tag: "source", fleet, source } as const;
    }

    if (action === "list") {
      const bag = yield* parseOptionBag(rest, new Set(), new Set(["--json"]), false);
      yield* rejectExtraPositionals(bag, 0);
      return { _tag: "list", fleet, source, json: hasFlag(bag, "--json") } as const;
    }

    if (action === "resolve") {
      const bag = yield* parseOptionBag(rest, new Set(), new Set(["--json"]), false);
      const target = yield* requirePositional(bag, 0, "target");
      yield* rejectExtraPositionals(bag, 1);
      return { _tag: "resolve", fleet, source, target, json: hasFlag(bag, "--json") } as const;
    }

    if (action === "check") {
      const bag = yield* parseOptionBag(
        rest,
        ACTION_VALUE_FLAGS.get("check") ?? EMPTY_FLAGS,
        new Set(),
        false,
      );
      const target = yield* requirePositional(bag, 0, "target");
      yield* rejectExtraPositionals(bag, 1);
      const rawTimeout = lastFlag(bag, "--timeout");
      const timeout =
        rawTimeout === undefined
          ? DEFAULT_CONNECT_TIMEOUT
          : yield* parseIntFlag(rawTimeout, "--timeout");
      return { _tag: "check", fleet, source, target, timeout } as const;
    }

    if (action === "run") {
      let cursor = 0;
      let target: string | undefined;
      let timeout = DEFAULT_CONNECT_TIMEOUT;
      const command: Array<string> = [];
      while (cursor < rest.length) {
        const token = rest[cursor];
        if (token === undefined) {
          break;
        }
        if (token === "--") {
          command.push(...rest.slice(cursor));
          break;
        }
        if (token === "-h" || token === "--help") {
          return { _tag: "help", topic: "run" } as const;
        }
        if (flagName(token) === "--timeout") {
          const consumed = yield* consumeValue(rest, cursor, "--timeout");
          timeout = yield* parseIntFlag(consumed.value, "--timeout");
          cursor = consumed.next;
          continue;
        }
        if (token.startsWith("--")) {
          return yield* new UserError({ message: `unrecognized arguments: ${token}` });
        }
        target = token;
        command.push(...rest.slice(cursor + 1));
        break;
      }
      if (target === undefined) {
        return yield* new UserError({ message: "the following arguments are required: target" });
      }
      return { _tag: "run", fleet, source, target, timeout, command } as const;
    }

    if (action === "shell") {
      const bag = yield* parseOptionBag(rest, new Set(), new Set(), false);
      const target = yield* requirePositional(bag, 0, "target");
      yield* rejectExtraPositionals(bag, 1);
      return { _tag: "shell", fleet, source, target } as const;
    }

    if (action === "herdr") {
      const bag = yield* parseOptionBag(
        rest,
        ACTION_VALUE_FLAGS.get("herdr") ?? EMPTY_FLAGS,
        new Set(),
        false,
      );
      const target = yield* requirePositional(bag, 0, "target");
      yield* rejectExtraPositionals(bag, 1);
      return {
        _tag: "herdr",
        fleet,
        source,
        target,
        session: lastFlag(bag, "--session") ?? "agents",
      } as const;
    }

    if (action === "sync") {
      const bag = yield* parseOptionBag(rest, new Set(), new Set(["--json"]), false);
      yield* rejectExtraPositionals(bag, 0);
      return { _tag: "sync", fleet, json: hasFlag(bag, "--json") } as const;
    }

    if (action === "backend") {
      const sub = rest[0];
      if (sub === undefined) {
        return yield* new UserError({
          message: "the following arguments are required: backend_action",
        });
      }
      const subRest = rest.slice(1);
      if (sub === "set") {
        const bag = yield* parseOptionBag(
          subRest,
          ACTION_VALUE_FLAGS.get("backend set") ?? EMPTY_FLAGS,
          new Set(),
          false,
        );
        const url = yield* requirePositional(bag, 0, "url");
        yield* rejectExtraPositionals(bag, 1);
        return { _tag: "backend-set", url, sshKey: lastFlag(bag, "--ssh-key") } as const;
      }
      if (sub === "status") {
        const bag = yield* parseOptionBag(subRest, new Set(), new Set(), false);
        yield* rejectExtraPositionals(bag, 0);
        return { _tag: "backend-status" } as const;
      }
      if (sub === "clear") {
        const bag = yield* parseOptionBag(subRest, new Set(), new Set(), false);
        yield* rejectExtraPositionals(bag, 0);
        return { _tag: "backend-clear" } as const;
      }
      if (sub === "reset-checkout") {
        const bag = yield* parseOptionBag(subRest, new Set(), new Set(), false);
        yield* rejectExtraPositionals(bag, 0);
        return { _tag: "backend-reset-checkout" } as const;
      }
      return yield* new UserError({
        message: `argument backend_action: invalid choice: ${reprString(sub)}`,
      });
    }

    if (action === "host") {
      const sub = rest[0];
      if (sub === undefined) {
        return yield* new UserError({
          message: "the following arguments are required: host_action",
        });
      }
      const subRest = rest.slice(1);
      if (sub === "add") {
        const bag = yield* parseOptionBag(
          subRest,
          ACTION_VALUE_FLAGS.get("host add") ?? EMPTY_FLAGS,
          new Set(["--herdr", "--no-direct", "--replace", "--sync", "--no-sync"]),
          false,
        );
        const alias = yield* requirePositional(bag, 0, "alias");
        yield* rejectExtraPositionals(bag, 1);
        const endpoint = lastFlag(bag, "--endpoint");
        if (endpoint === undefined) {
          return yield* new UserError({
            message: "the following arguments are required: --endpoint",
          });
        }
        const sync = yield* resolveSyncFlag(bag);
        return {
          _tag: "host-add",
          fleet,
          source,
          alias,
          endpoint,
          role: lastFlag(bag, "--role") ?? "",
          platform: lastFlag(bag, "--platform") ?? "",
          herdr: hasFlag(bag, "--herdr"),
          directFrom: listFlag(bag, "--direct-from"),
          noDirect: hasFlag(bag, "--no-direct"),
          replace: hasFlag(bag, "--replace"),
          sync,
        } as const;
      }
      if (sub === "remove") {
        const bag = yield* parseOptionBag(
          subRest,
          new Set(),
          new Set(["--sync", "--no-sync"]),
          false,
        );
        const alias = yield* requirePositional(bag, 0, "alias");
        yield* rejectExtraPositionals(bag, 1);
        const sync = yield* resolveSyncFlag(bag);
        return { _tag: "host-remove", fleet, alias, sync } as const;
      }
      return yield* new UserError({
        message: `argument host_action: invalid choice: ${reprString(sub)}`,
      });
    }

    if (action === "sources") {
      const sub = rest[0];
      if (sub === undefined) {
        return yield* new UserError({
          message: "the following arguments are required: sources_action",
        });
      }
      const subRest = rest.slice(1);
      if (sub === "add") {
        const bag = yield* parseOptionBag(
          subRest,
          ACTION_VALUE_FLAGS.get("sources add") ?? EMPTY_FLAGS,
          new Set(["--sync", "--no-sync"]),
          false,
        );
        const name = yield* requirePositional(bag, 0, "name");
        yield* rejectExtraPositionals(bag, 1);
        const localTarget = lastFlag(bag, "--local-target");
        if (localTarget === undefined) {
          return yield* new UserError({
            message: "the following arguments are required: --local-target",
          });
        }
        const rawMode = lastFlag(bag, "--alias-mode") ?? "target_endpoint";
        if (rawMode !== "target_endpoint" && rawMode !== "target_name") {
          return yield* new UserError({
            message: `argument --alias-mode: invalid choice: ${reprString(rawMode)}`,
          });
        }
        const sync = yield* resolveSyncFlag(bag);
        return {
          _tag: "sources-add",
          fleet,
          name,
          localTarget,
          role: lastFlag(bag, "--role") ?? "workstation",
          detectHostnames: listFlag(bag, "--detect-hostname"),
          fallbackBastion: lastFlag(bag, "--fallback-bastion") ?? "",
          aliasMode: rawMode,
          sync,
        } as const;
      }
      if (sub === "remove") {
        const bag = yield* parseOptionBag(
          subRest,
          new Set(),
          new Set(["--sync", "--no-sync"]),
          false,
        );
        const name = yield* requirePositional(bag, 0, "name");
        yield* rejectExtraPositionals(bag, 1);
        const sync = yield* resolveSyncFlag(bag);
        return { _tag: "sources-remove", fleet, name, sync } as const;
      }
      if (sub === "route-add") {
        const bag = yield* parseOptionBag(
          subRest,
          ACTION_VALUE_FLAGS.get("sources route-add") ?? EMPTY_FLAGS,
          new Set(["--sync", "--no-sync"]),
          false,
        );
        const sourceName = yield* requirePositional(bag, 0, "source");
        const target = yield* requirePositional(bag, 1, "target");
        yield* rejectExtraPositionals(bag, 2);
        const sync = yield* resolveSyncFlag(bag);
        return {
          _tag: "sources-route-add",
          fleet,
          sourceName,
          target,
          endpoint: lastFlag(bag, "--endpoint"),
          sync,
        } as const;
      }
      if (sub === "route-remove") {
        const bag = yield* parseOptionBag(
          subRest,
          new Set(),
          new Set(["--sync", "--no-sync"]),
          false,
        );
        const sourceName = yield* requirePositional(bag, 0, "source");
        const target = yield* requirePositional(bag, 1, "target");
        yield* rejectExtraPositionals(bag, 2);
        const sync = yield* resolveSyncFlag(bag);
        return { _tag: "sources-route-remove", fleet, sourceName, target, sync } as const;
      }
      if (sub === "set-bastion") {
        const bag = yield* parseOptionBag(
          subRest,
          new Set(),
          new Set(["--sync", "--no-sync"]),
          false,
        );
        const sourceName = yield* requirePositional(bag, 0, "source");
        const bastion = yield* requirePositional(bag, 1, "bastion");
        yield* rejectExtraPositionals(bag, 2);
        const sync = yield* resolveSyncFlag(bag);
        return { _tag: "sources-set-bastion", fleet, sourceName, bastion, sync } as const;
      }
      if (sub === "clear-bastion") {
        const bag = yield* parseOptionBag(
          subRest,
          new Set(),
          new Set(["--sync", "--no-sync"]),
          false,
        );
        const sourceName = yield* requirePositional(bag, 0, "source");
        yield* rejectExtraPositionals(bag, 1);
        const sync = yield* resolveSyncFlag(bag);
        return { _tag: "sources-clear-bastion", fleet, sourceName, sync } as const;
      }
      return yield* new UserError({
        message: `argument sources_action: invalid choice: ${reprString(sub)}`,
      });
    }

    if (action === "fleet") {
      const sub = rest[0];
      if (sub === undefined) {
        return yield* new UserError({
          message: "the following arguments are required: fleet_action",
        });
      }
      const subRest = rest.slice(1);
      if (sub === "import") {
        const bag = yield* parseOptionBag(
          subRest,
          new Set(),
          new Set(["--force", "--sync", "--no-sync"]),
          false,
        );
        const path = yield* requirePositional(bag, 0, "path");
        yield* rejectExtraPositionals(bag, 1);
        const sync = yield* resolveSyncFlag(bag);
        return {
          _tag: "fleet-import",
          fleet,
          path,
          force: hasFlag(bag, "--force"),
          sync,
        } as const;
      }
      if (sub === "export") {
        const bag = yield* parseOptionBag(
          subRest,
          ACTION_VALUE_FLAGS.get("fleet export") ?? EMPTY_FLAGS,
          new Set(),
          false,
        );
        yield* rejectExtraPositionals(bag, 0);
        return { _tag: "fleet-export", fleet, output: lastFlag(bag, "--output") } as const;
      }
      return yield* new UserError({
        message: `argument fleet_action: invalid choice: ${reprString(sub)}`,
      });
    }

    return yield* new UserError({
      message: `argument action: invalid choice: ${reprString(action)}`,
    });
  });

const detectSource = (
  fleet: FleetConfig,
  override: string | undefined,
): Effect.Effect<SourceProfile, UserError> => {
  const candidate = override ?? process.env["SC_REMOTE_SOURCE"] ?? hostname();
  return sourceByName(fleet, candidate);
};

const loadTargetRoute = (
  fleetPath: string | undefined,
  sourceOverride: string | undefined,
  targetName: string,
) =>
  Effect.gen(function* () {
    const fleet = yield* loadFleet(yield* selectedFleetPath(fleetPath));
    const source = yield* detectSource(fleet, sourceOverride);
    const target = yield* targetByName(fleet, targetName);
    const route = yield* routeFor(fleet, source.name, target.alias);
    if (routeKind(route) === "unavailable") {
      return yield* Match.valueTags(route, {
        unavailable: (value) => Effect.fail(new UserError({ message: value.reason })),
        local: () => Effect.fail(new UserError({ message: "route unavailable" })),
        direct: () => Effect.fail(new UserError({ message: "route unavailable" })),
        broker: () => Effect.fail(new UserError({ message: "route unavailable" })),
      });
    }
    return { fleet, source, target, route, knownHosts: knownHostsPath(source) };
  });

const localProbe = (io: CliIo): number => {
  const user = process.env["USER"] ?? process.env["LOGNAME"] ?? "";
  io.stdout(`hostname=${shortHostname(hostname())}\n`);
  io.stdout(`user=${user}\n`);
  return 0;
};

const executeCommand = (cmd: CliCommand, io: CliIo): Effect.Effect<number, UserError> =>
  Match.valueTags(cmd, {
    version: () =>
      Effect.sync(() => {
        io.stdout(`sc-remote ${VERSION}\n`);
        return 0;
      }),
    help: ({ topic }) =>
      Effect.sync(() => {
        const text = topic === undefined ? undefined : HELP_TOPICS.get(topic);
        io.stdout(text ?? HELP_TEXT);
        return 0;
      }),
    "backend-set": ({ url, sshKey }) =>
      Effect.gen(function* () {
        yield* validateBackendUrl(url);
        let key = "";
        if (sshKey !== undefined) {
          const expanded = expandHome(sshKey);
          const resolved = yield* resolveRealPath(expanded).pipe(
            Effect.mapError(
              () => new UserError({ message: `backend SSH key does not exist: ${expanded}` }),
            ),
          );
          if (!(yield* fileExists(resolved))) {
            return yield* new UserError({
              message: `backend SSH key does not exist: ${resolved}`,
            });
          }
          const mode = yield* fileMode(resolved);
          if ((mode & 0o077) !== 0) {
            return yield* new UserError({
              message: `backend SSH key must not be accessible by group or others: ${resolved}`,
            });
          }
          key = resolved;
        }
        yield* saveSettings({ backend_url: url, backend_ssh_key: key });
        io.stdout(`backend=${url}\n`);
        io.stdout(
          `backend_ssh_key=${key.length > 0 ? "configured" : "(default SSH configuration)"}\n`,
        );
        io.stdout("next=sc-remote sync\n");
        return 0;
      }),
    "backend-status": () =>
      Effect.gen(function* () {
        const settings = yield* loadSettings();
        const checkout = backendDir();
        const ready = yield* isDir(`${checkout}/.git`);
        io.stdout(`backend=${settings.backend_url || "(disabled)"}\n`);
        io.stdout(
          `backend_ssh_key=${settings.backend_ssh_key ? "configured" : "(default SSH configuration)"}\n`,
        );
        io.stdout(`checkout=${checkout}\n`);
        io.stdout(`checkout_ready=${ready ? "yes" : "no"}\n`);
        return 0;
      }),
    "backend-clear": () =>
      Effect.gen(function* () {
        yield* saveSettings({ backend_url: "", backend_ssh_key: "" });
        io.stdout("backend=(disabled)\n");
        return 0;
      }),
    "backend-reset-checkout": () =>
      withBackendLock(
        backendLockPath(),
        Effect.gen(function* () {
          const checkout = backendDir();
          if (yield* pathExists(checkout)) {
            yield* Effect.tryPromise({
              try: () => rm(checkout, { recursive: true, force: true }),
              catch: (cause) => new UserError({ message: errorMessage(cause) }),
            });
          }
          io.stdout(`removed_checkout=${checkout}\n`);
          return 0;
        }),
      ),
    sync: ({ fleet, json }) =>
      Effect.gen(function* () {
        if (fleet !== undefined) {
          return yield* new UserError({
            message: "--fleet cannot be combined with backend sync",
          });
        }
        const result = yield* syncBackend();
        if (json) {
          io.stdout(formatJson(result));
        } else {
          io.stdout(`backend=${result.backend}\n`);
          io.stdout(`branch=${result.branch}\n`);
          io.stdout(`revision=${result.revision}\n`);
          io.stdout(`committed=${result.committed ? "True" : "False"}\n`);
          io.stdout(`pulled=${result.pulled ? "True" : "False"}\n`);
          io.stdout(`fleet_path=${result.fleet_path}\n`);
        }
        return 0;
      }),
    init: ({ fleet, initSource, role, localTarget, endpoint, detectHostnames, herdr, force }) =>
      Effect.gen(function* () {
        const local = localTarget ?? initSource;
        yield* validateName(initSource, "source name");
        yield* validateName(local, "local target");
        const hostnames =
          detectHostnames.length > 0 ? detectHostnames : [shortHostname(hostname()), initSource];
        const config: FleetConfig = {
          targets: [
            {
              alias: local,
              endpoint,
              role,
              platform: "",
              supports_herdr: herdr,
            },
          ],
          sources: {
            [initSource]: {
              name: initSource,
              role,
              detect_hostnames: sortedUnique(hostnames),
              local_target: local,
              direct_targets: [],
              endpoint_overrides: {},
              fallback_bastion: "",
              alias_mode: "target_endpoint",
            },
          },
        };
        const writeInit = Effect.gen(function* () {
          const path = yield* selectedFleetPath(fleet);
          if ((yield* pathExists(path)) && !force) {
            return yield* new UserError({
              message: `fleet already exists at ${path}; use --force to replace it`,
            });
          }
          yield* saveFleet(path, config);
          return path;
        });
        const path =
          fleet !== undefined
            ? yield* writeInit
            : yield* withBackendLock(backendLockPath(), writeInit);
        io.stdout(`fleet=${path}\n`);
        io.stdout(`source=${initSource}\n`);
        return 0;
      }),
    "fleet-import": ({ fleet, path, force, sync }) =>
      Effect.gen(function* () {
        const imported = yield* loadFleet(expandHome(path));
        if (fleet !== undefined) {
          const destination = expandHome(fleet);
          if ((yield* pathExists(destination)) && !force) {
            return yield* new UserError({
              message: `fleet already exists at ${destination}; use --force to replace it`,
            });
          }
          yield* saveFleet(destination, imported);
          io.stdout(`imported=${String(imported.targets.length)}\n`);
          return 0;
        }
        yield* withBackendLock(
          backendLockPath(),
          Effect.gen(function* () {
            const settings = yield* loadSettings();
            const destination = yield* prepareMutationUnlocked(settings, false);
            if ((yield* pathExists(destination)) && !force) {
              return yield* new UserError({
                message: `fleet already exists at ${destination}; use --force to replace it`,
              });
            }
            yield* saveFleet(destination, imported);
            if (settings.backend_url.length > 0 && sync) {
              yield* syncBackendUnlocked("Import fleet state");
            }
          }),
        );
        io.stdout(`imported=${String(imported.targets.length)}\n`);
        return 0;
      }),
    "fleet-export": ({ fleet, output }) =>
      Effect.gen(function* () {
        const loaded = yield* loadFleet(yield* selectedFleetPath(fleet));
        const payload = formatJson(yield* fleetToDict(loaded));
        if (output !== undefined) {
          const dest = expandHome(output);
          yield* atomicWriteText(dest, payload);
          io.stdout(`exported=${dest}\n`);
        } else {
          io.stdout(payload);
        }
        return 0;
      }),
    "host-add": (args) =>
      Effect.gen(function* () {
        yield* mutateFleet(args.fleet, args.sync, `Add host ${args.alias}`, (fleet) =>
          Effect.gen(function* () {
            yield* validateName(args.alias, "host alias");
            yield* validateEndpoint(args.endpoint, "host endpoint");
            const existing = fleet.targets.find((target) => target.alias === args.alias);
            if (existing !== undefined && !args.replace) {
              return yield* new UserError({
                message: `host ${reprString(args.alias)} already exists; use --replace`,
              });
            }
            const nextTarget: FleetTarget = {
              alias: args.alias,
              endpoint: args.endpoint,
              role: args.role,
              platform: args.platform,
              supports_herdr: args.herdr,
            };
            const targets = [
              ...fleet.targets.filter((target) => target.alias !== args.alias),
              nextTarget,
            ];
            let updated: FleetConfig = { targets, sources: fleet.sources };
            const directSources =
              !args.noDirect && args.directFrom.length === 0
                ? [(yield* detectSource(fleet, args.source)).name]
                : args.directFrom;
            for (const sourceName of directSources) {
              const source = yield* requireSourceExact(updated, sourceName);
              updated = replaceSource(updated, {
                ...source,
                direct_targets: sortedUnique([...source.direct_targets, args.alias]),
              });
            }
            return updated;
          }),
        );
        io.stdout(`added=${args.alias}\n`);
        return 0;
      }),
    "host-remove": (args) =>
      Effect.gen(function* () {
        yield* mutateFleet(args.fleet, args.sync, `Remove host ${args.alias}`, (fleet) =>
          Effect.gen(function* () {
            yield* targetByName(fleet, args.alias);
            const blockers = [
              ...Object.values(fleet.sources)
                .filter((source) => source.local_target === args.alias)
                .map((source) => source.name),
              ...Object.values(fleet.sources)
                .filter((source) => source.fallback_bastion === args.alias)
                .map((source) => source.name),
            ];
            if (blockers.length > 0) {
              return yield* new UserError({
                message: `host ${reprString(args.alias)} is an active local target or bastion for: ${sortedUnique(blockers).join(", ")}`,
              });
            }
            const targets = fleet.targets.filter((target) => target.alias !== args.alias);
            const sources: Record<string, SourceProfile> = {};
            for (const [name, source] of Object.entries(fleet.sources)) {
              const overrides: Record<string, string> = {};
              for (const [key, value] of Object.entries(source.endpoint_overrides)) {
                if (key !== args.alias) {
                  overrides[key] = value;
                }
              }
              sources[name] = {
                ...source,
                direct_targets: source.direct_targets.filter((alias) => alias !== args.alias),
                endpoint_overrides: overrides,
              };
            }
            return { targets, sources };
          }),
        );
        io.stdout(`removed=${args.alias}\n`);
        return 0;
      }),
    "sources-add": (args) =>
      Effect.gen(function* () {
        yield* mutateFleet(args.fleet, args.sync, `Add source ${args.name}`, (fleet) =>
          Effect.gen(function* () {
            yield* validateName(args.name, "source name");
            if (Object.hasOwn(fleet.sources, args.name)) {
              return yield* new UserError({
                message: `source ${reprString(args.name)} already exists`,
              });
            }
            yield* targetByName(fleet, args.localTarget);
            const directTargets =
              args.fallbackBastion.length > 0
                ? [
                    yield* targetByName(fleet, args.fallbackBastion).pipe(
                      Effect.map((t) => t.alias),
                    ),
                  ]
                : [];
            const sourceProfile: SourceProfile = {
              name: args.name,
              role: args.role,
              detect_hostnames:
                args.detectHostnames.length > 0 ? args.detectHostnames : [args.name],
              local_target: args.localTarget,
              direct_targets: directTargets,
              endpoint_overrides: {},
              fallback_bastion: args.fallbackBastion,
              alias_mode: args.aliasMode,
            };
            return replaceSource(fleet, sourceProfile);
          }),
        );
        io.stdout(`added_source=${args.name}\n`);
        return 0;
      }),
    "sources-remove": (args) =>
      Effect.gen(function* () {
        yield* mutateFleet(args.fleet, args.sync, `Remove source ${args.name}`, (fleet) =>
          Effect.gen(function* () {
            const removed = yield* requireSourceExact(fleet, args.name);
            const dependents = Object.values(fleet.sources)
              .filter(
                (source) =>
                  source.name !== args.name && source.fallback_bastion === removed.local_target,
              )
              .map((source) => source.name);
            if (dependents.length > 0) {
              return yield* new UserError({
                message: `source is a fallback bastion for: ${dependents.join(", ")}`,
              });
            }
            const sources: Record<string, SourceProfile> = {};
            for (const [name, source] of Object.entries(fleet.sources)) {
              if (name !== args.name) {
                sources[name] = source;
              }
            }
            if (Object.keys(sources).length === 0) {
              return yield* new UserError({ message: "cannot remove the final source profile" });
            }
            return { targets: fleet.targets, sources };
          }),
        );
        io.stdout(`removed_source=${args.name}\n`);
        return 0;
      }),
    "sources-route-add": (args) =>
      Effect.gen(function* () {
        yield* mutateFleet(
          args.fleet,
          args.sync,
          `Add route ${args.sourceName} to ${args.target}`,
          (fleet) =>
            Effect.gen(function* () {
              const source = yield* requireSourceExact(fleet, args.sourceName);
              yield* targetByName(fleet, args.target);
              const overrides: Record<string, string> = { ...source.endpoint_overrides };
              if (args.endpoint !== undefined && args.endpoint.length > 0) {
                yield* validateEndpoint(args.endpoint, "route endpoint");
                overrides[args.target] = args.endpoint;
              }
              return replaceSource(fleet, {
                ...source,
                direct_targets: sortedUnique([...source.direct_targets, args.target]),
                endpoint_overrides: overrides,
              });
            }),
        );
        io.stdout(`route=${args.sourceName}:${args.target}\n`);
        return 0;
      }),
    "sources-route-remove": (args) =>
      Effect.gen(function* () {
        yield* mutateFleet(
          args.fleet,
          args.sync,
          `Remove route ${args.sourceName} to ${args.target}`,
          (fleet) =>
            Effect.gen(function* () {
              const source = yield* requireSourceExact(fleet, args.sourceName);
              yield* targetByName(fleet, args.target);
              if (source.fallback_bastion === args.target) {
                return yield* new UserError({
                  message: "clear the fallback bastion before removing its direct route",
                });
              }
              const overrides: Record<string, string> = {};
              for (const [key, value] of Object.entries(source.endpoint_overrides)) {
                if (key !== args.target) {
                  overrides[key] = value;
                }
              }
              return replaceSource(fleet, {
                ...source,
                direct_targets: source.direct_targets.filter((alias) => alias !== args.target),
                endpoint_overrides: overrides,
              });
            }),
        );
        io.stdout(`route=${args.sourceName}:${args.target}\n`);
        return 0;
      }),
    "sources-set-bastion": (args) =>
      Effect.gen(function* () {
        yield* mutateFleet(
          args.fleet,
          args.sync,
          `Set bastion for ${args.sourceName} to ${args.bastion}`,
          (fleet) =>
            Effect.gen(function* () {
              const source = yield* requireSourceExact(fleet, args.sourceName);
              yield* targetByName(fleet, args.bastion);
              return replaceSource(fleet, {
                ...source,
                fallback_bastion: args.bastion,
                direct_targets: sortedUnique([...source.direct_targets, args.bastion]),
              });
            }),
        );
        io.stdout(`bastion=${args.sourceName}:${args.bastion}\n`);
        return 0;
      }),
    "sources-clear-bastion": (args) =>
      Effect.gen(function* () {
        yield* mutateFleet(
          args.fleet,
          args.sync,
          `Set bastion for ${args.sourceName} to none`,
          (fleet) =>
            Effect.gen(function* () {
              const source = yield* requireSourceExact(fleet, args.sourceName);
              return replaceSource(fleet, { ...source, fallback_bastion: "" });
            }),
        );
        io.stdout(`bastion=${args.sourceName}:none\n`);
        return 0;
      }),
    source: ({ fleet, source }) =>
      Effect.gen(function* () {
        const loaded = yield* loadFleet(yield* selectedFleetPath(fleet));
        const detected = yield* detectSource(loaded, source);
        io.stdout(`source=${detected.name}\n`);
        io.stdout(`role=${detected.role}\n`);
        io.stdout(`local_target=${detected.local_target}\n`);
        return 0;
      }),
    list: ({ fleet, source, json }) =>
      Effect.gen(function* () {
        const loaded = yield* loadFleet(yield* selectedFleetPath(fleet));
        const detected = yield* detectSource(loaded, source);
        const records = yield* Effect.forEach(loaded.targets, (target) =>
          routeFor(loaded, detected.name, target.alias).pipe(
            Effect.map((route) => routeRecord(target, route)),
          ),
        );
        if (json) {
          io.stdout(formatJson(records));
          return 0;
        }
        io.stdout("alias\troute\tbastion\therdr\trole\tendpoint\n");
        for (const record of records) {
          io.stdout(
            [
              String(record["alias"]),
              String(record["route"]),
              String(record["bastion"]),
              record["supports_herdr"] === true ? "yes" : "no",
              String(record["role"]),
              String(record["route_endpoint"]),
            ].join("\t") + "\n",
          );
        }
        return 0;
      }),
    resolve: ({ fleet, source, target, json }) =>
      Effect.gen(function* () {
        const resolvedTarget = yield* loadTargetRoute(fleet, source, target);
        const endpoint = routeEndpoint(resolvedTarget.route);
        const record: Record<string, unknown> = {
          ...routeRecord(resolvedTarget.target, resolvedTarget.route),
        };
        const sshInfo = endpoint.length > 0 ? yield* resolveSsh(endpoint) : undefined;
        if (sshInfo !== undefined) {
          record["ssh"] = sshInfo;
        }
        if (json) {
          io.stdout(formatJson(record));
        } else {
          for (const key of ["alias", "route", "route_endpoint", "bastion", "reason"]) {
            const value = record[key];
            if (typeof value === "string" && value.length > 0) {
              io.stdout(`${key}=${value}\n`);
            }
          }
          if (sshInfo !== undefined) {
            for (const [key, value] of Object.entries(sshInfo)) {
              io.stdout(`ssh_${key}=${value}\n`);
            }
          }
        }
        return 0;
      }),
    check: ({ fleet, source, target, timeout }) =>
      Effect.gen(function* () {
        const resolved = yield* loadTargetRoute(fleet, source, target);
        if (routeKind(resolved.route) === "local") {
          return localProbe(io);
        }
        yield* ensurePrivateDir(dirname(resolved.knownHosts));
        const argv =
          routeKind(resolved.route) === "broker"
            ? sshCommand(
                routeEndpoint(resolved.route),
                ["sc-remote", "check", resolved.target.alias, "--timeout", String(timeout)],
                timeout,
                resolved.knownHosts,
              )
            : yield* routeCommand(
                resolved.route,
                ["sh", "-c", 'printf \'hostname=%s\\nuser=%s\\n\' "$(hostname)" "$(id -un)"'],
                timeout,
                resolved.knownHosts,
              );
        return yield* runInherited(argv[0] ?? "ssh", argv.slice(1));
      }),
    run: ({ fleet, source, target, timeout, command }) =>
      Effect.gen(function* () {
        const resolved = yield* loadTargetRoute(fleet, source, target);
        const execCommand = command[0] === "--" ? command.slice(1) : command;
        if (execCommand.length === 0) {
          return yield* new UserError({ message: "sc-remote run requires a command after --" });
        }
        if (routeKind(resolved.route) === "local") {
          return yield* runInherited(execCommand[0] ?? "", execCommand.slice(1));
        }
        yield* ensurePrivateDir(dirname(resolved.knownHosts));
        const argv = yield* routeCommand(resolved.route, execCommand, timeout, resolved.knownHosts);
        return yield* runInherited(argv[0] ?? "ssh", argv.slice(1));
      }),
    shell: ({ fleet, source, target }) =>
      Effect.gen(function* () {
        const resolved = yield* loadTargetRoute(fleet, source, target);
        if (routeKind(resolved.route) === "local") {
          const shell = process.env["SHELL"] ?? "/bin/sh";
          return yield* runInherited(shell, [], { terminateOnSignal: true });
        }
        yield* ensurePrivateDir(dirname(resolved.knownHosts));
        const endpoint = routeEndpoint(resolved.route);
        const base = [...sshCommand(endpoint, [], DEFAULT_CONNECT_TIMEOUT, resolved.knownHosts)];
        if (routeKind(resolved.route) === "broker") {
          base.splice(base.length - 1, 0, "-t");
          base.push(`sc-remote shell ${resolved.target.alias}`);
        }
        return yield* runInherited(base[0] ?? "ssh", base.slice(1), { terminateOnSignal: true });
      }),
    herdr: ({ fleet, source, target, session }) =>
      Effect.gen(function* () {
        const resolved = yield* loadTargetRoute(fleet, source, target);
        if (!resolved.target.supports_herdr) {
          return yield* new UserError({
            message: `target ${reprString(resolved.target.alias)} does not have verified Herdr support`,
          });
        }
        if (routeKind(resolved.route) === "local") {
          return yield* runInherited("herdr", ["--session", session], { terminateOnSignal: true });
        }
        const endpoint = routeEndpoint(resolved.route);
        if (routeKind(resolved.route) === "direct") {
          return yield* runInherited("herdr", ["--remote", endpoint, "--session", session], {
            terminateOnSignal: true,
          });
        }
        yield* ensurePrivateDir(dirname(resolved.knownHosts));
        const base = [
          ...sshCommand(
            endpoint,
            ["sc-remote", "herdr", resolved.target.alias, "--session", session],
            DEFAULT_CONNECT_TIMEOUT,
            resolved.knownHosts,
          ),
        ];
        base.splice(base.length - 1, 0, "-t");
        return yield* runInherited(base[0] ?? "ssh", base.slice(1), { terminateOnSignal: true });
      }),
  });

export const runCli = (
  argv: ReadonlyArray<string>,
  io: CliIo = DEFAULT_IO,
): Effect.Effect<number> =>
  parseArgs(argv).pipe(
    Effect.flatMap((cmd) => executeCommand(cmd, io)),
    Effect.catchTag("UserError", (failure) => {
      const message = failure.message;
      return Effect.sync(() => {
        io.stderr(`error: ${message}\n`);
        return 2;
      });
    }),
  );
