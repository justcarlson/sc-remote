import { spawn } from "node:child_process";
import { constants as osConstants } from "node:os";
import { Effect, Match } from "effect";
import { type FleetRoute, UserError } from "./domain.mts";
import { errorMessage } from "./paths.mts";

export interface CommandResult {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

const UNSAFE_SHELL_CHAR = /[^\w@%+=:,./-]/;

export const shellQuote = (token: string): string => {
  if (token.length === 0) {
    return "''";
  }
  if (!UNSAFE_SHELL_CHAR.test(token)) {
    return token;
  }
  return `'${token.replaceAll("'", "'\"'\"'")}'`;
};

export const shellJoin = (tokens: ReadonlyArray<string>): string =>
  tokens.map((token) => shellQuote(token)).join(" ");

const signalExitCode = (signal: NodeJS.Signals | null): number => {
  if (signal === null) {
    return 1;
  }
  const num = osConstants.signals[signal];
  return num === undefined ? 1 : -num & 0xff;
};

export const runCaptured = (
  command: string,
  args: ReadonlyArray<string>,
  options?: {
    readonly cwd?: string;
    readonly env?: NodeJS.ProcessEnv;
  },
): Effect.Effect<CommandResult, UserError> =>
  command.length === 0
    ? Effect.fail(new UserError({ message: "command may not be empty" }))
    : Effect.try({
        try: () =>
          spawn(command, [...args], {
            cwd: options?.cwd,
            env: options?.env,
            stdio: ["ignore", "pipe", "pipe"],
          }),
        catch: (err) => new UserError({ message: errorMessage(err) }),
      }).pipe(
        Effect.flatMap((child) =>
          Effect.callback<CommandResult, UserError>((resume) => {
            const stdoutChunks: Array<Buffer> = [];
            const stderrChunks: Array<Buffer> = [];
            child.stdout.on("data", (chunk: Buffer) => {
              stdoutChunks.push(chunk);
            });
            child.stderr.on("data", (chunk: Buffer) => {
              stderrChunks.push(chunk);
            });
            child.on("error", (err) => {
              resume(Effect.fail(new UserError({ message: errorMessage(err) })));
            });
            child.on("close", (code, signal) => {
              resume(
                Effect.succeed({
                  code: code ?? signalExitCode(signal),
                  stdout: Buffer.concat(stdoutChunks).toString("utf8"),
                  stderr: Buffer.concat(stderrChunks).toString("utf8"),
                }),
              );
            });
            return Effect.sync(() => {
              if (child.exitCode === null && child.signalCode === null) {
                child.kill("SIGTERM");
              }
            });
          }),
        ),
      );

export const runInherited = (
  command: string,
  args: ReadonlyArray<string>,
  options?: {
    readonly cwd?: string;
    readonly env?: NodeJS.ProcessEnv;
    readonly terminateOnSignal?: boolean;
  },
): Effect.Effect<number, UserError> =>
  command.length === 0
    ? Effect.fail(new UserError({ message: "command may not be empty" }))
    : Effect.try({
        try: () =>
          spawn(command, [...args], {
            cwd: options?.cwd,
            env: options?.env,
            stdio: "inherit",
          }),
        catch: (err) => new UserError({ message: errorMessage(err) }),
      }).pipe(
        Effect.flatMap((child) =>
          Effect.callback<number, UserError>((resume) => {
            const forward = (signal: NodeJS.Signals) => () => {
              if (child.exitCode === null && child.signalCode === null) {
                child.kill(signal);
              }
            };
            const onSigint = forward("SIGINT");
            const onSigterm = forward("SIGTERM");
            const onSighup = forward("SIGHUP");
            process.on("SIGINT", onSigint);
            process.on("SIGTERM", onSigterm);
            process.on("SIGHUP", onSighup);

            const cleanup = (): void => {
              process.off("SIGINT", onSigint);
              process.off("SIGTERM", onSigterm);
              process.off("SIGHUP", onSighup);
            };

            child.on("error", (err) => {
              cleanup();
              resume(Effect.fail(new UserError({ message: errorMessage(err) })));
            });
            child.on("close", (code, signal) => {
              cleanup();
              if (code === null && signal !== null && options?.terminateOnSignal === true) {
                if (signal === "SIGPIPE") {
                  resume(Effect.succeed(128 + (osConstants.signals.SIGPIPE ?? 13)));
                  return;
                }
                process.kill(process.pid, signal);
                return;
              }
              resume(Effect.succeed(code ?? signalExitCode(signal)));
            });
            return Effect.sync(() => {
              cleanup();
              if (child.exitCode === null && child.signalCode === null) {
                child.kill("SIGTERM");
              }
            });
          }),
        ),
      );

export const sshCommand = (
  endpoint: string,
  command: ReadonlyArray<string>,
  timeout: number,
  knownHostsFile: string,
): ReadonlyArray<string> => {
  const argv: Array<string> = [
    "ssh",
    "-o",
    "BatchMode=yes",
    "-o",
    `ConnectTimeout=${String(timeout)}`,
    "-o",
    "StrictHostKeyChecking=accept-new",
    "-o",
    `UserKnownHostsFile=${knownHostsFile}`,
    endpoint,
  ];
  if (command.length > 0) {
    argv.push(shellJoin(command));
  }
  return argv;
};

export const routeCommand = (
  route: FleetRoute,
  command: ReadonlyArray<string>,
  timeout: number,
  knownHostsFile: string,
): Effect.Effect<ReadonlyArray<string>, UserError> =>
  Match.value(route).pipe(
    Match.tag("direct", (value) =>
      Effect.succeed(sshCommand(value.endpoint, command, timeout, knownHostsFile)),
    ),
    Match.tag("broker", (value) =>
      Effect.succeed(
        sshCommand(
          value.endpoint,
          ["sc-remote", "run", value.target, "--", ...command],
          timeout,
          knownHostsFile,
        ),
      ),
    ),
    Match.tag("local", () =>
      Effect.fail(new UserError({ message: "route kind 'local' does not use SSH" })),
    ),
    Match.tag("unavailable", () =>
      Effect.fail(new UserError({ message: "route kind 'unavailable' does not use SSH" })),
    ),
    Match.exhaustive,
  );

export const resolveSsh = (
  endpoint: string,
): Effect.Effect<Readonly<Record<string, string>>, UserError> =>
  Effect.gen(function* () {
    const result = yield* runCaptured("ssh", ["-G", endpoint]);
    if (result.code !== 0) {
      return yield* new UserError({
        message: result.stderr.trim() || `ssh -G failed with rc=${String(result.code)}`,
      });
    }
    const wanted = new Set(["hostname", "user", "port", "identitiesonly"]);
    const resolved: Record<string, string> = {};
    for (const line of result.stdout.split(/\r?\n/)) {
      const space = line.indexOf(" ");
      if (space === -1) {
        continue;
      }
      const key = line.slice(0, space);
      if (wanted.has(key)) {
        resolved[key] = line.slice(space + 1);
      }
    }
    return resolved;
  });
