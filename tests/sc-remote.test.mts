import { chmod, mkdir, mkdtemp, readFile, rm, utimes, writeFile } from "node:fs/promises";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { assert, describe, it } from "@effect/vitest";
import { Effect, Exit, Fiber, Ref, Schema } from "effect";
import { runCli } from "../src/cli.mts";
import * as D from "../src/domain.mts";
import { withBackendLock } from "../src/lock.mts";
import * as P from "../src/paths.mts";
import { runCaptured } from "../src/process.mts";

const tgt = (alias: string, endpoint = "") => ({
  alias,
  endpoint,
  role: "",
  platform: "",
  supports_herdr: false,
});
const src = (
  name: string,
  direct_targets: ReadonlyArray<string>,
  fallback_bastion = "",
  alias_mode = "target_endpoint",
) => ({
  name,
  role: "workstation",
  detect_hostnames: [name],
  local_target: name,
  alias_mode,
  direct_targets,
  endpoint_overrides: {},
  fallback_bastion,
});
const v2 = (): Record<string, unknown> => ({
  version: 2,
  targets: [
    { ...tgt("laptop", "me@laptop.example"), inventory_path: "a.yaml" },
    { ...tgt("server"), ssh_target: "admin@server.example", inventory_path: "b.yaml" },
  ],
  sources: { laptop: src("laptop", ["server"], "", "inventory_ssh_target") },
});
const setXdg = (b: string): void => {
  process.env["HOME"] = join(b, "h");
  process.env["XDG_CONFIG_HOME"] = join(b, "c");
  process.env["XDG_DATA_HOME"] = join(b, "d");
  process.env["XDG_STATE_HOME"] = join(b, "s");
};
const envKeys = ["HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "SC_REMOTE_SOURCE"];
const withEnv = <A, E>(fn: (root: string) => Effect.Effect<A, E>): Effect.Effect<A, E> =>
  Effect.acquireUseRelease(
    Effect.tryPromise(() => mkdtemp(join(tmpdir(), "sc-r-"))).pipe(
      Effect.orDie,
      Effect.map((root) => {
        const saved = Object.fromEntries(envKeys.map((k) => [k, process.env[k]]));
        setXdg(root);
        process.env["SC_REMOTE_SOURCE"] = "laptop";
        return { root, saved };
      }),
    ),
    ({ root }) => fn(root),
    ({ root, saved }) =>
      Effect.sync(() => {
        for (const [k, v] of Object.entries(saved)) {
          if (v === undefined) delete process.env[k];
          else process.env[k] = v;
        }
      }).pipe(
        Effect.andThen(
          Effect.tryPromise(() => rm(root, { recursive: true, force: true })).pipe(Effect.ignore),
        ),
      ),
  );
const cli = (...args: ReadonlyArray<string>) =>
  Effect.gen(function* () {
    const out: Array<string> = [];
    const err: Array<string> = [];
    const code = yield* runCli(args, { stdout: (t) => out.push(t), stderr: (t) => err.push(t) });
    return { code, out: out.join(""), err: err.join("") };
  });
const ok = (...args: ReadonlyArray<string>) =>
  cli(...args).pipe(Effect.tap((r) => Effect.sync(() => assert.strictEqual(r.code, 0, r.err))));
const fail = (args: ReadonlyArray<string>, needle: string) =>
  cli(...args).pipe(
    Effect.tap((r) =>
      Effect.sync(() => {
        assert.strictEqual(r.code, 2, `got ${String(r.code)}: ${r.out}${r.err}`);
        assert.include(r.err, needle);
      }),
    ),
  );
const names = (p: string) =>
  P.loadFleet(p).pipe(Effect.map((f) => f.targets.map((t) => t.alias).sort()));
const git = (args: ReadonlyArray<string>, cwd?: string) =>
  runCaptured("git", args, cwd === undefined ? undefined : { cwd }).pipe(
    Effect.tap((r) => Effect.sync(() => assert.strictEqual(r.code, 0, r.stderr))),
  );
const put = (p: string, s: string, mode = 0o600) =>
  Effect.tryPromise(() => writeFile(p, s).then(() => chmod(p, mode))).pipe(Effect.orDie);
const spawnBundle = (args: ReadonlyArray<string>, env = process.env) =>
  new Promise<number>((resolve) => {
    const child = spawn(join(process.cwd(), "dist", "sc-remote.mjs"), [...args], {
      env,
      stdio: "ignore",
    });
    child.on("close", (code) => resolve(code ?? 1));
  });

describe("sc-remote fleet and security contracts", () => {
  it.effect("migrates v2 manifest to v3 and routes via bastion", () =>
    Effect.gen(function* () {
      const fleet = yield* D.fleetFromUnknown(v2());
      const doc = yield* D.fleetToDict(fleet);
      const t = (doc["targets"] as ReadonlyArray<Record<string, unknown>>)[1] ?? {};
      assert.deepStrictEqual(
        [doc["version"], t["endpoint"], "inventory_path" in t],
        [3, "admin@server.example", false],
      );
      const r1 = yield* D.routeFor(fleet, "laptop", "server");
      assert.deepStrictEqual(
        [D.routeKind(r1), D.routeEndpoint(r1)],
        ["direct", "admin@server.example"],
      );
      const mesh: D.FleetConfig = {
        targets: [tgt("laptop"), tgt("bastion", "ops@b.example"), tgt("server", "root@s.int")],
        sources: {
          laptop: src("laptop", ["bastion"], "bastion"),
          bastion: src("bastion", ["server"]),
        },
      };
      yield* D.validateFleet(mesh);
      const r2 = yield* D.routeFor(mesh, "laptop", "server");
      assert.deepStrictEqual([D.routeKind(r2), D.routeEndpoint(r2)], ["broker", "ops@b.example"]);
    }),
  );

  it.effect("manages hosts, routes, JS-key names, parser guards, and secret checks", () =>
    withEnv((root) =>
      Effect.gen(function* () {
        yield* ok("init", "--source", "laptop");
        assert.include(
          (yield* ok("host", "add", "srv", "--endpoint", "a@s.example")).out,
          "added=srv",
        );
        assert.strictEqual(
          D.routeKind(yield* D.routeFor(yield* P.loadFleet(P.localFleetPath()), "laptop", "srv")),
          "direct",
        );
        yield* fail(["host", "remove", "laptop"], "active local target");
        yield* ok("host", "remove", "srv");
        assert.deepStrictEqual(yield* names(P.localFleetPath()), ["laptop"]);
        yield* fail(["init", "--source", "laptop", "--role", "--help"], "expected one");
        yield* fail(["init", "--role", "--help"], "expected one");
        yield* fail(["host", "add", "db", "--endpoint", "a", "--role", "--help"], "expected one");
        yield* fail(["--role", "--help"], "unrecognized arguments");
        assert.include(
          (yield* ok("init", "--role", "work", "--help")).out,
          "usage: sc-remote init",
        );
        yield* fail(
          ["host", "add", "db", "--endpoint", "a", "--role", "--no-sync"],
          "expected one",
        );
        yield* ok("host", "add", "constructor", "--endpoint", "u@c.example");
        yield* ok("sources", "add", "toString", "--local-target", "constructor");
        assert.strictEqual(
          D.routeKind(
            yield* D.routeFor(yield* P.loadFleet(P.localFleetPath()), "toString", "constructor"),
          ),
          "local",
        );
        const bad: ReadonlyArray<readonly [ReadonlyArray<string>, string]> = [
          [
            ["host", "add", "x", "--endpoint", "-----BEGIN OPENSSH PRIVATE KEY-----"],
            "private-key",
          ],
          [["backend", "set", "https://u:p@example.com/f.git"], "inline credentials"],
          [["backend", "set", "https://example.com/f.git?token=v"], "query parameters"],
          [["host", "add", "x", "--endpoint", "ssh://u:p@example.com"], "without credentials"],
        ];
        for (const [args, msg] of bad) yield* fail(args, msg);
        assert.isTrue(
          Exit.isFailure(yield* Effect.exit(D.fleetFromUnknown({ ...v2(), api_token: "x" }))),
        );
        const key = join(root, "key");
        yield* fail(
          ["backend", "set", "git@example.com:o/r.git", "--ssh-key", join(root, "no")],
          "does not exist",
        );
        yield* put(key, "fixture", 0o644);
        yield* fail(
          ["backend", "set", "git@example.com:o/r.git", "--ssh-key", key],
          "group or others",
        );
        yield* put(key, "fixture", 0o600);
        yield* ok("backend", "set", "git@example.com:o/r.git", "--ssh-key", key);
        assert.strictEqual((yield* P.loadSettings()).backend_ssh_key, key);
        const explicit = join(root, "explicit.json");
        const srcFleet = join(root, "src.json");
        yield* ok("--fleet", explicit, "init", "--source", "laptop");
        yield* ok("--fleet", srcFleet, "init", "--source", "laptop");
        yield* put(P.settingsPath(), "{malformed-json");
        yield* ok("--fleet", explicit, "host", "add", "solo", "--endpoint", "u@solo.example");
        yield* ok("--fleet", explicit, "fleet", "import", srcFleet, "--force");
      }),
    ),
  );
});

describe("sc-remote backend sync protocol and Stage 1 twins", () => {
  it.effect(
    "NoLostAckedWrite twin: bootstraps, replays push races, and keeps concurrent --no-sync adds",
    () =>
      withEnv((root) =>
        Effect.gen(function* () {
          const remote = join(root, "remote.git");
          const comp = join(root, "comp");
          yield* git(["init", "--bare", "--initial-branch=main", remote]);
          yield* ok("init", "--source", "laptop");
          yield* ok("backend", "set", remote);
          assert.include((yield* ok("sync")).out, "revision=");
          yield* git(["clone", remote, comp]);
          const raw = yield* Effect.tryPromise(() =>
            readFile(join(comp, "fleet.json"), "utf8"),
          ).pipe(Effect.orDie);
          const cf = yield* D.fleetFromUnknown(
            yield* Schema.decodeUnknownEffect(D.UnknownJsonSchema)(raw).pipe(Effect.orDie),
          );
          yield* P.saveFleet(join(comp, "fleet.json"), {
            targets: [...cf.targets, tgt("db", "a@db.example")],
            sources: cf.sources,
          });
          yield* git(["add", "fleet.json"], comp);
          yield* git(
            ["-c", "user.name=c", "-c", "user.email=c@localhost", "commit", "-m", "db"],
            comp,
          );
          yield* git(["push"], comp);
          yield* ok("host", "add", "srv", "--endpoint", "a@s.example");
          const want = ["db", "laptop", "srv"];
          const remoteDoc = (yield* git(["show", "HEAD:fleet.json"], remote)).stdout;
          const remoteFleet = yield* D.fleetFromUnknown(
            yield* Schema.decodeUnknownEffect(D.UnknownJsonSchema)(remoteDoc).pipe(Effect.orDie),
          );
          assert.deepStrictEqual(remoteFleet.targets.map((t) => t.alias).sort(), want);
          assert.deepStrictEqual(yield* names(P.backendFleetPath()), want);
          assert.deepStrictEqual(yield* names(P.localFleetPath()), want);
          const codes = yield* Effect.tryPromise(() =>
            Promise.all([
              spawnBundle(["host", "add", "a1", "--endpoint", "u@a1.example", "--no-sync"]),
              spawnBundle(["host", "add", "a2", "--endpoint", "u@a2.example", "--no-sync"]),
            ]),
          ).pipe(Effect.orDie);
          assert.deepStrictEqual(codes, [0, 0]);
          assert.deepStrictEqual(yield* names(P.backendFleetPath()), [...want, "a1", "a2"].sort());
          setXdg(join(root, "second"));
          yield* ok("backend", "set", remote);
          yield* ok("sync");
          assert.deepStrictEqual(yield* names(P.backendFleetPath()), want);
        }),
      ),
  );

  it.live("ExclusiveCheckout twin: serializes lockers and recovers dead/empty/reclaim locks", () =>
    withEnv((root) =>
      Effect.gen(function* () {
        yield* Effect.tryPromise(() => mkdir(join(root, "s"), { recursive: true })).pipe(
          Effect.orDie,
        );
        const lock = P.backendLockPath();
        const active = yield* Ref.make(0);
        const peak = yield* Ref.make(0);
        const job = withBackendLock(
          lock,
          Ref.updateAndGet(active, (n) => n + 1).pipe(
            Effect.tap((n) => Ref.update(peak, (m) => Math.max(m, n))),
            Effect.andThen(Effect.sleep("25 millis")),
            Effect.andThen(Ref.update(active, (n) => n - 1)),
          ),
        );
        const [f1, f2] = [yield* Effect.forkChild(job), yield* Effect.forkChild(job)];
        yield* Fiber.join(f1);
        yield* Fiber.join(f2);
        assert.strictEqual(yield* Ref.get(peak), 1);
        const mkLock = (pid: number, startedAt: number, nonce: string) =>
          JSON.stringify({ pid, startedAt, host: hostname(), nonce });
        yield* put(lock, mkLock(process.pid, Date.now() - 120_000, "live"));
        assert.isTrue(
          Exit.isFailure(
            yield* Effect.exit(
              withBackendLock(lock, Effect.succeed("bad"), { timeoutMs: 80, staleTtlMs: 10 }),
            ),
          ),
        );
        yield* put(lock, mkLock(999999, Date.now(), "dead"));
        assert.strictEqual(
          yield* withBackendLock(lock, Effect.succeed("ok"), { timeoutMs: 2_000 }),
          "ok",
        );
        const old = new Date(Date.now() - 10_000);
        yield* put(lock, "");
        yield* Effect.tryPromise(() => utimes(lock, old, old)).pipe(Effect.orDie);
        assert.strictEqual(
          yield* withBackendLock(lock, Effect.succeed("empty-ok"), { timeoutMs: 2_000 }),
          "empty-ok",
        );
        yield* put(lock, mkLock(999999, Date.now(), "dead2"));
        yield* put(`${lock}.reclaim`, mkLock(999998, Date.now(), "reclaim"));
        assert.strictEqual(
          yield* withBackendLock(lock, Effect.succeed("reclaim-ok"), { timeoutMs: 2_000 }),
          "reclaim-ok",
        );
        yield* put(lock, "");
        assert.isTrue(
          Exit.isFailure(
            yield* Effect.exit(
              withBackendLock(lock, Effect.succeed("too-early"), {
                timeoutMs: 80,
                malformedGraceMs: 2_000,
              }),
            ),
          ),
        );
        yield* Effect.tryPromise(() => rm(lock, { force: true })).pipe(Effect.orDie);
        yield* ok("init", "--source", "laptop");
        yield* Effect.tryPromise(() => mkdir(`${lock}.d`, { recursive: true })).pipe(Effect.orDie);
        yield* put(lock, mkLock(999999, Date.now(), "stale-race"));
        yield* put(`${lock}.d/stale-race`, mkLock(999999, Date.now(), "stale-race"));
        const reclaimCodes = yield* Effect.tryPromise(() =>
          Promise.all([
            spawnBundle(["host", "add", "r1", "--endpoint", "u@r1.example", "--no-sync"]),
            spawnBundle(["host", "add", "r2", "--endpoint", "u@r2.example", "--no-sync"]),
          ]),
        ).pipe(Effect.orDie);
        assert.deepStrictEqual(reclaimCodes, [0, 0]);
        assert.deepStrictEqual(yield* names(P.localFleetPath()), ["laptop", "r1", "r2"]);
        const livePayload = mkLock(process.pid, Date.now() - 10_000, "live-eio");
        yield* Effect.tryPromise(() => mkdir(`${lock}.d`, { recursive: true })).pipe(Effect.orDie);
        yield* put(lock, livePayload);
        yield* put(`${lock}.d/live-eio`, livePayload);
        yield* Effect.tryPromise(() => utimes(lock, old, old)).pipe(Effect.orDie);
        yield* Effect.tryPromise(() => utimes(`${lock}.d/live-eio`, old, old)).pipe(Effect.orDie);
        const failEio = () => Effect.fail({ code: "EIO", message: "EIO: i/o error, read" });
        const dirErr = yield* withBackendLock(lock, Effect.succeed("bad"), {
          timeoutMs: 2_500,
          malformedGraceMs: 2_000,
          readText: failEio,
        }).pipe(Effect.match({ onFailure: (err) => P.errorMessage(err), onSuccess: () => "" }));
        assert.include(dirErr, "EIO");
        assert.strictEqual(
          yield* Effect.tryPromise(() => readFile(lock, "utf8")).pipe(Effect.orDie),
          livePayload,
        );
        assert.strictEqual(
          yield* Effect.tryPromise(() => readFile(`${lock}.d/live-eio`, "utf8")).pipe(Effect.orDie),
          livePayload,
        );
        yield* Effect.tryPromise(() => rm(`${lock}.d`, { recursive: true, force: true })).pipe(
          Effect.orDie,
        );
        const fileErr = yield* withBackendLock(lock, Effect.succeed("bad"), {
          timeoutMs: 2_500,
          malformedGraceMs: 2_000,
          readText: failEio,
        }).pipe(Effect.match({ onFailure: (err) => P.errorMessage(err), onSuccess: () => "" }));
        assert.include(fileErr, "EIO");
        assert.strictEqual(
          yield* Effect.tryPromise(() => readFile(lock, "utf8")).pipe(Effect.orDie),
          livePayload,
        );
        assert.isFalse(yield* P.pathExists(`${lock}.d`));
      }),
    ),
  );

  it.effect(
    "CacheNeverAheadOfRemote twin: failed push leaves local cache behind unpushed commit",
    () =>
      withEnv((root) =>
        Effect.gen(function* () {
          const remote = join(root, "remote.git");
          yield* git(["init", "--bare", "--initial-branch=main", remote]);
          yield* ok("init", "--source", "laptop");
          yield* ok("backend", "set", remote);
          yield* ok("sync");
          yield* ok("host", "add", "pending", "--endpoint", "u@p.example", "--no-sync");
          yield* put(join(remote, "hooks", "pre-receive"), "#!/bin/sh\nexit 1\n", 0o755);
          yield* fail(["sync"], "push");
          assert.deepStrictEqual(yield* names(P.localFleetPath()), ["laptop"]);
        }),
      ),
  );

  it.effect("preserves binary stdin, remainder flags, signals, spawn errors, and quoting", () =>
    withEnv((root) =>
      Effect.gen(function* () {
        const b = join(process.cwd(), "dist", "sc-remote.mjs");
        const bin = join(root, "bin");
        yield* Effect.tryPromise(() => mkdir(bin, { recursive: true })).pipe(Effect.orDie);
        yield* put(join(bin, "ssh"), "#!/bin/sh\nprintf '%s\\n' \"$@\"\n", 0o755);
        const env = {
          ...process.env,
          PATH: `${bin}:${process.env["PATH"] ?? ""}`,
          SHELL: "/bin/sh",
        };
        const run = (args: ReadonlyArray<string>, input?: Buffer) =>
          spawnSync(b, args, { env, input });
        const blob = Buffer.from([...Array.from({ length: 256 }, (_, i) => i), 0, 255, 13, 10]);
        assert.strictEqual(run(["init", "--source", "laptop"]).status, 0);
        assert.strictEqual(run(["host", "add", "srv", "--endpoint", "o@s.example"]).status, 0);
        assert.isTrue(
          Buffer.from(
            run(
              ["run", "laptop", "--", process.execPath, "-e", "process.stdin.pipe(process.stdout)"],
              blob,
            ).stdout,
          ).equals(blob),
        );
        assert.strictEqual(
          run(["run", "laptop", "--", process.execPath, "-e", "process.exit(37)"]).status,
          37,
        );
        assert.strictEqual(run(["run", "laptop", "--", ""]).status, 2);
        assert.strictEqual(
          run(["run", "laptop", "--", "/bin/sh", "-c", "kill -TERM $$"]).status,
          241,
        );
        assert.strictEqual(
          run(["shell", "laptop"], Buffer.from("kill -TERM $$\n")).signal,
          "SIGTERM",
        );
        const pipeShell = run(["shell", "laptop"], Buffer.from("kill -PIPE $$\n"));
        assert.strictEqual(pipeShell.status, 141);
        assert.notInclude(pipeShell.stderr.toString("utf8"), "unsettled top-level await");
        const closedOut = yield* Effect.tryPromise(
          () =>
            new Promise<{ readonly code: number | null; readonly err: string }>((resolve) => {
              const child = spawn(b, ["--help"], { env, stdio: ["ignore", "pipe", "pipe"] });
              let err = "";
              child.stderr.on("data", (chunk: Buffer) => {
                err += chunk.toString("utf8");
              });
              child.stdout.destroy();
              child.on("close", (code) => resolve({ code, err }));
            }),
        ).pipe(Effect.orDie);
        assert.deepStrictEqual(closedOut, { code: 141, err: "" });
        assert.strictEqual(run(["run", "laptop", "/bin/echo", "-h"]).stdout.toString(), "-h\n");
        assert.include(run(["run", "laptop", "echo", "--help"]).stdout.toString(), "Usage: echo");
        assert.include(run(["run", "--help"]).stdout.toString(), "usage: sc-remote run");
        assert.strictEqual(run(["run", "laptop", "--timeout", "5", "echo", "after"]).status, 2);
        assert.include(
          run(["run", "srv", "--timeout", "5", "echo", "after"]).stdout.toString("utf8"),
          "--timeout 5 echo after",
        );
        assert.strictEqual(
          run(["run", "--timeout", "5", "laptop", "/bin/echo", "after"]).stdout.toString(),
          "after\n",
        );
        assert.include(
          run(["run", "srv", "--", "echo", "a b", "it's"]).stdout.toString("utf8"),
          "echo 'a b' 'it'\"'\"'s'",
        );
      }),
    ),
  );
});
