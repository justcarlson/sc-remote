import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { spawn } from "node:child_process";
import { NodeRuntime, NodeServices } from "@effect/platform-node";
import { Data, Effect, Option, Schema } from "effect";
import { check } from "tla-ts";

const SpecFile = "spec/BackendSync.tla";
const LockFile = "spec-lock.json";
const CheckTimeoutMs = 30_000;

const SpecLockSchema = Schema.Struct({
  safety: Schema.Array(
    Schema.Struct({
      config: Schema.String,
      min_states: Schema.Number,
    }),
  ),
  liveness: Schema.Array(
    Schema.Struct({
      config: Schema.String,
    }),
  ),
  weaker: Schema.Array(
    Schema.Struct({
      config: Schema.String,
      expected_invariant: Schema.String,
    }),
  ),
  flips: Schema.Array(
    Schema.Struct({
      name: Schema.String,
      invariant: Schema.String,
      spec: Schema.String,
    }),
  ),
});

const SpecLockJson = Schema.fromJsonString(SpecLockSchema);

class SpecCheckError extends Data.TaggedError("SpecCheckError")<{
  readonly detail: string;
}> {}

const MessageSchema = Schema.Struct({ message: Schema.String });
const decodeMessage = Schema.decodeUnknownOption(MessageSchema);

const formatFailure = (value: unknown): string => {
  const matched = decodeMessage(value);
  return Option.isSome(matched) ? matched.value.message : String(value);
};

const WorkerInput = Schema.Struct({
  source: Schema.String,
  config: Schema.String,
});

const WorkerOutput = Schema.Struct({
  status: Schema.Literals(["checked", "counterexample", "not-checked"]),
  distinct_states: Schema.Number,
  queue_empty: Schema.Boolean,
  violated_invariant: Schema.optional(Schema.String),
  trace_len: Schema.optional(Schema.Number),
  reason: Schema.optional(Schema.String),
});

type WorkerOutputType = Schema.Schema.Type<typeof WorkerOutput>;

const WorkerInputJson = Schema.fromJsonString(WorkerInput);
const WorkerOutputJson = Schema.fromJsonString(WorkerOutput);

interface FlipSpec {
  readonly name: string;
  readonly expectedInvariant: string;
  readonly find: string;
  readonly replace: string;
}

interface FlipReport {
  readonly name: string;
  readonly status: "checked" | "counterexample" | "not-checked";
  readonly expected_invariant: string;
  readonly violated_invariant?: string;
  readonly guard_occurrences: number;
  readonly trace_len: number;
  readonly reason?: string;
}

const FLIPS: ReadonlyArray<FlipSpec> = [
  {
    name: "exclusive-checkout-guard",
    expectedInvariant: "ExclusiveCheckout",
    find: '/\\ (IF UseLocalLock THEN lockOwner = "none" ELSE TRUE) \\* FLIP: exclusive-checkout-guard',
    replace: "/\\ TRUE",
  },
  {
    name: "cache-after-push-guard",
    expectedInvariant: "CacheNeverAheadOfRemote",
    find: "/\\ ~WriteCacheAfterPush \\* FLIP: cache-after-push-guard",
    replace: "/\\ TRUE",
  },
  {
    name: "ack-requires-push-guard",
    expectedInvariant: "NoLostAckedWrite",
    find: "/\\ baseWrites[p] = remoteWrites \\* FLIP: ack-requires-push-guard",
    replace: "/\\ TRUE",
  },
];

const flipConfig = (invariant: string): string =>
  [
    "SPECIFICATION Spec",
    "CONSTANTS",
    "  MaxCrashes = 1",
    "  MaxRetries = 1",
    "  MaxRemoteAdv = 2",
    "  UseLocalLock = TRUE",
    "  WriteCacheAfterPush = TRUE",
    "",
    "INVARIANTS",
    `  ${invariant}`,
    "CHECK_DEADLOCK FALSE",
    "",
  ].join("\n");

const runWorker: Effect.Effect<void, SpecCheckError> = Effect.gen(function* () {
  const chunks: Array<Buffer> = [];
  yield* Effect.callback<void>((resume) => {
    process.stdin.on("data", (chunk: Buffer) => {
      chunks.push(chunk);
    });
    process.stdin.on("end", () => {
      resume(Effect.void);
    });
    process.stdin.on("error", () => {
      resume(Effect.void);
    });
  });
  const raw = Buffer.concat(chunks).toString("utf8");
  const input = yield* Schema.decodeUnknownEffect(WorkerInputJson)(raw).pipe(
    Effect.mapError((failure) => new SpecCheckError({ detail: formatFailure(failure) })),
  );
  const result = yield* Effect.tryPromise({
    try: () => check({ source: input.source, config: input.config }),
    catch: (failure) => new SpecCheckError({ detail: formatFailure(failure) }),
  });

  const payload: WorkerOutputType =
    result.status === "success" && result.queuedStates === 0 && result.distinctStates >= 1
      ? {
          status: "checked",
          distinct_states: result.distinctStates,
          queue_empty: true,
        }
      : (result.status === "invariant-violation" ||
            result.status === "liveness-violation" ||
            result.status === "deadlock") &&
          result.violation !== undefined &&
          result.violation.trace.length >= 1
        ? {
            status: "counterexample",
            distinct_states: result.distinctStates,
            queue_empty: result.queuedStates === 0,
            violated_invariant: result.violation.name,
            trace_len: result.violation.trace.length,
          }
        : {
            status: "not-checked",
            distinct_states: result.distinctStates,
            queue_empty: result.queuedStates === 0,
            reason: result.failure?.message ?? `status=${result.status}`,
          };

  const encoded = yield* Schema.encodeUnknownEffect(WorkerOutputJson)(payload).pipe(
    Effect.mapError((failure) => new SpecCheckError({ detail: formatFailure(failure) })),
  );
  process.stdout.write(`${encoded}\n`);
});

const runBoundedCheck = (source: string, config: string): Effect.Effect<WorkerOutputType> =>
  Effect.gen(function* () {
    const encoded = yield* Schema.encodeUnknownEffect(WorkerInputJson)({ source, config }).pipe(
      Effect.mapError((failure) => formatFailure(failure)),
    );
    const scriptPath = resolve("scripts/check-spec.mts");
    const rawOut = yield* Effect.callback<string, string>((resume) => {
      const child = spawn(process.execPath, [scriptPath, "--worker"], {
        stdio: ["pipe", "pipe", "pipe"],
      });
      const stdoutChunks: Array<Buffer> = [];
      const stderrChunks: Array<Buffer> = [];
      const timer = setTimeout(() => {
        child.kill("SIGKILL");
        resume(Effect.fail(`tla-ts worker timed out after ${String(CheckTimeoutMs)}ms`));
      }, CheckTimeoutMs);
      child.stdout.on("data", (chunk: Buffer) => {
        stdoutChunks.push(chunk);
      });
      child.stderr.on("data", (chunk: Buffer) => {
        stderrChunks.push(chunk);
      });
      child.on("error", (failure) => {
        clearTimeout(timer);
        resume(Effect.fail(formatFailure(failure)));
      });
      child.on("close", (code) => {
        clearTimeout(timer);
        if (code !== 0) {
          resume(
            Effect.fail(
              Buffer.concat(stderrChunks).toString("utf8").trim() || `worker exit ${String(code)}`,
            ),
          );
          return;
        }
        resume(Effect.succeed(Buffer.concat(stdoutChunks).toString("utf8").trim()));
      });
      child.stdin.end(encoded);
    });
    return yield* Schema.decodeUnknownEffect(WorkerOutputJson)(rawOut).pipe(
      Effect.mapError((failure) => formatFailure(failure)),
    );
  }).pipe(
    Effect.catch((detail) =>
      Effect.succeed<WorkerOutputType>({
        status: "not-checked",
        distinct_states: 0,
        queue_empty: false,
        reason: detail,
      }),
    ),
  );

const readReportPath = (): string => {
  const idx = process.argv.indexOf("--report");
  const candidate = idx >= 0 ? process.argv[idx + 1] : undefined;
  return candidate ?? "spec-report.json";
};

const runSuite: Effect.Effect<void, SpecCheckError> = Effect.gen(function* () {
  const lockRaw = yield* Effect.tryPromise({
    try: () => readFile(resolve(LockFile), "utf8"),
    catch: (failure) => new SpecCheckError({ detail: formatFailure(failure) }),
  });
  const lock = yield* Schema.decodeUnknownEffect(SpecLockJson)(lockRaw).pipe(
    Effect.mapError((failure) => new SpecCheckError({ detail: formatFailure(failure) })),
  );
  const safetyMinByConfig = new Map(lock.safety.map((entry) => [entry.config, entry.min_states]));
  const safetyMin = safetyMinByConfig.get("spec/BackendSync.cfg");
  if (safetyMin === undefined) {
    return yield* new SpecCheckError({
      detail: "spec-lock.json missing safety entry for spec/BackendSync.cfg",
    });
  }
  const source = yield* Effect.tryPromise({
    try: () => readFile(resolve(SpecFile), "utf8"),
    catch: (failure) => new SpecCheckError({ detail: formatFailure(failure) }),
  });
  const safetyCfg = yield* Effect.tryPromise({
    try: () => readFile(resolve("spec/BackendSync.cfg"), "utf8"),
    catch: (failure) => new SpecCheckError({ detail: formatFailure(failure) }),
  });
  const livenessCfg = yield* Effect.tryPromise({
    try: () => readFile(resolve("spec/BackendSyncLiveness.cfg"), "utf8"),
    catch: (failure) => new SpecCheckError({ detail: formatFailure(failure) }),
  });
  const noLockCfg = yield* Effect.tryPromise({
    try: () => readFile(resolve("spec/BackendSyncNoLock.cfg"), "utf8"),
    catch: (failure) => new SpecCheckError({ detail: formatFailure(failure) }),
  });
  const prePushCfg = yield* Effect.tryPromise({
    try: () => readFile(resolve("spec/BackendSyncPrePushCache.cfg"), "utf8"),
    catch: (failure) => new SpecCheckError({ detail: formatFailure(failure) }),
  });

  const safetyResult = yield* runBoundedCheck(source, safetyCfg);
  const livenessResult = yield* runBoundedCheck(source, livenessCfg);
  const noLockResult = yield* runBoundedCheck(source, noLockCfg);
  const prePushResult = yield* runBoundedCheck(source, prePushCfg);

  const flips: Array<FlipReport> = [];
  for (const flip of FLIPS) {
    const parts = source.split(flip.find);
    const guardOccurrences = parts.length - 1;
    if (guardOccurrences !== 1) {
      flips.push({
        name: flip.name,
        status: "not-checked",
        expected_invariant: flip.expectedInvariant,
        guard_occurrences: guardOccurrences,
        trace_len: 0,
        reason: `expected 1 guard occurrence, found ${String(guardOccurrences)}`,
      });
      continue;
    }
    const mutated = parts.join(flip.replace);
    const flipResult = yield* runBoundedCheck(mutated, flipConfig(flip.expectedInvariant));
    flips.push({
      name: flip.name,
      status: flipResult.status,
      expected_invariant: flip.expectedInvariant,
      guard_occurrences: guardOccurrences,
      trace_len: flipResult.trace_len ?? 0,
      ...(flipResult.violated_invariant === undefined
        ? {}
        : { violated_invariant: flipResult.violated_invariant }),
      ...(flipResult.reason === undefined ? {} : { reason: flipResult.reason }),
    });
  }

  const weakerExpectedByConfig = new Map(
    lock.weaker.map((entry) => [entry.config, entry.expected_invariant]),
  );
  const noLockExpected = weakerExpectedByConfig.get("spec/BackendSyncNoLock.cfg");
  const prePushExpected = weakerExpectedByConfig.get("spec/BackendSyncPrePushCache.cfg");
  if (noLockExpected === undefined || prePushExpected === undefined) {
    return yield* new SpecCheckError({
      detail: "spec-lock.json missing required weaker entries",
    });
  }

  const report = {
    safety: [
      {
        config: "spec/BackendSync.cfg",
        status: safetyResult.status,
        distinct_states: safetyResult.distinct_states,
        min_states: safetyMin,
        queue_empty: safetyResult.queue_empty,
        ...(safetyResult.reason === undefined ? {} : { reason: safetyResult.reason }),
      },
    ],
    liveness: [
      {
        config: "spec/BackendSyncLiveness.cfg",
        status: livenessResult.status,
        distinct_states: livenessResult.distinct_states,
        queue_empty: livenessResult.queue_empty,
        ...(livenessResult.reason === undefined ? {} : { reason: livenessResult.reason }),
      },
    ],
    weaker: [
      {
        config: "spec/BackendSyncNoLock.cfg",
        status: noLockResult.status,
        expected_invariant: noLockExpected,
        violated_invariant: noLockResult.violated_invariant,
        trace_len: noLockResult.trace_len ?? 0,
        ...(noLockResult.reason === undefined ? {} : { reason: noLockResult.reason }),
      },
      {
        config: "spec/BackendSyncPrePushCache.cfg",
        status: prePushResult.status,
        expected_invariant: prePushExpected,
        violated_invariant: prePushResult.violated_invariant,
        trace_len: prePushResult.trace_len ?? 0,
        ...(prePushResult.reason === undefined ? {} : { reason: prePushResult.reason }),
      },
    ],
    flips,
  };

  const reportPath = resolve(readReportPath());
  yield* Effect.tryPromise({
    try: () => writeFile(reportPath, `${JSON.stringify(report, null, 2)}\n`, "utf8"),
    catch: (failure) => new SpecCheckError({ detail: formatFailure(failure) }),
  });

  const lockFlipNames = new Set(lock.flips.map((entry) => entry.name));
  const reportFlipNames = new Set(report.flips.map((entry) => entry.name));
  const flipsAligned =
    lockFlipNames.size === reportFlipNames.size &&
    [...lockFlipNames].every((name) => reportFlipNames.has(name));

  const ok =
    flipsAligned &&
    report.safety.every(
      (entry) =>
        entry.status === "checked" &&
        entry.queue_empty &&
        entry.distinct_states >= entry.min_states,
    ) &&
    report.liveness.every(
      (entry) => entry.status === "checked" && entry.queue_empty && entry.distinct_states >= 1,
    ) &&
    report.weaker.every(
      (entry) =>
        entry.status === "counterexample" &&
        entry.violated_invariant === entry.expected_invariant &&
        entry.trace_len >= 1,
    ) &&
    report.flips.every(
      (entry) =>
        entry.status === "counterexample" &&
        entry.guard_occurrences === 1 &&
        entry.violated_invariant === entry.expected_invariant &&
        entry.trace_len >= 1,
    );

  if (!ok) {
    process.stderr.write(`error: spec check failed; inspect ${reportPath}\n`);
    process.exitCode = 1;
  } else {
    process.stdout.write(`spec-ok report=${reportPath}\n`);
  }
});

const program: Effect.Effect<void, SpecCheckError> = process.argv.includes("--worker")
  ? runWorker
  : runSuite;

NodeRuntime.runMain(program.pipe(Effect.provide(NodeServices.layer)));
