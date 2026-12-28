import { Effect } from "effect";
import { runCli } from "./cli.mts";
import { errorMessage, isErrnoCode } from "./paths.mts";

let brokenPipe = false;
let streamFailed = false;
let stderrFailed = false;

process.stdout.on("error", (err: unknown) => {
  if (isErrnoCode(err, "EPIPE")) {
    brokenPipe = true;
    process.exitCode = 141;
    return;
  }
  streamFailed = true;
  if (process.exitCode === undefined || process.exitCode === 0) {
    process.exitCode = 1;
  }
  if (!stderrFailed) {
    process.stderr.write(`error: ${errorMessage(err)}\n`);
  }
});

process.stderr.on("error", (err: unknown) => {
  if (isErrnoCode(err, "EPIPE")) {
    brokenPipe = true;
    process.exitCode = 141;
    return;
  }
  stderrFailed = true;
  streamFailed = true;
  if (process.exitCode === undefined || process.exitCode === 0) {
    process.exitCode = 1;
  }
});

const exitCode = await Effect.runPromise(runCli(process.argv.slice(2)));
process.exitCode = brokenPipe ? 141 : streamFailed && exitCode === 0 ? 1 : exitCode;
