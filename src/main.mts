import { Effect } from "effect";
import { runCli } from "./cli.mts";

const exitCode = await Effect.runPromise(runCli(process.argv.slice(2)));
process.exitCode = exitCode;
