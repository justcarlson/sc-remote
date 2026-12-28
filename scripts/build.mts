import { existsSync } from "node:fs";
import { chmod, readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { rolldown } from "rolldown";

const entry = resolve("src/main.mts");
const outFile = resolve("dist/sc-remote.mjs");
const checkOnly = process.argv.includes("--check");

const bundle = await rolldown({
  input: entry,
  platform: "node",
});

const output = await bundle.generate({
  format: "esm",
  codeSplitting: false,
  minify: true,
});

const firstChunk = output.output[0];
if (firstChunk === undefined || firstChunk.type !== "chunk") {
  process.stderr.write("error: rolldown did not emit an entry chunk\n");
  process.exit(1);
}

const body = firstChunk.code.replace(/^(#!.*\n)+/, "");
const content = `#!/usr/bin/env node\n${body}`;

if (checkOnly) {
  const existing = existsSync(outFile) ? await readFile(outFile, "utf8") : "";
  if (existing !== content) {
    process.stderr.write("error: dist/sc-remote.mjs is stale; run pnpm run build\n");
    process.exit(1);
  }
} else {
  await bundle.write({
    file: outFile,
    format: "esm",
    codeSplitting: false,
    minify: true,
  });
  const written = await readFile(outFile, "utf8");
  const normalized = `#!/usr/bin/env node\n${written.replace(/^(#!.*\n)+/, "")}`;
  await writeFile(outFile, normalized, "utf8");
  await chmod(outFile, 0o755);
}

await bundle.close();
