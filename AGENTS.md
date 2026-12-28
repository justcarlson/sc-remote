# Learning more about Effect

This repository uses the Effect Typescript library.

Before writing any Effect code, first read `node_modules/effect/AGENTS.md`
**completely**, and follow the links in the file when required.

If you need to learn more about particular Effect apis and concepts that the
guide doesn't cover, search through the source code in `node_modules/effect/src`.

## Code Review Rules

- Backend Git checkout, fetch, rebase, commit, and push operations must hold `withBackendLock` (`O_CREAT | O_EXCL` with nonce-checked release and stale-PID/TTL recovery).
- Local cache (`localFleetPath()`) writes must occur strictly after `git push` exits `0`.
- Reject secret-like field names and private-key payloads before persisting fleet state.
- Keep `dist/sc-remote.mjs` single-file, mode `0755`, with one `#!/usr/bin/env node` shebang, passing offline execution from `cwd=/` with empty `HOME`.
- Keep `spec/BackendSync.tla`, `spec/*.cfg`, and `spec-lock.json` aligned; never drop invariants or lower `min_states`.
