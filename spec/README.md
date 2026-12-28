# BackendSync specification

## Bounds and assumptions

- Bounds: 2 local processes (`p1`, `p2`), `MaxRev = 3`, `MaxCrashes = 1`, `MaxRetries = 1`, `MaxRemoteAdv = 1`. Results are checked at these bounds, not proved unbounded.
- Assumptions:
  1. `backend.lock` is created atomically with `O_CREAT | O_EXCL` (`wx`) and contains `{ pid, startedAt, host, nonce }`; release unlinks only when `nonce` still matches.
  2. Stale locks on the same host are reclaimed only after a live-PID probe reports `ESRCH` or `startedAt` exceeds the stale TTL, coordinated through an atomic reclaim lock so two contenders cannot unlink a fresh winner's lock.
  3. `local_fleet_path()` is updated via temp-file write, `fsync`, `chmod 0600`, and `rename` only after `git push` succeeds (fixing the pre-push vs post-push crash asymmetry between legacy `sync_backend` and `mutate_synced_backend`).
  4. Deadlock checking is disabled in `.cfg` because completed runs (`pc[p] = "done"`) legitimately stutter once all processes finish; termination and convergence are checked in `BackendSyncLiveness.cfg`.
  5. Note on `EventuallySettled`: a crash leaves `crashed[p] = TRUE`, so `SyncHealCache` runs from the surviving live process; with `Procs = 2` and `MaxCrashes = 1`, at least one live process always remains to reclaim a stale lock and converge `localCache` to `remoteRev`.

## Invariants

- `TypeOK`: all protocol variables stay within declared finite domains.
- `ExclusiveCheckout`: at most one local process may hold or mutate `backend_dir()` at a time (`~checkoutConflict`).
- `CacheNeverAheadOfRemote`: `local_fleet_path()` never contains an unpushed revision ahead of `origin` (`localCache <= remoteRev /\ ~cacheDiverged`).
- `NoLostAckedWrite`: every process that writes `local_fleet_path()` after pushing has a positive pushed revision durable on `origin`.
- `EventuallySettled`: under weak fairness, `lockOwner` returns to `"none"` and `localCache` converges to `remoteRev`.

## Weaker assumptions

- `spec/BackendSyncNoLock.cfg` (`UseLocalLock = FALSE`): violates `ExclusiveCheckout`. Harm: concurrent local `sc-remote` calls corrupt the git index, abort each other's rebase, or clobber uncommitted `fleet.json`. Backstop: `src/lock.mts` `withBackendLock`.
- `spec/BackendSyncPrePushCache.cfg` (`WriteCacheAfterPush = FALSE`): violates `CacheNeverAheadOfRemote`. Harm: a failed push or crash between local cache write and `git push` leaves `fleet.json` diverged ahead of `origin`. Backstop: `src/backend.mts` writes `localFleetPath` strictly after `git push` exits 0.

## Action map

| Spec action                                  | Source function                       | Boundary                                          |
| -------------------------------------------- | ------------------------------------- | ------------------------------------------------- |
| `AcquireLock`                                | `src/lock.mts:acquireLock`            | `fs.open(lockPath, "wx")`                         |
| `ReclaimStaleLock`                           | `src/lock.mts:reclaimIfStale`         | `reclaimLock` + PID/TTL probe + `unlink`          |
| `ReapStaleLock`                              | `src/lock.mts:reclaimIfStale`         | stale lock cleanup on subsequent invocation       |
| `Fetch`                                      | `src/backend.mts:runBackendMutation`  | `git fetch origin <branch>`                       |
| `Commit`                                     | `src/backend.mts:commitPendingFleet`  | `git add` + `git commit`                          |
| `PushOk` / `PushRaceRetry` / `PushRaceAbort` | `src/backend.mts:mutateSyncedBackend` | `git push` + XState retry actor                   |
| `WriteCacheAfterPushStep`                    | `src/backend.mts:persistLocalCache`   | temp write + `fsync` + `rename` after push exit 0 |
| `ReleaseLock`                                | `src/lock.mts:releaseLock`            | verify `nonce` + `unlink`                         |
| `SyncHealCache`                              | `src/backend.mts:syncBackend`         | pull + push + post-push local cache update        |

## Guard flips and twins

| Flip                       | Invariant                 | Twin test                     | Mutation check           |
| -------------------------- | ------------------------- | ----------------------------- | ------------------------ |
| `exclusive-checkout-guard` | `ExclusiveCheckout`       | `tests/backend-sync.test.mts` | `proof-pack.py mutation` |
| `cache-after-push-guard`   | `CacheNeverAheadOfRemote` | `tests/backend-sync.test.mts` | `proof-pack.py mutation` |
| `ack-requires-push-guard`  | `NoLostAckedWrite`        | `tests/backend-sync.test.mts` | `proof-pack.py mutation` |
