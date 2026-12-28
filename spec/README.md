# BackendSync specification

## Bounds and assumptions

- Bounds: 2 local processes (`p1`, `p2`), explicit write identities (`"w1"`, `"w2"`, `"ext1"`, `"ext2"`), `MaxCrashes = 1`, `MaxRetries = 1`, `MaxRemoteAdv = 2` (so both `PushRaceRetry` and `PushRaceAbort` are reachable). Results are checked at these bounds, not proved unbounded.
- Assumptions:
  1. `backend.lock` is created atomically via unique temp file (`O_CREAT | O_EXCL`) + `fsync` + `chmod 0600` + `link` carrying `{ pid, startedAt, host, nonce }`; release unlinks only when `nonce` still matches.
  2. Live local PIDs are never reclaimed even after TTL expires; stale local locks (`ESRCH`), expired remote locks, old empty/corrupt lockfiles, and abandoned `.reclaim` files are recovered safely.
  3. `local_fleet_path()` is updated via temp-file write, `fsync`, `chmod 0600`, and `rename` only after `git push` exits 0 (fixing the pre-push vs post-push crash asymmetry between legacy `sync_backend` and `mutate_synced_backend`).
  4. Deadlock checking is disabled in `.cfg` because completed runs (`pc[p] = "done"`) legitimately stutter once all processes finish; termination and convergence are checked in `BackendSyncLiveness.cfg`.
  5. Note on `EventuallySettled`: there is no unlocked `SyncHealCache` shortcut; when `localCacheWrites # remoteWrites` or a crashed process holds `lockOwner`, a surviving live process re-enters via `RestartForSync`, acquires or reclaims the lock, runs `SyncPullCache` strictly inside the lock, and releases the lock.

## Invariants

- `TypeOK`: all protocol variables stay within declared finite domains.
- `ExclusiveCheckout`: at most one local process may hold or mutate `backend_dir()` at a time (`~checkoutConflict`).
- `CacheNeverAheadOfRemote`: `local_fleet_path()` never contains an unpushed write ahead of `origin` (`localCacheWrites \subseteq remoteWrites /\ ~cacheDiverged`).
- `NoLostAckedWrite`: every remote-acked write remains in `remoteWrites` and every locally acked write remains in `remoteWrites \cap localCacheWrites` (violated if `baseWrites` fast-forward checking or post-push cache persistence is removed).
- `EventuallySettled`: under weak fairness, `lockOwner` returns to `"none"` and `localCacheWrites` converges to `remoteWrites`.

## Weaker assumptions

- `spec/BackendSyncNoLock.cfg` (`UseLocalLock = FALSE`): violates `ExclusiveCheckout`. Harm: concurrent local `sc-remote` calls corrupt the git index, abort each other's rebase, or clobber uncommitted `fleet.json`. Backstop: `src/lock.mts` `withBackendLock`.
- `spec/BackendSyncPrePushCache.cfg` (`WriteCacheAfterPush = FALSE`): violates `CacheNeverAheadOfRemote`. Harm: a failed push or crash between local cache write and `git push` leaves `fleet.json` diverged ahead of `origin`. Backstop: `src/backend.mts` writes `localFleetPath` strictly after `git push` exits 0.

## Action map

| Spec action                                  | Source function                       | Boundary                                          |
| -------------------------------------------- | ------------------------------------- | ------------------------------------------------- |
| `AcquireLock`                                | `src/lock.mts:acquireLock`            | `open("wx")` + `fsync` + `link`                   |
| `ReclaimStaleLock`                           | `src/lock.mts:reclaimIfStale`         | `reclaim` + PID-first/TTL/grace probe + `unlink`  |
| `Fetch`                                      | `src/backend.mts:mutateSyncedBackend` | `git fetch origin <branch>`                       |
| `Commit`                                     | `src/backend.mts:commitPendingFleet`  | `git add` + `git commit`                          |
| `PushOk` / `PushRaceRetry` / `PushRaceAbort` | `src/backend.mts:mutateSyncedBackend` | `git push` (non-FF rejected) + XState retry actor |
| `WriteCacheAfterPushStep`                    | `src/backend.mts:persistLocalCache`   | temp write + `fsync` + `rename` after push exit 0 |
| `SyncPullCache` / `RestartForSync`           | `src/backend.mts:syncBackend`         | locked pull + push + post-push local cache update |
| `ReleaseLock`                                | `src/lock.mts:releaseLock`            | verify `nonce` + `unlink`                         |

## Guard flips and twins

| Flip                       | Invariant                 | Twin test                  | Mutation check           |
| -------------------------- | ------------------------- | -------------------------- | ------------------------ |
| `exclusive-checkout-guard` | `ExclusiveCheckout`       | `tests/sc-remote.test.mts` | `proof-pack.py mutation` |
| `cache-after-push-guard`   | `CacheNeverAheadOfRemote` | `tests/sc-remote.test.mts` | `proof-pack.py mutation` |
| `ack-requires-push-guard`  | `NoLostAckedWrite`        | `tests/sc-remote.test.mts` | `proof-pack.py mutation` |
