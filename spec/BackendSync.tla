---- MODULE BackendSync ----
EXTENDS Integers

CONSTANTS
  MaxCrashes,
  MaxRetries,
  MaxRemoteAdv,
  UseLocalLock,
  WriteCacheAfterPush

Procs == {"p1", "p2"}
Pcs == {"idle", "locked", "fetched", "committed", "pushed", "cached", "aborted", "done"}
MaxRev == 3

VARIABLES
  lockOwner,
  checkoutOwner,
  checkoutConflict,
  remoteRev,
  remoteAdv,
  localCache,
  cacheDiverged,
  pc,
  baseRev,
  pendingRev,
  pushedRev,
  retries,
  crashes,
  crashed

vars == <<
  lockOwner,
  checkoutOwner,
  checkoutConflict,
  remoteRev,
  remoteAdv,
  localCache,
  cacheDiverged,
  pc,
  baseRev,
  pendingRev,
  pushedRev,
  retries,
  crashes,
  crashed
>>

TypeOK ==
  /\ lockOwner \in Procs \cup {"none"}
  /\ checkoutOwner \in Procs \cup {"none"}
  /\ checkoutConflict \in BOOLEAN
  /\ remoteRev \in 0..MaxRev
  /\ remoteAdv \in 0..MaxRemoteAdv
  /\ localCache \in 0..MaxRev
  /\ cacheDiverged \in BOOLEAN
  /\ pc \in [Procs -> Pcs]
  /\ baseRev \in [Procs -> 0..MaxRev]
  /\ pendingRev \in [Procs -> 0..MaxRev]
  /\ pushedRev \in [Procs -> 0..MaxRev]
  /\ retries \in [Procs -> 0..MaxRetries]
  /\ crashes \in 0..MaxCrashes
  /\ crashed \in [Procs -> BOOLEAN]

ExclusiveCheckout == ~checkoutConflict

CacheNeverAheadOfRemote == localCache <= remoteRev /\ ~cacheDiverged

NoLostAckedWrite ==
  \A p \in Procs :
    pc[p] = "cached" => (pushedRev[p] > 0 /\ pushedRev[p] <= remoteRev)

Init ==
  /\ lockOwner = "none"
  /\ checkoutOwner = "none"
  /\ checkoutConflict = FALSE
  /\ remoteRev = 0
  /\ remoteAdv = 0
  /\ localCache = 0
  /\ cacheDiverged = FALSE
  /\ pc = [p \in Procs |-> "idle"]
  /\ baseRev = [p \in Procs |-> 0]
  /\ pendingRev = [p \in Procs |-> 0]
  /\ pushedRev = [p \in Procs |-> 0]
  /\ retries = [p \in Procs |-> 0]
  /\ crashes = 0
  /\ crashed = [p \in Procs |-> FALSE]

AcquireLock(p) ==
  /\ pc[p] = "idle"
  /\ ~crashed[p]
  /\ (IF UseLocalLock THEN lockOwner = "none" ELSE TRUE) \* FLIP: exclusive-checkout-guard
  /\ lockOwner' = p
  /\ checkoutConflict' = (checkoutConflict \/ (checkoutOwner # "none" /\ checkoutOwner # p))
  /\ checkoutOwner' = p
  /\ pc' = [pc EXCEPT ![p] = "locked"]
  /\ UNCHANGED <<remoteRev, remoteAdv, localCache, cacheDiverged, baseRev, pendingRev, pushedRev, retries, crashes, crashed>>

ReclaimStaleLock(p) ==
  /\ pc[p] = "idle"
  /\ ~crashed[p]
  /\ lockOwner # "none"
  /\ lockOwner # p
  /\ crashed[lockOwner]
  /\ lockOwner' = p
  /\ checkoutConflict' = (checkoutConflict \/ (checkoutOwner # "none" /\ checkoutOwner # p))
  /\ checkoutOwner' = p
  /\ pc' = [pc EXCEPT ![p] = "locked"]
  /\ UNCHANGED <<remoteRev, remoteAdv, localCache, cacheDiverged, baseRev, pendingRev, pushedRev, retries, crashes, crashed>>

ReapStaleLock(p) ==
  /\ pc[p] = "done"
  /\ ~crashed[p]
  /\ lockOwner # "none"
  /\ crashed[lockOwner]
  /\ lockOwner' = "none"
  /\ checkoutOwner' = "none"
  /\ UNCHANGED <<checkoutConflict, remoteRev, remoteAdv, localCache, cacheDiverged, pc, baseRev, pendingRev, pushedRev, retries, crashes, crashed>>

Fetch(p) ==
  /\ pc[p] = "locked"
  /\ remoteRev < MaxRev
  /\ baseRev' = [baseRev EXCEPT ![p] = remoteRev]
  /\ pendingRev' = [pendingRev EXCEPT ![p] = remoteRev + 1]
  /\ pc' = [pc EXCEPT ![p] = "fetched"]
  /\ UNCHANGED <<lockOwner, checkoutOwner, checkoutConflict, remoteRev, remoteAdv, localCache, cacheDiverged, pushedRev, retries, crashes, crashed>>

Commit(p) ==
  /\ pc[p] = "fetched"
  /\ pc' = [pc EXCEPT ![p] = "committed"]
  /\ UNCHANGED <<lockOwner, checkoutOwner, checkoutConflict, remoteRev, remoteAdv, localCache, cacheDiverged, baseRev, pendingRev, pushedRev, retries, crashes, crashed>>

PrePushCacheWrite(p) ==
  /\ pc[p] = "committed"
  /\ ~WriteCacheAfterPush \* FLIP: cache-after-push-guard
  /\ localCache' = pendingRev[p]
  /\ cacheDiverged' = (cacheDiverged \/ pendingRev[p] > remoteRev)
  /\ UNCHANGED <<lockOwner, checkoutOwner, checkoutConflict, remoteRev, remoteAdv, pc, baseRev, pendingRev, pushedRev, retries, crashes, crashed>>

PushOk(p) ==
  /\ pc[p] = "committed"
  /\ baseRev[p] = remoteRev
  /\ pendingRev[p] <= MaxRev
  /\ remoteRev' = pendingRev[p]
  /\ pushedRev' = [pushedRev EXCEPT ![p] = pendingRev[p]] \* FLIP: ack-requires-push-guard
  /\ pc' = [pc EXCEPT ![p] = "pushed"]
  /\ UNCHANGED <<lockOwner, checkoutOwner, checkoutConflict, remoteAdv, localCache, cacheDiverged, baseRev, pendingRev, retries, crashes, crashed>>

PushRaceRetry(p) ==
  /\ pc[p] = "committed"
  /\ baseRev[p] # remoteRev
  /\ retries[p] < MaxRetries
  /\ retries' = [retries EXCEPT ![p] = @ + 1]
  /\ pc' = [pc EXCEPT ![p] = "locked"]
  /\ UNCHANGED <<lockOwner, checkoutOwner, checkoutConflict, remoteRev, remoteAdv, localCache, cacheDiverged, baseRev, pendingRev, pushedRev, crashes, crashed>>

PushRaceAbort(p) ==
  /\ pc[p] = "committed"
  /\ baseRev[p] # remoteRev
  /\ retries[p] = MaxRetries
  /\ pc' = [pc EXCEPT ![p] = "aborted"]
  /\ UNCHANGED <<lockOwner, checkoutOwner, checkoutConflict, remoteRev, remoteAdv, localCache, cacheDiverged, baseRev, pendingRev, pushedRev, retries, crashes, crashed>>

WriteCacheAfterPushStep(p) ==
  /\ pc[p] = "pushed"
  /\ localCache' = IF pushedRev[p] > localCache THEN pushedRev[p] ELSE localCache
  /\ pc' = [pc EXCEPT ![p] = "cached"]
  /\ UNCHANGED <<lockOwner, checkoutOwner, checkoutConflict, remoteRev, remoteAdv, cacheDiverged, baseRev, pendingRev, pushedRev, retries, crashes, crashed>>

ReleaseLock(p) ==
  /\ pc[p] \in {"cached", "aborted"}
  /\ lockOwner' = IF lockOwner = p THEN "none" ELSE lockOwner
  /\ checkoutOwner' = IF checkoutOwner = p THEN "none" ELSE checkoutOwner
  /\ pc' = [pc EXCEPT ![p] = "done"]
  /\ UNCHANGED <<checkoutConflict, remoteRev, remoteAdv, localCache, cacheDiverged, baseRev, pendingRev, pushedRev, retries, crashes, crashed>>

SyncHealCache(p) ==
  /\ lockOwner = "none"
  /\ localCache < remoteRev
  /\ ~crashed[p]
  /\ pc[p] \in {"idle", "done"}
  /\ localCache' = remoteRev
  /\ UNCHANGED <<lockOwner, checkoutOwner, checkoutConflict, remoteRev, remoteAdv, cacheDiverged, pc, baseRev, pendingRev, pushedRev, retries, crashes, crashed>>

RemoteAdvance ==
  /\ remoteAdv < MaxRemoteAdv
  /\ remoteRev < MaxRev
  /\ remoteRev' = remoteRev + 1
  /\ remoteAdv' = remoteAdv + 1
  /\ UNCHANGED <<lockOwner, checkoutOwner, checkoutConflict, localCache, cacheDiverged, pc, baseRev, pendingRev, pushedRev, retries, crashes, crashed>>

Crash(p) ==
  /\ crashes < MaxCrashes
  /\ pc[p] \in {"locked", "fetched", "committed", "pushed", "cached"}
  /\ crashes' = crashes + 1
  /\ crashed' = [crashed EXCEPT ![p] = TRUE]
  /\ pc' = [pc EXCEPT ![p] = "idle"]
  /\ checkoutOwner' = IF checkoutOwner = p THEN "none" ELSE checkoutOwner
  /\ UNCHANGED <<lockOwner, checkoutConflict, remoteRev, remoteAdv, localCache, cacheDiverged, baseRev, pendingRev, pushedRev, retries>>

FinishStuckAtMaxRev(p) ==
  /\ pc[p] = "locked"
  /\ remoteRev = MaxRev
  /\ pc' = [pc EXCEPT ![p] = "aborted"]
  /\ UNCHANGED <<lockOwner, checkoutOwner, checkoutConflict, remoteRev, remoteAdv, localCache, cacheDiverged, baseRev, pendingRev, pushedRev, retries, crashes, crashed>>

Next ==
  \/ RemoteAdvance
  \/ \E p \in Procs :
       \/ AcquireLock(p)
       \/ ReclaimStaleLock(p)
       \/ ReapStaleLock(p)
       \/ Fetch(p)
       \/ Commit(p)
       \/ PrePushCacheWrite(p)
       \/ PushOk(p)
       \/ PushRaceRetry(p)
       \/ PushRaceAbort(p)
       \/ WriteCacheAfterPushStep(p)
       \/ ReleaseLock(p)
       \/ SyncHealCache(p)
       \/ Crash(p)
       \/ FinishStuckAtMaxRev(p)

Spec == Init /\ [][Next]_vars

Fairness ==
  \A p \in Procs :
    /\ WF_vars(ReclaimStaleLock(p))
    /\ WF_vars(ReapStaleLock(p))
    /\ WF_vars(Fetch(p))
    /\ WF_vars(Commit(p))
    /\ WF_vars(PushOk(p))
    /\ WF_vars(PushRaceRetry(p))
    /\ WF_vars(PushRaceAbort(p))
    /\ WF_vars(WriteCacheAfterPushStep(p))
    /\ WF_vars(ReleaseLock(p))
    /\ WF_vars(SyncHealCache(p))
    /\ WF_vars(FinishStuckAtMaxRev(p))

LiveSpec == Spec /\ Fairness

EventuallySettled == <>[](lockOwner = "none" /\ localCache = remoteRev)
====
