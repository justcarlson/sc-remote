---- MODULE BackendSync ----
EXTENDS Integers

CONSTANTS
  MaxCrashes,
  MaxRetries,
  MaxRemoteAdv,
  UseLocalLock,
  WriteCacheAfterPush

Procs == {"p1", "p2"}
Writes == {"w1", "w2", "ext1", "ext2"}
Pcs == {"idle", "locked", "fetched", "committed", "pushed", "cached", "aborted", "done"}

WriteOf(p) == IF p = "p1" THEN "w1" ELSE "w2"
NextExt(n) == IF n = 0 THEN "ext1" ELSE "ext2"

VARIABLES
  lockOwner,
  checkoutOwner,
  checkoutConflict,
  remoteWrites,
  remoteAdv,
  localCacheWrites,
  cacheDiverged,
  pc,
  baseWrites,
  pendingWrites,
  remoteAcked,
  localAcked,
  retries,
  crashes,
  crashed

vars == <<
  lockOwner,
  checkoutOwner,
  checkoutConflict,
  remoteWrites,
  remoteAdv,
  localCacheWrites,
  cacheDiverged,
  pc,
  baseWrites,
  pendingWrites,
  remoteAcked,
  localAcked,
  retries,
  crashes,
  crashed
>>

TypeOK ==
  /\ lockOwner \in Procs \cup {"none"}
  /\ checkoutOwner \in Procs \cup {"none"}
  /\ checkoutConflict \in BOOLEAN
  /\ remoteWrites \subseteq Writes
  /\ remoteAdv \in 0..MaxRemoteAdv
  /\ localCacheWrites \subseteq Writes
  /\ cacheDiverged \in BOOLEAN
  /\ pc \in [Procs -> Pcs]
  /\ baseWrites \in [Procs -> SUBSET Writes]
  /\ pendingWrites \in [Procs -> SUBSET Writes]
  /\ remoteAcked \subseteq Writes
  /\ localAcked \subseteq Writes
  /\ retries \in [Procs -> 0..MaxRetries]
  /\ crashes \in 0..MaxCrashes
  /\ crashed \in [Procs -> BOOLEAN]

ExclusiveCheckout == ~checkoutConflict

CacheNeverAheadOfRemote == localCacheWrites \subseteq remoteWrites /\ ~cacheDiverged

NoLostAckedWrite ==
  /\ remoteAcked \subseteq remoteWrites
  /\ localAcked \subseteq (remoteWrites \cap localCacheWrites)

Init ==
  /\ lockOwner = "none"
  /\ checkoutOwner = "none"
  /\ checkoutConflict = FALSE
  /\ remoteWrites = {}
  /\ remoteAdv = 0
  /\ localCacheWrites = {}
  /\ cacheDiverged = FALSE
  /\ pc = [p \in Procs |-> "idle"]
  /\ baseWrites = [p \in Procs |-> {}]
  /\ pendingWrites = [p \in Procs |-> {}]
  /\ remoteAcked = {}
  /\ localAcked = {}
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
  /\ UNCHANGED <<remoteWrites, remoteAdv, localCacheWrites, cacheDiverged, baseWrites, pendingWrites, remoteAcked, localAcked, retries, crashes, crashed>>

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
  /\ UNCHANGED <<remoteWrites, remoteAdv, localCacheWrites, cacheDiverged, baseWrites, pendingWrites, remoteAcked, localAcked, retries, crashes, crashed>>

Fetch(p) ==
  /\ pc[p] = "locked"
  /\ WriteOf(p) \notin remoteWrites
  /\ baseWrites' = [baseWrites EXCEPT ![p] = remoteWrites]
  /\ pendingWrites' = [pendingWrites EXCEPT ![p] = remoteWrites \cup {WriteOf(p)}]
  /\ pc' = [pc EXCEPT ![p] = "fetched"]
  /\ UNCHANGED <<lockOwner, checkoutOwner, checkoutConflict, remoteWrites, remoteAdv, localCacheWrites, cacheDiverged, remoteAcked, localAcked, retries, crashes, crashed>>

Commit(p) ==
  /\ pc[p] = "fetched"
  /\ pc' = [pc EXCEPT ![p] = "committed"]
  /\ UNCHANGED <<lockOwner, checkoutOwner, checkoutConflict, remoteWrites, remoteAdv, localCacheWrites, cacheDiverged, baseWrites, pendingWrites, remoteAcked, localAcked, retries, crashes, crashed>>

PrePushCacheWrite(p) ==
  /\ pc[p] = "committed"
  /\ ~WriteCacheAfterPush \* FLIP: cache-after-push-guard
  /\ localCacheWrites' = localCacheWrites \cup pendingWrites[p]
  /\ cacheDiverged' = (cacheDiverged \/ ~(pendingWrites[p] \subseteq remoteWrites))
  /\ UNCHANGED <<lockOwner, checkoutOwner, checkoutConflict, remoteWrites, remoteAdv, pc, baseWrites, pendingWrites, remoteAcked, localAcked, retries, crashes, crashed>>

PushOk(p) ==
  /\ pc[p] = "committed"
  /\ baseWrites[p] = remoteWrites \* FLIP: ack-requires-push-guard
  /\ remoteWrites' = pendingWrites[p]
  /\ remoteAcked' = remoteAcked \cup {WriteOf(p)}
  /\ pc' = [pc EXCEPT ![p] = "pushed"]
  /\ UNCHANGED <<lockOwner, checkoutOwner, checkoutConflict, remoteAdv, localCacheWrites, cacheDiverged, baseWrites, pendingWrites, localAcked, retries, crashes, crashed>>

PushRaceRetry(p) ==
  /\ pc[p] = "committed"
  /\ baseWrites[p] # remoteWrites
  /\ retries[p] < MaxRetries
  /\ retries' = [retries EXCEPT ![p] = @ + 1]
  /\ pc' = [pc EXCEPT ![p] = "locked"]
  /\ UNCHANGED <<lockOwner, checkoutOwner, checkoutConflict, remoteWrites, remoteAdv, localCacheWrites, cacheDiverged, baseWrites, pendingWrites, remoteAcked, localAcked, crashes, crashed>>

PushRaceAbort(p) ==
  /\ pc[p] = "committed"
  /\ baseWrites[p] # remoteWrites
  /\ retries[p] = MaxRetries
  /\ pc' = [pc EXCEPT ![p] = "aborted"]
  /\ UNCHANGED <<lockOwner, checkoutOwner, checkoutConflict, remoteWrites, remoteAdv, localCacheWrites, cacheDiverged, baseWrites, pendingWrites, remoteAcked, localAcked, retries, crashes, crashed>>

WriteCacheAfterPushStep(p) ==
  /\ pc[p] = "pushed"
  /\ localCacheWrites' = localCacheWrites \cup pendingWrites[p]
  /\ localAcked' = localAcked \cup {WriteOf(p)}
  /\ pc' = [pc EXCEPT ![p] = "cached"]
  /\ UNCHANGED <<lockOwner, checkoutOwner, checkoutConflict, remoteWrites, remoteAdv, cacheDiverged, baseWrites, pendingWrites, remoteAcked, retries, crashes, crashed>>

SyncPullCache(p) ==
  /\ pc[p] = "locked"
  /\ (WriteOf(p) \in remoteWrites \/ localCacheWrites # remoteWrites)
  /\ localCacheWrites' = remoteWrites
  /\ pc' = [pc EXCEPT ![p] = "cached"]
  /\ UNCHANGED <<lockOwner, checkoutOwner, checkoutConflict, remoteWrites, remoteAdv, cacheDiverged, baseWrites, pendingWrites, remoteAcked, localAcked, retries, crashes, crashed>>

ReleaseLock(p) ==
  /\ pc[p] \in {"cached", "aborted"}
  /\ lockOwner' = IF lockOwner = p THEN "none" ELSE lockOwner
  /\ checkoutOwner' = IF checkoutOwner = p THEN "none" ELSE checkoutOwner
  /\ pc' = [pc EXCEPT ![p] = "done"]
  /\ UNCHANGED <<checkoutConflict, remoteWrites, remoteAdv, localCacheWrites, cacheDiverged, baseWrites, pendingWrites, remoteAcked, localAcked, retries, crashes, crashed>>

RestartForSync(p) ==
  /\ pc[p] = "done"
  /\ ~crashed[p]
  /\ (localCacheWrites # remoteWrites \/ (lockOwner # "none" /\ crashed[lockOwner]))
  /\ pc' = [pc EXCEPT ![p] = "idle"]
  /\ UNCHANGED <<lockOwner, checkoutOwner, checkoutConflict, remoteWrites, remoteAdv, localCacheWrites, cacheDiverged, baseWrites, pendingWrites, remoteAcked, localAcked, retries, crashes, crashed>>

RemoteAdvance ==
  /\ remoteAdv < MaxRemoteAdv
  /\ remoteWrites' = remoteWrites \cup {NextExt(remoteAdv)}
  /\ remoteAcked' = remoteAcked \cup {NextExt(remoteAdv)}
  /\ remoteAdv' = remoteAdv + 1
  /\ UNCHANGED <<lockOwner, checkoutOwner, checkoutConflict, localCacheWrites, cacheDiverged, pc, baseWrites, pendingWrites, localAcked, retries, crashes, crashed>>

Crash(p) ==
  /\ crashes < MaxCrashes
  /\ pc[p] \in {"locked", "fetched", "committed", "pushed", "cached"}
  /\ crashes' = crashes + 1
  /\ crashed' = [crashed EXCEPT ![p] = TRUE]
  /\ pc' = [pc EXCEPT ![p] = "idle"]
  /\ checkoutOwner' = IF checkoutOwner = p THEN "none" ELSE checkoutOwner
  /\ UNCHANGED <<lockOwner, checkoutConflict, remoteWrites, remoteAdv, localCacheWrites, cacheDiverged, baseWrites, pendingWrites, remoteAcked, localAcked, retries>>

Next ==
  \/ RemoteAdvance
  \/ \E p \in Procs :
       \/ AcquireLock(p)
       \/ ReclaimStaleLock(p)
       \/ Fetch(p)
       \/ Commit(p)
       \/ PrePushCacheWrite(p)
       \/ PushOk(p)
       \/ PushRaceRetry(p)
       \/ PushRaceAbort(p)
       \/ WriteCacheAfterPushStep(p)
       \/ SyncPullCache(p)
       \/ ReleaseLock(p)
       \/ RestartForSync(p)
       \/ Crash(p)

Spec == Init /\ [][Next]_vars

Fairness ==
  \A p \in Procs :
    /\ WF_vars(AcquireLock(p))
    /\ WF_vars(ReclaimStaleLock(p))
    /\ WF_vars(Fetch(p))
    /\ WF_vars(Commit(p))
    /\ WF_vars(PushOk(p))
    /\ WF_vars(PushRaceRetry(p))
    /\ WF_vars(PushRaceAbort(p))
    /\ WF_vars(WriteCacheAfterPushStep(p))
    /\ WF_vars(SyncPullCache(p))
    /\ WF_vars(ReleaseLock(p))
    /\ WF_vars(RestartForSync(p))

LiveSpec == Spec /\ Fairness

EventuallySettled == <>[](lockOwner = "none" /\ localCacheWrites = remoteWrites)
====
