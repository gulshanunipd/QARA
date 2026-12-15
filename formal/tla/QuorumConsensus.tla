---------------------------- MODULE QuorumConsensus ----------------------------
(***************************************************************************)
(* PoRA-inspired quorum finalisation of attestation-state transitions      *)
(* (SRS 12.4, 13.1, 14.5).                                                 *)
(*                                                                         *)
(* A (possibly equivocating) proposer may submit several different         *)
(* proposals for the same (node, version) slot. Byzantine validators vote  *)
(* for anything. Honest validators accept at most one value per slot and   *)
(* only proposals extending their own replica (version continuity). A      *)
(* replica appends a value once it observes Quorum votes for it. Messages  *)
(* may be delayed indefinitely and delivered in any order (interleaving).  *)
(*                                                                         *)
(* Weaken: "none" | "noSlotLock" (honest validators may vote twice).        *)
(* HonestProposer: if TRUE, at most one proposal per slot (liveness model). *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Validators, Byz, Nodes, Values, MaxVersion, Quorum, Weaken, HonestProposer

None == "none"
Honest == Validators \ Byz
Versions == 1..MaxVersion
Proposals == [node: Nodes, ver: Versions, val: Values]

VARIABLES
  proposals,  \* proposals broadcast so far
  votes,      \* set of [v: Validators, p: Proposals]
  locked,     \* [Honest -> [Nodes \X Versions -> Values \cup {None}]]
  ledger      \* [Honest -> [Nodes -> [Versions -> Values \cup {None}]]]

vars == <<proposals, votes, locked, ledger>>

Height(v, n) == Cardinality({k \in Versions : ledger[v][n][k] # None})
Voters(p) == {w \in Validators : [v |-> w, p |-> p] \in votes}

TypeOK ==
  /\ proposals \subseteq Proposals
  /\ votes \subseteq [v: Validators, p: Proposals]
  /\ locked \in [Honest -> [Nodes \X Versions -> Values \cup {None}]]
  /\ ledger \in [Honest -> [Nodes -> [Versions -> Values \cup {None}]]]

Init ==
  /\ proposals = {}
  /\ votes = {}
  /\ locked = [v \in Honest |-> [s \in Nodes \X Versions |-> None]]
  /\ ledger = [v \in Honest |-> [n \in Nodes |-> [k \in Versions |-> None]]]

Propose(p) ==
  /\ p \notin proposals
  /\ HonestProposer => ~\E q \in proposals : q.node = p.node /\ q.ver = p.ver
  /\ proposals' = proposals \cup {p}
  /\ UNCHANGED <<votes, locked, ledger>>

HonestVote(v, p) ==
  /\ p \in proposals
  /\ [v |-> v, p |-> p] \notin votes
  /\ p.ver = Height(v, p.node) + 1                     \* version continuity
  /\ \/ locked[v][<<p.node, p.ver>>] = None
     \/ locked[v][<<p.node, p.ver>>] = p.val
     \/ Weaken = "noSlotLock"
  /\ votes' = votes \cup {[v |-> v, p |-> p]}
  /\ locked' = [locked EXCEPT ![v][<<p.node, p.ver>>] = p.val]
  /\ UNCHANGED <<proposals, ledger>>

ByzVote(v, p) ==
  /\ [v |-> v, p |-> p] \notin votes
  /\ votes' = votes \cup {[v |-> v, p |-> p]}
  /\ UNCHANGED <<proposals, locked, ledger>>

\* A replica appends after verifying a commit certificate with Quorum votes.
Commit(v, p) ==
  /\ Cardinality(Voters(p)) >= Quorum
  /\ p.ver = Height(v, p.node) + 1
  /\ ledger' = [ledger EXCEPT ![v][p.node][p.ver] = p.val]
  /\ UNCHANGED <<proposals, votes, locked>>

Next ==
  \/ \E p \in Proposals : Propose(p)
  \/ \E v \in Honest, p \in Proposals : HonestVote(v, p) \/ Commit(v, p)
  \/ \E v \in Byz, p \in Proposals : ByzVote(v, p)

Fairness == \A v \in Honest, p \in Proposals : WF_vars(HonestVote(v, p)) /\ WF_vars(Commit(v, p))
Spec == Init /\ [][Next]_vars
LiveSpec == Spec /\ Fairness /\ \A n \in Nodes, k \in Versions :
                     WF_vars(\E val \in Values : Propose([node |-> n, ver |-> k, val |-> val]))

-----------------------------------------------------------------------------
\* INV-5 Continuity: a committed version extends the immediately preceding one.
INV5_Continuity ==
  \A v \in Honest, n \in Nodes, k \in Versions :
     ledger[v][n][k] # None => (k = 1 \/ ledger[v][n][k - 1] # None)

\* INV-6 No conflicting finality across honest replicas.
INV6_NoConflict ==
  \A v1, v2 \in Honest, n \in Nodes, k \in Versions :
     (ledger[v1][n][k] # None /\ ledger[v2][n][k] # None) => ledger[v1][n][k] = ledger[v2][n][k]

\* Finality only with a quorum of distinct validator votes.
QuorumFinality ==
  \A v \in Honest, n \in Nodes, k \in Versions :
     ledger[v][n][k] # None =>
       Cardinality(Voters([node |-> n, ver |-> k, val |-> ledger[v][n][k]])) >= Quorum

\* Honest validators never vote for two values in one slot.
SingleVote ==
  Weaken = "noSlotLock" \/
  \A v \in Honest, p, q \in Proposals :
     ([v |-> v, p |-> p] \in votes /\ [v |-> v, p |-> q] \in votes /\ p.node = q.node /\ p.ver = q.ver)
       => p.val = q.val

Safety == INV5_Continuity /\ INV6_NoConflict /\ QuorumFinality /\ SingleVote

\* LIV-1 Conditional liveness: with an honest proposer, fair scheduling and
\* |Honest| >= Quorum, every honest replica eventually finalises every version.
LIV1_Finalisation == <>(\A v \in Honest, n \in Nodes : Height(v, n) = MaxVersion)
=============================================================================
