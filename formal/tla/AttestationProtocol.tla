------------------------- MODULE AttestationProtocol -------------------------
(***************************************************************************)
(* AI-SEMES challenge-response attestation (SRS 9.3, 13.1).                *)
(*                                                                         *)
(* Network: Dolev-Yao-style at the abstraction level of signed messages.   *)
(* The adversary sees, stores, replays, duplicates and reorders every      *)
(* evidence message, and forges evidence under its own (unregistered)     *)
(* key. It cannot forge signatures of an honest, uncompromised node key.   *)
(* The AI score of every evidence is chosen arbitrarily (adversarially).   *)
(*                                                                         *)
(* Weaken selects a deliberately broken verifier used as a sanity check    *)
(* that the invariants are not vacuous:                                    *)
(*   "none"          - the implemented protocol                             *)
(*   "noNonceCheck"  - verifier skips the single-use / expiry check        *)
(*   "aiOverride"    - a low AI score turns a hash mismatch into PASS      *)
(*   "noRevocation"  - verifier ignores key revocation                      *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Nodes, Nonces, Weaken

Status  == {"PASS", "FAIL"}
Signers == {"node", "adversary"}
States  == {"good", "tampered"}     \* measured software state
AIScore == {"low", "high"}

VARIABLES
  keyActive,   \* [Nodes -> BOOLEAN]       registry view of each node key
  chState,     \* [Nonces -> {"unused","pending","consumed","expired"}]
  chNode,      \* [Nonces -> Nodes]         node a challenge was issued to
  net,         \* set of evidence records ever sent (adversary knowledge)
  verdicts     \* set of accepted verdict records (verifier history)

vars == <<keyActive, chState, chNode, net, verdicts>>

Evidence == [node: Nodes, nonce: Nonces, signer: Signers, state: States, ai: AIScore]
Verdict  == [node: Nodes, nonce: Nonces, signer: Signers, state: States, ai: AIScore,
             status: Status, keyWasActive: BOOLEAN, chWas: {"unused","pending","consumed","expired"}]

TypeOK ==
  /\ keyActive \in [Nodes -> BOOLEAN]
  /\ chState \in [Nonces -> {"unused","pending","consumed","expired"}]
  /\ chNode \in [Nonces -> Nodes]
  /\ net \subseteq Evidence
  /\ verdicts \subseteq Verdict

Init ==
  /\ keyActive = [n \in Nodes |-> TRUE]
  /\ chState = [c \in Nonces |-> "unused"]
  /\ chNode \in [Nonces -> Nodes]
  /\ net = {}
  /\ verdicts = {}

\* Verifier issues a fresh CSPRNG nonce to a node.
Issue(c) ==
  /\ chState[c] = "unused"
  /\ chState' = [chState EXCEPT ![c] = "pending"]
  /\ UNCHANGED <<keyActive, chNode, net, verdicts>>

\* Challenge validity window elapses.
Expire(c) ==
  /\ chState[c] = "pending"
  /\ chState' = [chState EXCEPT ![c] = "expired"]
  /\ UNCHANGED <<keyActive, chNode, net, verdicts>>

\* Administrator revokes a node key.
Revoke(n) ==
  /\ keyActive[n]
  /\ keyActive' = [keyActive EXCEPT ![n] = FALSE]
  /\ UNCHANGED <<chState, chNode, net, verdicts>>

\* Honest agent answers a pending challenge addressed to it, signing whatever
\* state it measures (the node may have been tampered with).
Answer(c, s, a) ==
  /\ chState[c] = "pending"
  /\ ~\E e \in net : e.nonce = c                    \* one honest answer per challenge
  /\ net' = net \cup {[node |-> chNode[c], nonce |-> c, signer |-> "node", state |-> s, ai |-> a]}
  /\ UNCHANGED <<keyActive, chState, chNode, verdicts>>

\* Adversary-forged evidence (own key, any node / nonce / state / score).
\* The adversary can produce any of these at any time, so they are not
\* stored in net; Verify may draw one directly (keeps the state space finite
\* without weakening the attacker).
Forged == [node: Nodes, nonce: Nonces, signer: {"adversary"}, state: States, ai: AIScore]

\* Deterministic verdict: a function of the measured state only (no AI input).
Decide(e) ==
  IF Weaken = "aiOverride"
  THEN IF e.state = "good" \/ e.ai = "low" THEN "PASS" ELSE "FAIL"
  ELSE IF e.state = "good" THEN "PASS" ELSE "FAIL"

SigOK(e)   == e.signer = "node" /\ (keyActive[e.node] \/ Weaken = "noRevocation")
FreshOK(e) == chNode[e.nonce] = e.node /\ (chState[e.nonce] = "pending" \/ Weaken = "noNonceCheck")

\* Verifier processes any evidence message present on the network
\* (including replays and adversarial injections).
Verify(e) ==
  /\ e \in net \cup Forged
  /\ SigOK(e)
  /\ FreshOK(e)
  /\ chState' = [chState EXCEPT ![e.nonce] = "consumed"]
  /\ verdicts' = verdicts \cup
       {[node |-> e.node, nonce |-> e.nonce, signer |-> e.signer, state |-> e.state, ai |-> e.ai,
         status |-> Decide(e), keyWasActive |-> keyActive[e.node], chWas |-> chState[e.nonce]]}
  /\ UNCHANGED <<keyActive, chNode, net>>

Next ==
  \/ \E c \in Nonces : Issue(c) \/ Expire(c)
  \/ \E n \in Nodes : Revoke(n)
  \/ \E c \in Nonces, s \in States, a \in AIScore : Answer(c, s, a)
  \/ \E e \in net \cup Forged : Verify(e)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Safety properties (SRS 13.1)                                            *)

\* INV-1 Authentication: only evidence signed by a registered, active node key is accepted.
INV1_Authentication == \A d \in verdicts : d.signer = "node" /\ d.keyWasActive

\* INV-2 Freshness: an accepted challenge was pending (issued, unexpired, unused),
\* and each nonce is accepted at most once.
INV2_Freshness ==
  /\ \A d \in verdicts : d.chWas = "pending"
  /\ \A d1, d2 \in verdicts : d1.nonce = d2.nonce => d1 = d2

\* INV-3 Baseline: PASS requires the measured state to match the authorised baseline.
INV3_Baseline == \A d \in verdicts : d.status = "PASS" => d.state = "good"

\* INV-4 AI non-authority: the verdict is the same for every AI score.
INV4_AINonAuthority == \A d \in verdicts : d.status = (IF d.state = "good" THEN "PASS" ELSE "FAIL")

Safety == INV1_Authentication /\ INV2_Freshness /\ INV3_Baseline /\ INV4_AINonAuthority
=============================================================================
