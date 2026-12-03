# E350-G — Final report: Bounded, Auditable Revocation Lifts

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

**Preregistered verdict: LIFT_GOVERNANCE_BOUNDED.** E346-L proved a two-person, time-boxed, epoch-bound recovery. E350-G makes recovery **bounded and auditable**: at most **one lift per revocation epoch**, a **signed reason and ticket** in the v2 statement, and an **append-only hash-chained ledger** for every lift. A recovery primitive without a budget is a bypass; this closes that.

| quantity | result |
|---|---|
| cells (2 salts x 2 grammars x 2 worlds) | **8** |
| RESUME lifts / accepted / parity | **8/8 · 8/8 · 8/8** |
| second lift same epoch refused | **8/8** `LIFT_BUDGET_EXHAUSTED` |
| replay of the first statement refused | **8/8** |
| new epoch: lift / probe allowed | **8/8 · 8/8** |
| no reason refused / denied | **8/8 · 8/8** |
| no ticket refused / denied | **8/8 · 8/8** |
| PARITY | **8/8** (923 reads) |
| lift ledger entries / chain | **16 · True** |
| every successful lift appears once | **True** (16 lifts) |
| lift signatures re-verified | **16 / 16** (standalone verifier) |
| lift budget / window cap | **1 per epoch / 300 s** |
| model calls / API spend | **0 / $0.00** |

## Hypotheses

| hypothesis | verdict |
|---|---|
| H1_resume_once | **SUPPORTED** |
| H2_one_lift_per_epoch | **SUPPORTED** |
| H3_new_epoch_resets_budget | **SUPPORTED** |
| H4_reason_required | **SUPPORTED** |
| H5_ticket_required | **SUPPORTED** |
| H6_replay_refused | **SUPPORTED** |
| H7_audit_chain | **SUPPORTED** |
| H8_parity | **SUPPORTED** |
| H9_external_review | **BLOCKED** |

## What the run shows

1. **One lift per kill.** The first v2 lift resumed the paused worker with exact parity (**8/8**). A **second** lift in the same epoch was refused `LIFT_BUDGET_EXHAUSTED` in **8/8**, and replaying the first statement was refused in **8/8**.
2. **A new revocation starts a fresh budget.** After a second revocation, one new lift succeeded (**8/8**) and the principal was usable again (**8/8**). Recovery can repeat only by re-revoking, which creates a new, separately audited epoch.
3. **Reason and ticket are mandatory.** A v2 lift with no reason was refused `REASON_REQUIRED` (**8/8**) and the principal stayed denied; no ticket was refused `TICKET_REQUIRED` (**8/8**).
4. **Every lift is auditable.** The ledger has **16** entries, its hash chain verifies (**True**), every successful lift appears exactly once (**True**), and the standalone verifier re-verifies all **16** Ed25519 signatures and the reason/ticket on each statement.

## The recovery contract

The v2 statement is `{schema, principal, revocation_epoch, not_after, approvers, nonce, reason, ticket}`, signed by two distinct external Ed25519 approvers. `lift_principal` refuses: no shared store, not revoked, epoch mismatch, a second lift in the epoch (`CAIN_JIT_LIFTS_PER_EPOCH=1`), missing reason/ticket, self/unknown approver, fewer than two approvers, a bad signature, an expired window, or a window above 300 s. Every accepted lift is appended to the hash-chained ledger with the reason, ticket and approvers.

## Replication

The second salt repeats the direction: RESUME **4/4** parity, second refused **4/4**, replay refused **4/4**, new epoch **4/4**, no reason **4/4**, no ticket **4/4**. Replication verdict: **NOT_SUPPORTED**.

## What this does not show

- Constructed exact-length DNF worlds; the E306 learner/certificate and E334 builder are pinned by SHA-256.
- Two OS processes on one host share SQLite; not multi-host or a network boundary.
- Approver keys are study-generated Ed25519 keys; real identity, hardware tokens and KMS are not solved.
- The lift budget is policy (1 per epoch by default) and the window is capped at 300 s; neither is a proof of the right policy.
- The reason and ticket are recorded, not validated against an external ticketing system.
- The ledger chain detects edits in the study verifier; SQLite itself is not tamper-proof.
- One host; 0 model calls; external reviewer NOT OBTAINED; no third-party audit.

## Evidence

The bundle carries the preregistration and freeze, both revealed salts, the shared-key and approver commitments, all 8 cells, all 16 lift statements and signatures with the public keys, the global ledger, the chains, the manifest and the standalone verifier. The verifier recomputes the summary and verdict, rebuilds the ledger chain and re-verifies every signature; it imports no CAIN code.

AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL
