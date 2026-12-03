# E346-L — Final report: Signed, Time-Boxed Revocation Lifts

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

**Preregistered verdict: SIGNED_TIMEBOXED_LIFT.** E345-R made revocation immediate but permanent. E346-L adds the governed recovery primitive: **two distinct external Ed25519 approvers** may lift a live revocation, bound to the exact epoch, for at most **300 s**. The lift expires automatically, a new revocation invalidates every older lift, and every malformed approval fails closed. The revocation record is never erased.

| quantity | result |
|---|---|
| cells (2 salts x 2 grammars x 2 worlds) | **8** |
| RESUME lifts / accepted / parity | **8/8 · 8/8 · 8/8** |
| PARITY exact | **8/8** (944 reads) |
| ONE approval refused / denied | **8/8 · 8/8** |
| WRONG signer refused / denied | **8/8 · 8/8** |
| SELF approval refused / denied | **8/8 · 8/8** |
| OVER window refused / denied | **8/8 · 8/8** |
| EXPIRY lifted / valid / re-lapsed | **8/8 · 8/8 · 8/8** |
| NEW EPOCH lifted / replay refused / denied | **8/8 · 8/8 · 8/8** |
| successful lifts / signatures re-verified | **24 / 24** (standalone verifier) |
| lift window cap | **300 s** (a lift above it is refused) |
| model calls / API spend | **0 / $0.00** |

## Hypotheses

| hypothesis | verdict |
|---|---|
| H1_signed_lift_resumes | **SUPPORTED** |
| H2_parity | **SUPPORTED** |
| H3_one_approval_refused | **SUPPORTED** |
| H4_wrong_signer_refused | **SUPPORTED** |
| H5_expiry_relapses | **SUPPORTED** |
| H6_new_epoch_invalidates | **SUPPORTED** |
| H7_self_and_over_window_refused | **SUPPORTED** |
| H8_external_review | **BLOCKED** |

## What the run shows

1. **A signed lift resumes a live kill.** Two approvers lifted the revocation and the paused worker completed with exact parity in **8/8** cells; the non-revoked pipeline matched the in-process run in **8/8**.
2. **One person cannot undo a kill.** One approval was refused `NEED_TWO_DISTINCT_APPROVERS` in **8/8** and the principal stayed denied in **8/8**. A bad signature was refused in **8/8**; self-approval in **8/8**.
3. **The window is bounded.** An over-300 s window was refused in **8/8**. A 5 s lift was valid before (**8/8**) and the principal was revoked again after (**8/8**).
4. **A lift is bound to its epoch.** After a new revocation the old lift was refused `EPOCH_MISMATCH` in **8/8** and the principal stayed denied in **8/8**.
5. **Every signature is independently checkable.** The bundle ships the 24 successful lift statements and signatures with the approver public keys; the standalone verifier re-verifies Ed25519 on all 24.

## The recovery contract

`lift_principal(statement, signatures)` refuses on: no shared store, not revoked, an epoch mismatch, a missing/unknown/self approver, fewer than two distinct approvers, a bad signature, an expired window, a window above `CAIN_JIT_LIFT_MAX_SECONDS` (300 s). A lift is stored with the exact epoch and `not_after`; `is_revoked` consults it on every call when `CAIN_JIT_REVOCATION_ENFORCE=1`. The private approver keys stay private; the public keys and signatures are published.

## Replication

The second salt repeats the direction: RESUME **4/4** lifted, **4/4** parity; ONE refused **4/4**; EXPIRY re-lapsed **4/4**; NEW_EPOCH replay refused **4/4**. Replication verdict: **NOT_SUPPORTED**.

## What this does not show

- Constructed exact-length DNF worlds; the E306 learner/certificate and E334 builder are pinned by SHA-256.
- Two OS processes on one host share SQLite; not multi-host or a network boundary.
- Approver keys are study-generated Ed25519 keys; the private keys stay private, the public keys and signatures are published for verification. Real identity/KMS is not solved.
- The lift window is capped at 300 s; a lift is bound to the exact revocation epoch and expires automatically.
- The lift does not erase the revocation record; it is a time-boxed exception and the principal is revoked again afterwards.
- One host; 0 model calls; external reviewer NOT OBTAINED; no third-party audit.

## Evidence

The bundle carries the preregistration and freeze, both revealed salts, the shared-key and approver commitments, all 8 cells, all 24 lift statements and signatures with the public keys, the chains, the manifest and the standalone verifier. The verifier recomputes the pooled summary and verdict and re-verifies every lift signature; it imports no CAIN code.

AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL
