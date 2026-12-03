# E353-P — Final report: Signed Recovery Policy

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

**Preregistered verdict: SIGNED_RECOVERY_POLICY.** E352-Q's quotas were environment variables: anyone with process control could raise them silently. E353-P makes the recovery budget a **signed artifact**: a canonical policy statement signed by two approvers, verified on every lift, with a tampered, one-approver, expired or missing policy failing closed. Each lift records the policy hash.

| quantity | result |
|---|---|
| cells (2 salts x 2 grammars x 2 worlds) | **8** |
| PARITY | **8/8** |
| signed policy: first three / fourth | **8/8 · 8/8** refused `LIFT_QUOTA_EXHAUSTED` |
| policy hash recorded on the first three | **8/8** |
| tampered policy refused | **8/8** `POLICY_INVALID` |
| one-approver policy refused | **8/8** `POLICY_INVALID` |
| expired policy refused | **8/8** `POLICY_EXPIRED` |
| missing policy refused | **8/8** `POLICY_INVALID` |
| no policy: env default lift accepted | **8/8** |
| model calls / API spend | **0 / $0.00** |

## Hypotheses

| hypothesis | verdict |
|---|---|
| H1_signed_policy_enforces | **SUPPORTED** |
| H2_tampered_refused | **SUPPORTED** |
| H3_one_approver_refused | **SUPPORTED** |
| H4_expired_refused | **SUPPORTED** |
| H5_missing_refused | **SUPPORTED** |
| H6_no_policy_defaults | **SUPPORTED** |
| H7_parity | **SUPPORTED** |
| H8_external_review | **BLOCKED** |

## What the run shows

1. **The policy governs the budget.** The signed policy accepted three lifts and refused the fourth `LIFT_QUOTA_EXHAUSTED` in **8/8**; the first three carried a non-empty policy hash in **8/8**.
2. **An edited budget is refused.** Editing the policy after signing was refused `POLICY_INVALID` in **8/8**.
3. **One approver is not enough.** A policy signed by one approver was refused in **8/8**; an expired policy was refused `POLICY_EXPIRED` in **8/8**; a configured but missing policy was refused in **8/8**.
4. **Without a policy the old defaults still work.** No policy configured: one lift accepted in **8/8**. The feature is opt-in and backward compatible.

## The policy contract

`CAIN_JIT_LIFT_POLICY` points to `{statement, signatures}`. The statement is `{schema, lifts_per_epoch, lifetime_cap, window_cap, window_s, max_window_s, min_approvers, approvers, issued_at, not_after}`, signed by two distinct external Ed25519 approvers. The issuer verifies it on every lift and uses its values. A configured but invalid/expired policy fails closed; the lift returns `policy_hash` so the decision is attributable to a policy version.

## Replication

The second salt repeats the direction: PARITY **4/4**, fourth refused **4/4**, tampered **4/4**, one-approver **4/4**, expired **4/4**, missing **4/4**, no-policy **4/4**. Replication verdict: **NOT_SUPPORTED**.

## What this does not show

- Constructed exact-length DNF worlds; E306/E334 and production paths are pinned by SHA-256.
- Two OS processes on one host share SQLite; not multi-host or a network boundary.
- The policy signatures use study-generated Ed25519 approver keys; real identity/KMS is not solved.
- The policy values (3 lifetime, max 300 s) are policy, not proofs of the right policy.
- A signed policy bounds the issuer's check; it does not prevent an operator from replacing the file with another validly signed policy (by the same approvers).
- The lift records the policy hash; the ledger chain does not yet include it.
- One host; 0 model calls; external reviewer NOT OBTAINED; no third-party audit.

## Evidence

The bundle carries the preregistration and freeze, both revealed salts, the shared-key and approver commitments, all 8 cells, the four policy fixtures with the public keys, the chains, the manifest and the standalone verifier. The verifier re-verifies the policy signatures and recomputes the summary/verdict; it imports no CAIN code.

AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL
