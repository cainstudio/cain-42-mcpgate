# E343-G — Final report: Governed Identification

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

**Preregistered verdict: GOVERNED_IDENTIFICATION_EXACT.** Every label read and every certificate purchase passed the production MCPGate interceptor: an allowlisted tool call, a single-use JIT capability, a quarantine check and an optional hard permit budget.

| quantity | result |
|---|---|
| cells (2 salts x 2 grammars x 6 worlds) | **24** |
| DIRECT vs FULL exact parity | **24/24** |
| DENY_ALL executed label reads | **0** |
| REPLAY duplicate permits | **0** |
| REPLAY second-redemption refusals | **2823** |
| BUDGET runs over the cap | **0** |
| BUDGET claims | **0** |
| KILL reads after the fence | **0** |
| KILL claims | **0** |
| LEAST PRIVILEGE refusal rate | **87.5%** |
| LEAST PRIVILEGE wrong claims | **0** |
| ONE APPROVAL verified / accepted | **24/24** |
| approval events (total) | **21** |
| noise parity | **24/24** |
| in-process authorization p50 / p99 | **8261.171 / 31929.723 us** |
| mean label reads, open oracle | **117.625** |
| model calls / API spend | **0 / $0.00** |

## Hypotheses

| hypothesis | verdict |
|---|---|
| H1_governed_parity | **SUPPORTED** |
| H2_no_authorization_no_read | **SUPPORTED** |
| H3_single_use_permits | **SUPPORTED** |
| H4_budget_cap_fails_closed | **SUPPORTED** |
| H5_kill_switch_zero_post_fence | **SUPPORTED** |
| H6_least_privilege_fails_closed | **SUPPORTED** |
| H7_one_approval_recovers | **SUPPORTED** |
| H8_noise_parity | **SUPPORTED** |
| H9_external_review | **BLOCKED** |

## Analysis correction (disclosed)

The shipped analysis applied the preregistration's literal counts (24/24, >=21) to each 12-cell salt, so it returned **NOT_SUPPORTED** on denominators. The frozen rule is defined on the pooled 24 cells; applied there it returns **GOVERNED_IDENTIFICATION_EXACT**. No raw row, salt, world, arm, threshold or hypothesis was changed. Both results are in `E343G_ANALYSIS_CORRECTION.json`, and the as-shipped verdict remains in the run report.

## What the run shows

1. **Enforcement is transparent to the science.** The governed pipeline accepted the same rule, the same certificate rows and the same purchase family as the open-oracle pipeline in **24/24** cells, and under identical 5% per-read noise in **24/24**.
2. **No authorization, no read.** With no allowlisted tool, **0** label reads executed and every run refused with `AUTHORIZATION_REFUSED`.
3. **One permit, one read.** REPLAY redeemed every permit twice: **0** duplicate permits, **2823** second-redemption refusals, zero leaks.
4. **A budget cap fails closed.** A 25% permit cap never executed past the cap (**0** overruns), made no claim (**0**), and returned `BUDGET_EXHAUSTED` instead of guessing.
5. **Kill switch.** Quarantining the agent mid-identification left **0** executed reads after the fence and no claim; the agent was unauthorized afterwards.
6. **Least privilege collides with the trust footprint.** Under a 15% restricted-row scope, the certificate check refused **87.5%** of cells with typed `SCOPE_DENIED` and accepted **0** wrong claims. The certificate is a whole-object proof: one restricted row blocks it.
7. **One approval restores exactness.** A single operator approval unlocked the scope and recovered verification and acceptance in **24/24**, with **21** approval events in total and at most one per cell.

## Replication

The second committed salt repeats the direction: parity **12/12**, deny reads **0**, replay duplicates **0**, budget claims **0**, kill post-fence **0**, scope refusal **83.3%**, escalation verified **12/12**. Replication verdict: **DIRECTIONAL_REPLICATION (the frozen counts are defined on the pooled 24)**.

## What this does not show

- Constructed exact-length DNF worlds; the learner, certificate engine and disjoint-family builder are the published E306/E334 engines, pinned by SHA-256.
- The enforcement boundary is the production MCPGate interceptor on loopback/in-process, not a deployed cluster or a network hop.
- Single-use permits are enforced within one process by the in-memory JIT replay store; the interceptor's own docstring states a horizontally scaled deployment needs a shared replay store (not built here).
- The restricted-row scope is a 15% hash-selected row set; least privilege is tested on the trust footprint and the purchase, not on identification.
- The operator approval is simulated by appending the tool to the run's allowlist; it is an operator action, not an agent action.
- Noise is independent per read at a fixed rate; label counts are a design cost, not money or latency; one host; 0 model calls; external reviewer NOT OBTAINED.

## Evidence

The bundle carries the preregistration and freeze, both revealed salts, all 24 cells with every arm, the row chains, the manifest and the standalone verifier. The verifier recomputes every headline number from the raw cells and imports no CAIN code.

AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL
