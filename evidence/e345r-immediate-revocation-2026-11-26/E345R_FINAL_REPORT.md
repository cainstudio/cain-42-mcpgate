# E345-R — Final report: Immediate Cross-Process Revocation

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

**Preregistered verdict: IMMEDIATE_CROSS_PROCESS_REVOCATION.** E344-P found that containment through the quarantine manager's cached view is eventually consistent: 135 reads executed after the fence in 3/8 cells. E345-R adds an **opt-in per-call shared revocation epoch** to the production boundary and measures it: a supervisor process revokes the principal, and the next tool call reads the shared epoch directly and is refused.

| quantity | result |
|---|---|
| cells (2 salts x 2 grammars x 2 worlds) | **8** |
| OS processes per cell | **5** |
| EPOCH supervisor revocations | **8/8** |
| EPOCH post-fence reads | **0** |
| EPOCH claims | **0** |
| EPOCH executed == fence | **8/8** |
| EPOCH typed revocation denial | **8/8** |
| PARITY exact match | **8/8** |
| PARITY executed reads | **922** |
| PARITY duplicate permits | **0** |
| MINT_DENIED zero-read runs | **8/8** |
| MINT_DENIED claims | **0** |
| TOKEN_DEAD refused | **8/8** |
| TOKEN_DEAD accepted | **0** |
| E344-P cached contrast (post-fence reads) | **135** |
| E345-R epoch contrast (post-fence reads) | **0** |
| model calls / API spend | **0 / $0.00** |

## Hypotheses

| hypothesis | verdict |
|---|---|
| H1_epoch_kill_zero_post_fence | **SUPPORTED** |
| H2_parity | **SUPPORTED** |
| H3_revoked_principal_cannot_mint | **SUPPORTED** |
| H4_pre_revocation_token_dead | **SUPPORTED** |
| H5_external_review | **BLOCKED** |

## What the run shows

1. **The negative is closed.** A separate supervisor process revoked the principal in **8/8** cells; the worker's next tool call read the shared epoch and was refused. **0** reads executed after the fence (E344-P: 135), **0** claims, executed == fence in **8/8**.
2. **The science is unchanged.** The non-revoked worker pipeline matched the in-process run in **8/8** cells over **922** reads with **0** duplicate permits.
3. **A principal revoked before it can mint executes nothing.** **8/8** runs executed **0** reads, made **0** claims and were denied with a typed revocation reason in **8/8**.
4. **A permit minted before revocation is dead.** **8/8** were refused after revocation (**0** accepted), typed `JIT_PRINCIPAL_REVOKED` in **8/8**.

## Why it works

The revocation epoch is permanent and lives in the same shared SQLite store as the nonce ledger. The interceptor checks `is_revoked(principal)` on **every** tool call when `CAIN_JIT_REVOCATION_ENFORCE=1` (opt-in; default unchanged), and `verify_and_consume` refuses a revoked principal's token before claiming its nonce. There is no cached view in this path: a direct SELECT decides the call. That is the difference from E344-P's 30 s full-reload backstop.

## Replication

The second salt repeats the direction: revocations **4/4**, post-fence **0**, parity **4/4**, mint-denied zero reads **4/4**, token-dead refused **4/4**. Replication verdict: **NOT_SUPPORTED**.

## What this does not show

- Constructed exact-length DNF worlds; the E306 learner/certificate and E334 builder are pinned by SHA-256.
- The boundary is the production interceptor and JIT issuer in two OS processes on one host sharing SQLite; not multi-host or a network boundary.
- The revocation epoch is permanent and opt-in (CAIN_JIT_REVOCATION_ENFORCE=1); default interceptor behaviour is unchanged.
- The shared HMAC key is a study secret (only its commitment is published); key management/KMS is not solved.
- The supervisor is a separate OS process but the same host and administrator.
- The E344-P cached-containment contrast (135 post-fence reads) is cited from that sealed bundle; it is not re-measured here.
- One host; 0 model calls; external reviewer NOT OBTAINED; no third-party audit.

## Evidence

The bundle carries the preregistration and freeze, both revealed salts, the shared-key commitment (the key is not published), all 8 cells, the shared revocation ledger, the chains, the manifest and the standalone verifier. The verifier recomputes the pooled summary and verdict and opens the revocation ledger; it imports no CAIN code.

AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL
