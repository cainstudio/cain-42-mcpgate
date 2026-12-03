# MCPGate — default-deny enforcement for AI tool calls

**CAIN-42 is an AGI–RSI superorganism on a Byzantine trust fabric. It doesn't read prompts; it gates actions.**
Main repo: [CAIN-42-Superorganism](https://github.com/cainstudio/CAIN-42-Superorganism) · **AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

MCPGate is the enforcement boundary of CAIN-42. Every MCP tool call needs an authorization, and the default is **DENY**. Each executed call consumes a **single-use JIT capability**: replay is refused, revocation is immediate, and tenant-wide reads need quorum approval. `NO AUTHORIZATION → NO EXECUTION.`

| Evidence | Measured |
|---|---|
| `evidence/mcpgate-live-2026-09-27` | Authorizations committed by live PBFT cluster **cain-mr-02 (4 replicas in 4 regions: Atlanta, Los Angeles, Miami, Silicon Valley)**. **5 authorized calls ran and 12 attacks were blocked**, each with a signed denial: replay, action/tool/identity substitution, capability escalation, context drift, forged quorum certificate, forged body, post-consensus mutation, cross-cluster certificate, missing authorization, expired authorization. Execution is taken from the MCP server's own log. |
| `evidence/e343g-governed-identification-2026-11-26` | Learner's reads through the production interceptor: exact parity with the direct reader **24/24**, **0** duplicate permits, **0** budget overruns, **0** reads after quarantine |
| `evidence/e344p-cross-process-2026-11-26` | Two OS processes: cross-process replay refused 8/8; this run also published the containment-lag finding (135 post-fence reads through a cached view) |
| `evidence/e345r-immediate-revocation-2026-11-26` | The fix: per-call shared revocation epoch, **0 reads after the fence** (8/8) |
| `evidence/e346l…`, `e350g…`, `e353p…` | Two-person signed, time-boxed, epoch-bound revocation lifts; per-epoch budgets; signed recovery policy |
| `evidence/e357a-anchor-before-accept-2026-11-26` | Every lift is anchored in the live PBFT quorum **before** it is accepted; unreachable anchor → refused, 0 rows |
| `evidence/cust-customer-harness-2026-11-29` | A harness a customer runs on their own data: only aggregates, decisions and hashes leave the machine |


## Verify, don't trust

Everything under `evidence/` is a signed record: Ed25519 signatures, SHA-256 hashes, Merkle roots, and PBFT quorum receipts where noted. Each folder ships its own standalone verifier (`verify_*.py`), which needs only the standard library plus `pip install cryptography` and imports no CAIN code. **Pin keys from the issuer** (`https://cainstudio.online/keystone/public-key`, `/.well-known/cain-keys.json`), never from the bundle itself.

## What this repo is not

This repo contains evidence and verifiers, not the product implementation; that remains FIRME AI CORPORATION IP. Detectors are heuristic, results come from the same team that built the products, and there has been **no third-party audit and no external reviewer yet**. Read each folder's `LIMITATIONS`/README before quoting a number.
