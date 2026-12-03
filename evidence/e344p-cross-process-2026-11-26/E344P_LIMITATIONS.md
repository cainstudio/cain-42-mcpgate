# E344-P — Limitations

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

- Constructed exact-length DNF worlds; the E306 learner/certificate and E334 builder are pinned by SHA-256, and the production interceptor/JIT issuer are the hardened paths measured here.
- Two OS processes on one host share SQLite ledgers; this is not a multi-host or network boundary, and SQLite is single-writer (WAL) rather than a distributed store.
- The shared JIT replay store is opt-in (CAIN_JIT_NONCE_DB); default in-process behaviour is unchanged.
- Tokens are signed with a study-provided shared HMAC key so the second process can verify the first process's signature; key management is not solved.
- The kill supervisor is a separate OS process on the same host; the quarantine store is already shared.
- The budget slot is claimed before the action, so a refused action can consume a slot; the headline counts executed reads, and the slot total never exceeds the cap.
- One host; 0 model calls; external reviewer NOT OBTAINED; no third-party audit.
- Containment is eventually consistent across processes: the supervisor's quarantine was visible immediately in 5/8 cells and lagged in 3/8 (6, 55 and 74 post-fence reads; 135 total). The long-lived worker's cached containment view updated after the pipeline had already finished. A per-read shared epoch check or push revocation is the next step.
- The shared store is SQLite (WAL, single-writer) on one host, not a distributed store or a network boundary.
- The shared HMAC signing key is a study secret; key management, rotation and KMS are not solved.
- The kill supervisor and the workers are separate processes but share one host and one administrator.
- No third-party audit, no independent reproduction, no external reviewer.

AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL
