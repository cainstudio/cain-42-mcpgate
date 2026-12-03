# E345-R — Limitations

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

- Constructed exact-length DNF worlds; the E306 learner/certificate and E334 builder are pinned by SHA-256.
- The boundary is the production interceptor and JIT issuer in two OS processes on one host sharing SQLite; not multi-host or a network boundary.
- The revocation epoch is permanent and opt-in (CAIN_JIT_REVOCATION_ENFORCE=1); default interceptor behaviour is unchanged.
- The shared HMAC key is a study secret (only its commitment is published); key management/KMS is not solved.
- The supervisor is a separate OS process but the same host and administrator.
- The E344-P cached-containment contrast (135 post-fence reads) is cited from that sealed bundle; it is not re-measured here.
- One host; 0 model calls; external reviewer NOT OBTAINED; no third-party audit.
- The per-call check is opt-in (`CAIN_JIT_REVOCATION_ENFORCE=1`); default interceptor behaviour is unchanged.
- A SELECT per tool call costs latency; this study measures correctness and reads, not a latency SLA.
- The revocation store is SQLite on one host; a multi-host deployment needs a shared/networked store.
- The shared HMAC key is a study secret; key management, rotation and KMS are not solved.
- No third-party audit, no independent reproduction, no external reviewer.

AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL
