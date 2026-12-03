# E350-G — Limitations

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

- Constructed exact-length DNF worlds; the E306 learner/certificate and E334 builder are pinned by SHA-256.
- Two OS processes on one host share SQLite; not multi-host or a network boundary.
- Approver keys are study-generated Ed25519 keys; real identity, hardware tokens and KMS are not solved.
- The lift budget is policy (1 per epoch by default) and the window is capped at 300 s; neither is a proof of the right policy.
- The reason and ticket are recorded, not validated against an external ticketing system.
- The ledger chain detects edits in the study verifier; SQLite itself is not tamper-proof.
- One host; 0 model calls; external reviewer NOT OBTAINED; no third-party audit.
- The lift budget (1 per epoch) and the 300 s window are policy, not proofs of the right policy.
- The reason and ticket are recorded, not validated against an external ticketing system.
- The ledger chain detects edits in the verifier; SQLite itself is not tamper-proof.
- No third-party audit, no independent reproduction, no external reviewer.

AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL
