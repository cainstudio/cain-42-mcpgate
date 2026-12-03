# E346-L — Limitations

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

- Constructed exact-length DNF worlds; the E306 learner/certificate and E334 builder are pinned by SHA-256.
- Two OS processes on one host share SQLite; not multi-host or a network boundary.
- Approver keys are study-generated Ed25519 keys; the private keys stay private, the public keys and signatures are published for verification. Real identity/KMS is not solved.
- The lift window is capped at 300 s; a lift is bound to the exact revocation epoch and expires automatically.
- The lift does not erase the revocation record; it is a time-boxed exception and the principal is revoked again afterwards.
- One host; 0 model calls; external reviewer NOT OBTAINED; no third-party audit.
- Approver keys are study-generated Ed25519 keys; real identity, hardware keys and KMS are not solved.
- The lift is a time-boxed exception, not an erasure: the revocation record remains and the principal is revoked again after the window.
- Two OS processes on one host share SQLite; not multi-host or a network boundary.
- No third-party audit, no independent reproduction, no external reviewer.

AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL
