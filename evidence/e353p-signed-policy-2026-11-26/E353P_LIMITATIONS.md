# E353-P — Limitations

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

- Constructed exact-length DNF worlds; E306/E334 and production paths are pinned by SHA-256.
- Two OS processes on one host share SQLite; not multi-host or a network boundary.
- The policy signatures use study-generated Ed25519 approver keys; real identity/KMS is not solved.
- The policy values (3 lifetime, max 300 s) are policy, not proofs of the right policy.
- A signed policy bounds the issuer's check; it does not prevent an operator from replacing the file with another validly signed policy (by the same approvers).
- The lift records the policy hash; the ledger chain does not yet include it.
- One host; 0 model calls; external reviewer NOT OBTAINED; no third-party audit.
- The policy values are policy, not proofs of the right policy.
- A signed policy does not stop an operator from replacing it with another validly signed policy by the same approvers.
- The lift records the policy hash, but the ledger chain does not yet include it.
- No third-party audit, no independent reproduction, no external reviewer.

AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL
