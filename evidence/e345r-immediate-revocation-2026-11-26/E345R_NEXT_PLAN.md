# E345-R — Next plan

1. Put the revocation epoch in a networked store and measure it across two hosts.
2. Move the key to a KMS/HSM signer (no shared HMAC secret in the process).
3. Measure per-call revocation latency (p50/p99) against the no-check path.
4. Add a signed, time-boxed revocation-lift protocol (two-person rule) for recovery.
5. Commission an external reviewer; H5 remains BLOCKED until one exists.
