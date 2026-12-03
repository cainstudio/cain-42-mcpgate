# CUST — the customer-run harness

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

The customer runs `python3 -m cain.customer_harness.run --db <their db> --table <t> --policy <p> --out <dir>` **on their own machine**.
Every read is authorized by the production MCPGate interceptor with a single-use JIT capability. Only aggregates,
decisions and hashes are written to the bundle; **no raw row leaves**.

**Demonstration on the real production database** (a dry run, not a customer engagement): 3,399,405 rows,
4 aggregates, 0 denied, memory chain valid **True**,
leak check: **50 raw values sampled, 0 present in the bundle**.

## What a customer gets
`BUNDLE.json` (aggregates + decisions + digests), `MEMORY.json` (signed chain), `MANIFEST.json` + `MERKLE_ROOT.txt`,
and `verify_cust_offline.py` — an auditor checks it without our code and without their data.

## Limits
This is the harness plus a dry run on this host's operational traffic (hashed IPs, not customer PII). It becomes a
customer workload only when a customer runs it on their data. No third-party audit; external reviewer NOT OBTAINED.
