# E344-P — Cross-Process Governed Identification

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

**NOT_SUPPORTED.** Single-use and the shared budget hold across OS processes; the kill is eventually consistent. A permit consumed in one process is now refused in another: the production JIT issuer gains an opt-in shared SQLite replay store (`CAIN_JIT_NONCE_DB`; default behaviour unchanged). Real worker, replay, kill-supervisor and budget processes: **8/8** parity, **8/8** replay refusals with 0 rows added, **8/8** kills with **0** claims but **135** reads after the fence (3/8 cells lagged), and **449/449** shared-budget reads with 0 overruns. **0** duplicate nonces. 8 cells, 0 model calls, external reviewer NOT OBTAINED.

AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL
