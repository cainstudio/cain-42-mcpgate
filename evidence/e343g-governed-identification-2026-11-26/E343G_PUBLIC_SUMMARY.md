# E343-G — Governed Identification

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

**GOVERNED_IDENTIFICATION_EXACT.** (Analysis correction disclosed: the as-shipped per-salt rule returned `NOT_SUPPORTED` on a denominator bug; the frozen 24-cell pooled rule is used here. No raw row changed.) Every label read and certificate purchase went through the production MCPGate interceptor. Enforcement did not change the answer: **24/24** exact parity with the open-oracle run and **24/24** parity under identical noise. With no permit, **0** reads executed. Every permit was single-use (**0** duplicates). A 25% permit cap never overran and never claimed. A mid-run quarantine left **0** reads after the fence. Least privilege on the trust footprint refused **87.5%** of cells rather than guess; **one** operator approval restored exactness in **24/24**.

Sealed evidence: `GOVERNED_IDENTIFICATION_EXACT` · verifier recomputes every number · 0 model calls · external reviewer NOT OBTAINED.

AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL
