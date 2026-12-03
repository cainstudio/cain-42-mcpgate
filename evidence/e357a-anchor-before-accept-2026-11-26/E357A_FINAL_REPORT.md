# E357-A — Final report: Anchor-Before-Accept

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

**Preregistered verdict: ANCHOR_BEFORE_ACCEPT.** E355-A anchored a ledger head once. E357-A makes the anchor a synchronous **gate**: the issuer computes the pending ledger entry hash, notarizes it in the live 4-replica PBFT Quorum-QaaS, and accepts the lift only if the quorum returns a receipt for exactly that hash. If the anchor is unreachable, the lift fails closed and writes nothing.

| quantity | result |
|---|---|
| cluster | **cain-mr-03 · 3 of 4** |
| anchored lifts | **3/3** at sequences **[804521, 804528, 804535]** |
| offline receipt verification | **3/3 NOTARIZED** |
| unreachable anchor | **ANCHOR_FAILED URLError** · **0** ledger rows |
| unanchored opt-out | **True** · no anchor sequence · **1** entry |
| ledger | **4 entries**, chain valid |
| model calls / API spend | **0 / $0.00** |

## Hypotheses

| hypothesis | verdict |
|---|---|
| H1_anchored_lifts_accepted | **SUPPORTED** |
| H2_receipts_verify_offline | **SUPPORTED** |
| H3_anchor_down_fails_closed | **SUPPORTED** |
| H4_unanchored_opt_out | **SUPPORTED** |
| H5_ledger_chain | **SUPPORTED** |
| H6_external_review | **BLOCKED** |

## What the run shows

1. **A lift is accepted only after the fabric anchors it.** Three live lifts were accepted with anchor sequences **[804521, 804528, 804535]**; each receipt verifies **offline** for its own entry hash.
2. **An unreachable anchor fails closed.** The down arm returned **ANCHOR_FAILED URLError** and left **0** ledger rows: no unanchored entry was written.
3. **Opt-out still works.** Without an anchor configured, one lift was accepted with no anchor sequence and one ledger entry.
4. **The ledger chain verifies** across the anchored and unanchored entries.

## What this proves

The recovery action is gated by the Byzantine quorum: if the fabric cannot order and commit the entry hash, the lift does not happen. The anchor receipt is independently verifiable offline. The production gate trusts the QaaS response (HTTPS + NOTARIZED + digest match); the study re-verifies each receipt with the published verifier.

## What this does not show

- Live study: the QaaS cluster was reachable at run time; the receipts are verifiable offline.
- The production gate trusts the QaaS response (HTTPS + verdict + digest); the study re-verifies the receipt offline.
- The cluster is cain-mr-03, quarantined for customer anchoring; this is a study anchor, not a customer anchor or a safety claim.
- A per-lift anchor adds the live notarization latency to every accepted lift; no latency SLA is claimed.
- The API key is read from .env and is never written to the report or bundle.
- 0 model calls; external reviewer NOT OBTAINED; no third-party audit.

## Evidence

The bundle carries the preregistration and freeze, the three live receipts, the ledger, the down/unanchored results, the published QaaS and PBFT certificate verifiers, the manifest and the standalone verifier.

AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL
