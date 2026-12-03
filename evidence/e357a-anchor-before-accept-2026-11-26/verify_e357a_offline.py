#!/usr/bin/env python3
"""E357-A standalone offline verifier (stdlib + cryptography + the published QaaS verifier)."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

S = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"
EX = {"E357A_MANIFEST.json", "E357A_SIGNED_BODY.json", "E357A_VERIFICATION_RESULTS.json",
      "E357A_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "E357A_OMEGA_SEAL.json"}


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def merkle(paths):
    leaves = sorted(sha(p.read_bytes()) for p in paths)
    if not leaves:
        return sha(b"")
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i + 1]).encode()) for i in range(0, len(leaves), 2)]
    return leaves[0]


def main() -> int:
    d = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    sys.path.insert(0, str(d))
    import verify_qaas_receipt as V
    rep = json.loads((d / "E357A_RUN_REPORT.json").read_text())
    pre = json.loads((d / "E357A_PREREGISTRATION.json").read_text())
    frz = json.loads((d / "E357A_PREREGISTRATION_FREEZE.json").read_text())
    ext = json.loads((d / "E357A_EXTERNAL_REVIEW_STATUS.json").read_text())
    dev = json.loads((d / "E357A_DEVIATIONS.json").read_text())
    man = json.loads((d / "E357A_MANIFEST.json").read_text())
    checks = []

    def ck(name, ok):
        checks.append((name, bool(ok)))

    ck("schema", rep["schema"] == "cain42.e357a.run_report.v1")
    ck("evolution", rep["evolution"] == "E357-A")
    ck("status line", rep["status"] == S)
    ck("prereg hash", sha((d / "E357A_PREREGISTRATION.json").read_bytes())
       == frz["preregistration_sha256"])
    anchored = rep["anchored"]
    ck("three anchored lifts", len(anchored) == 3
       and all(r.get("ok") and r.get("anchor_sequence") for r in anchored))
    offline = []
    for r in anchored:
        if r.get("anchor_receipt"):
            offline.append(V.verify_receipt(r["anchor_receipt"],
                                            pin=r["anchor_receipt"]["configuration_hash"],
                                            digest=r["entry_hash"])["verdict"])
    ck("receipts verify offline", len(offline) == 3 and all(v == "NOTARIZED" for v in offline))
    down = rep["down"]
    ledger = rep["ledger"]
    down_rows = [r for r in ledger if r["principal"] == "agent:e357a:down"]
    ck("anchor down fails closed", down.get("ok") is False
       and str(down.get("reason", "")).startswith("ANCHOR_FAILED") and len(down_rows) == 0)
    un = rep["unanchored"]
    un_rows = [r for r in ledger if r["principal"] == "agent:e357a:unanchored"]
    ck("unanchored opt-out", un.get("ok") is True and un.get("anchor_sequence") is None
       and len(un_rows) == 1)
    prev = ""
    chain_ok = True
    for row in ledger:
        base = "|".join([prev, row["statement_hash"], row["principal"],
                         repr(float(row["revocation_epoch"])), repr(float(row["not_after"])),
                         json.dumps(json.loads(row["approvers"])), row["reason"], row["ticket"]])
        payload = ("v2|" + base + "|" + row["policy_hash"]) if row["policy_hash"] else base
        chain_ok &= (sha(payload.encode()) == row["entry_hash"] and row["prev_hash"] == prev)
        prev = row["entry_hash"]
    ck("ledger chain", chain_ok and len(ledger) == 4)
    ck("anchored rows carry sequences", sum(1 for r in ledger
                                            if r["principal"] == "agent:e357a:anchored"
                                            and r.get("anchor_sequence")) == 3)
    ck("no API key in report", "CAIN_API_KEY=" not in (d / "E357A_RUN_REPORT.json").read_text()
       and "cain_free_" not in (d / "E357A_RUN_REPORT.json").read_text())

    H = rep["hypotheses"]
    rec = {
        "H1_anchored_lifts_accepted": all(r.get("ok") and r.get("anchor_sequence") for r in anchored),
        "H2_receipts_verify_offline": len(offline) == 3 and all(v == "NOTARIZED" for v in offline),
        "H3_anchor_down_fails_closed": (down.get("ok") is False
                                        and str(down.get("reason", "")).startswith("ANCHOR_FAILED")
                                        and len(down_rows) == 0),
        "H4_unanchored_opt_out": (un.get("ok") is True and un.get("anchor_sequence") is None
                                  and len(un_rows) == 1),
        "H5_ledger_chain": chain_ok and len(ledger) == 4,
    }
    ck("hypotheses recomputed", all(H[k]["verdict"] == ("SUPPORTED" if v else "NOT_SUPPORTED")
                                    for k, v in rec.items()))
    ck("verdict", rep["verdict"] == "ANCHOR_BEFORE_ACCEPT"
       and all(H[k]["verdict"] == "SUPPORTED" for k in H if not k.startswith("H6")))
    ck("external blocked", H["H6_external_review"]["verdict"] == "BLOCKED"
       and ext["status"] == "NOT_OBTAINED")
    ck("deviations", isinstance(dev.get("deviations"), list))
    ck("model calls zero", rep["resources"]["model_calls"] == 0
       and rep["resources"]["api_spend_usd"] == 0.0)
    ck("limits", len(rep["limits"]) >= 6)

    seqs = [r.get("anchor_sequence") for r in anchored]
    ck("headline matches", man["headline"].get("sequences") == seqs
       and man["headline"].get("down_reason") == down.get("reason")
       and man["headline"]["verdict"] == rep["verdict"])
    files = sorted(p for p in d.rglob("*") if p.is_file()
                   and str(p.relative_to(d)) not in EX and "__pycache__" not in p.parts
                   and not p.name.endswith(("-wal", "-shm")))
    ck("manifest files", man["files"] == {str(p.relative_to(d)): sha(p.read_bytes())
                                         for p in files})
    ck("merkle root", man["merkle_root"] == merkle(files))
    try:
        from cryptography.hazmat.primitives import serialization
        pk = serialization.load_pem_public_key((d / "E357A_PUBKEY.pem").read_bytes()) \
            if (d / "E357A_PUBKEY.pem").exists() else None
        if pk is None:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(man["pubkey_ed25519"]))
        pk.verify(bytes.fromhex(man["signature"]),
                  canon({k: v for k, v in man.items() if k != "signature"}))
        ck("manifest signature", True)
    except Exception as e:  # noqa: BLE001
        ck(f"manifest signature ({type(e).__name__})", False)

    ck("receipt verifiers shipped", (d / "verify_qaas_receipt.py").exists()
       and (d / "verify_pbft_qc_bundle.py").exists())
    ck("status in public summary", S in (d / "E357A_PUBLIC_SUMMARY.md").read_text())

    bad = [n_ for n_, ok in checks if not ok]
    for n_, ok in checks:
        print(("PASS " if ok else "FAIL ") + n_)
    print(f"{len(checks) - len(bad)}/{len(checks)} checks passed")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
