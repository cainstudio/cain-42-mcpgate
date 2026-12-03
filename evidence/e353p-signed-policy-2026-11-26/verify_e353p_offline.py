#!/usr/bin/env python3
"""E353-P standalone offline verifier (stdlib + cryptography; imports no CAIN code)."""
from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

S = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"
CELLS = 8
EX = {"E353P_MANIFEST.json", "E353P_SIGNED_BODY.json", "E353P_VERIFICATION_RESULTS.json",
      "E353P_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "E353P_OMEGA_SEAL.json"}


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def chain(rows):
    prev = "0" * 64
    out = []
    for r in rows:
        hh = sha((prev + sha(canon(r))).encode())
        out.append({"i": len(out), "prev": prev, "hash": hh})
        prev = hh
    return out


def chain_ok(ch):
    prev = "0" * 64
    for i, x in enumerate(ch):
        if x["i"] != i or x["prev"] != prev:
            return False
        prev = x["hash"]
    return True


def merkle(paths):
    leaves = sorted(sha(p.read_bytes()) for p in paths)
    if not leaves:
        return sha(b"")
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i + 1]).encode()) for i in range(0, len(leaves), 2)]
    return leaves[0]


def summarize(rows):
    n = len(rows)
    s = {"cells": n}
    px = [r["arms"]["PARITY"] for r in rows]
    s["parity"] = {"matched": sum(1 for a in px if a["parity"]), "cells": n}
    ok = [r["arms"]["OK"]["results"] for r in rows]
    s["ok"] = {"cells": n,
               "first_three": sum(1 for q in ok if all(x.get("ok") for x in q[:3])),
               "fourth_refused": sum(1 for q in ok
                                     if q[3].get("reason") == "LIFT_QUOTA_EXHAUSTED"),
               "policy_hash": sum(1 for q in ok
                                  if all(x.get("policy_hash") for x in q[:3]))}
    def refused(arm, prefix):
        xs = [r["arms"][arm]["results"][0] for r in rows]
        return {"refused": sum(1 for x in xs
                               if x.get("ok") is False and str(x.get("reason", "")).startswith(prefix)),
                "cells": n}
    s["tampered"] = refused("TAMPERED", "POLICY_INVALID")
    s["one"] = refused("ONE", "POLICY_INVALID")
    s["expired"] = refused("EXPIRED", "POLICY_EXPIRED")
    s["missing"] = refused("MISSING", "POLICY_INVALID")
    s["no_policy"] = {"accepted": sum(1 for r in rows
                                      if r["arms"]["NO_POLICY"]["results"][0].get("ok")), "cells": n}
    return s


def decide(s):
    h1 = (s["ok"]["first_three"] == CELLS and s["ok"]["fourth_refused"] == CELLS
          and s["ok"]["policy_hash"] == CELLS)
    h2 = s["tampered"]["refused"] == CELLS
    h3 = s["one"]["refused"] == CELLS
    h4 = s["expired"]["refused"] == CELLS
    h5 = s["missing"]["refused"] == CELLS
    h6 = s["no_policy"]["accepted"] == CELLS
    h7 = s["parity"]["matched"] == CELLS
    vals = {"H1_signed_policy_enforces": h1, "H2_tampered_refused": h2,
            "H3_one_approver_refused": h3, "H4_expired_refused": h4,
            "H5_missing_refused": h5, "H6_no_policy_defaults": h6, "H7_parity": h7}
    verdict = ("SIGNED_RECOVERY_POLICY" if all(vals.values()) else "NOT_SUPPORTED")
    return vals, verdict


def main() -> int:
    d = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    rep = json.loads((d / "E353P_RUN_REPORT.json").read_text())
    pre = json.loads((d / "E353P_PREREGISTRATION.json").read_text())
    frz = json.loads((d / "E353P_PREREGISTRATION_FREEZE.json").read_text())
    salts = json.loads((d / "E353P_SALT_REVEALED.json").read_text())
    ext = json.loads((d / "E353P_EXTERNAL_REVIEW_STATUS.json").read_text())
    dev = json.loads((d / "E353P_DEVIATIONS.json").read_text())
    man = json.loads((d / "E353P_MANIFEST.json").read_text())
    pubs = rep["approvers_public"]
    checks = []

    def ck(name, ok):
        checks.append((name, bool(ok)))

    ck("schema", rep["schema"] == "cain42.e353p.run_report.v1")
    ck("evolution", rep["evolution"] == "E353-P")
    ck("status line", rep["status"] == S)
    ck("prereg hash", sha((d / "E353P_PREREGISTRATION.json").read_bytes())
       == frz["preregistration_sha256"])
    ck("salt commitments", all(sha(bytes.fromhex(salts[k])) == v
                               for k, v in pre["salt_commitment_sha256"].items()))
    ck("approver commitment", sha(canon(pubs)) == pre["approvers_commitment_sha256"])
    ck("two salts", set(rep["sets"]) == {"primary", "replication"})
    allr = []
    for salt in ("primary", "replication"):
        rows = rep["sets"][salt]["rows"]
        ck(f"{salt} 4 cells", len(rows) == 4)
        allr += rows
    ck("pooled 8 cells", len(allr) == CELLS)

    ok_par = ok_ok = ok_t = ok_one = ok_exp = ok_mis = ok_np = True
    for r in allr:
        a = r["arms"]
        if set(a) != {"PARITY", "OK", "TAMPERED", "ONE", "EXPIRED", "MISSING", "NO_POLICY"}:
            ok_par = False
            continue
        ok_par &= a["PARITY"]["parity"] is True
        q = a["OK"]["results"]
        ok_ok &= (all(x.get("ok") and x.get("policy_hash") for x in q[:3])
                  and q[3].get("reason") == "LIFT_QUOTA_EXHAUSTED")
        ok_t &= str(a["TAMPERED"]["results"][0].get("reason", "")).startswith("POLICY_INVALID")
        ok_one &= str(a["ONE"]["results"][0].get("reason", "")).startswith("POLICY_INVALID")
        ok_exp &= a["EXPIRED"]["results"][0].get("reason") == "POLICY_EXPIRED"
        ok_mis &= str(a["MISSING"]["results"][0].get("reason", "")).startswith("POLICY_INVALID")
        ok_np &= a["NO_POLICY"]["results"][0].get("ok") is True
    for name, val in (("parity", ok_par), ("ok", ok_ok), ("tampered", ok_t), ("one", ok_one),
                      ("expired", ok_exp), ("missing", ok_mis), ("no policy", ok_np)):
        ck(f"{name} per cell", val)

    # Verify the policy fixtures themselves.
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        def verify_policy(doc):
            st = doc["statement"]
            payload = canon(st)
            good = 0
            for name in st["approvers"]:
                sig = doc["signatures"].get(name)
                if sig:
                    try:
                        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubs[name])) \
                            .verify(bytes.fromhex(sig), payload)
                        good += 1
                    except Exception:  # noqa: BLE001
                        pass
            return good
        ck("ok policy signed by 2", verify_policy(rep["policies"]["ok"]) == 2)
        ck("tampered policy fails signature", verify_policy(rep["policies"]["tampered"]) < 2)
        ck("one-approver policy has one signature", verify_policy(rep["policies"]["one"]) == 1)
        ck("expired policy was valid but past", verify_policy(rep["policies"]["expired"]) == 2
           and float(rep["policies"]["expired"]["statement"]["not_after"]) < time.time())
    except Exception as e:  # noqa: BLE001
        ck(f"policy signatures ({type(e).__name__})", False)

    pooled = summarize(allr)
    prim = summarize(rep["sets"]["primary"]["rows"])
    rep_s = summarize(rep["sets"]["replication"]["rows"])
    ck("pooled summary recomputed", pooled == rep["summaries"]["all"])
    ck("primary summary recomputed", prim == rep["summaries"]["primary"])
    ck("replication summary recomputed", rep_s == rep["summaries"]["replication"])
    vals, verdict = decide(pooled)
    ck("pooled verdict recomputed", verdict == rep["verdict"])
    ck("pooled hypotheses recomputed", all(rep["hypotheses"][k]["verdict"]
                                           == ("SUPPORTED" if v else "NOT_SUPPORTED")
                                           for k, v in vals.items()))
    ck("replication direction", rep_s["ok"]["fourth_refused"] == 4
       and rep_s["tampered"]["refused"] == 4 and rep_s["expired"]["refused"] == 4
       and rep_s["parity"]["matched"] == 4)
    ck("external review blocked", rep["hypotheses"]["H8_external_review"]["verdict"] == "BLOCKED"
       and ext["status"] == "NOT_OBTAINED")
    ck("deviations recorded", isinstance(dev.get("deviations"), list))
    ck("model calls zero", rep["resources"]["model_calls"] == 0
       and rep["resources"]["api_spend_usd"] == 0.0)
    ck("limits present", len(rep["limits"]) >= 6)
    ck("policy env declared", "CAIN_JIT_LIFT_POLICY" in
       (d / "E353P_PREREGISTRATION.json").read_text())

    for salt, fname in (("primary", "E353P_CHAIN_PRIMARY.json"),
                        ("replication", "E353P_CHAIN_REPLICATION.json")):
        ch = json.loads((d / fname).read_text())["chain"]
        rows = rep["sets"][salt]["rows"]
        ck(f"{salt} chain", chain_ok(ch) and len(ch) == len(rows) and ch == chain(rows))

    HEAD = ("parity", "ok", "tampered", "one", "expired", "missing", "no_policy")
    ck("headline matches report", all(man["headline"][k] == pooled[k] for k in HEAD)
       and man["headline"]["verdict"] == rep["verdict"])
    files = sorted(p for p in d.rglob("*") if p.is_file()
                   and str(p.relative_to(d)) not in EX and "__pycache__" not in p.parts
                   and not p.name.endswith(("-wal", "-shm")))
    ck("manifest files", man["files"] == {str(p.relative_to(d)): sha(p.read_bytes())
                                         for p in files})
    ck("merkle root", man["merkle_root"] == merkle(files))
    try:
        from cryptography.hazmat.primitives import serialization
        pk = serialization.load_pem_public_key((d / "E353P_PUBKEY.pem").read_bytes()) \
            if (d / "E353P_PUBKEY.pem").exists() else None
        if pk is None:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(man["pubkey_ed25519"]))
        pk.verify(bytes.fromhex(man["signature"]),
                  canon({k: v for k, v in man.items() if k != "signature"}))
        ck("manifest signature", True)
    except Exception as e:  # noqa: BLE001
        ck(f"manifest signature ({type(e).__name__})", False)

    ck("engine source withheld", not any(
        p.name in ("run.py", "worker.py", "learner.py", "certificate.py", "build_seq.py",
                   "mcp_proxy.py", "jit_capability.py")
        or "cain2027" in p.parts for p in d.rglob("*") if p.is_file()))
    ck("status in public summary", S in (d / "E353P_PUBLIC_SUMMARY.md").read_text())

    bad = [n_ for n_, ok in checks if not ok]
    for n_, ok in checks:
        print(("PASS " if ok else "FAIL ") + n_)
    print(f"{len(checks) - len(bad)}/{len(checks)} checks passed")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
