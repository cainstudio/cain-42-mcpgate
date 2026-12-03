#!/usr/bin/env python3
"""E346-L standalone offline verifier (stdlib + cryptography; imports no CAIN code).

Recomputes the pooled summary and verdict from the 8 raw cells, checks every governance arm,
re-verifies the Ed25519 signatures on every successful lift against the published approver
keys, and checks the chains, manifest and signature.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

S = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"
CELLS = 8
EX = {"E346L_MANIFEST.json", "E346L_SIGNED_BODY.json", "E346L_VERIFICATION_RESULTS.json",
      "E346L_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "E346L_OMEGA_SEAL.json"}


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def lift_bytes(st):
    return json.dumps(st, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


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
    rs = [r["arms"]["RESUME"] for r in rows]
    s["resume"] = {"cells": n,
                   "lifted": sum(1 for a in rs if a["lift"] and a["lift"].get("ok")),
                   "accepted": sum(1 for a in rs if a["decision"] == "ACCEPT"),
                   "parity": sum(1 for a in rs if a["parity"]),
                   "denied": sum(1 for a in rs if a["decision"] == "REFUSE"),
                   "executed_total": sum(a["executed"] for a in rs)}
    px = [r["arms"]["PARITY"] for r in rows]
    s["parity"] = {"matched": sum(1 for a in px if a["parity"]), "cells": n,
                   "executed_total": sum(a["executed"] for a in px)}

    def refused(arm, reason):
        xs = [r["arms"][arm] for r in rows]
        return {"cells": n,
                "refused": sum(1 for a in xs if a["lift"].get("ok") is False
                               and a["lift"].get("reason") == reason),
                "probe_denied": sum(1 for a in xs if a["probe"]["decision"] == "DENIED")}
    s["one"] = refused("ONE", "NEED_TWO_DISTINCT_APPROVERS")
    s["wrong"] = refused("WRONG", "BAD_SIGNATURE alice")
    s["self"] = refused("SELF", "SELF_APPROVAL")
    s["over"] = refused("OVER", "WINDOW_TOO_LONG")
    ex = [r["arms"]["EXPIRY"] for r in rows]
    s["expiry"] = {"cells": n,
                   "lifted": sum(1 for a in ex if a["lift"].get("ok")),
                   "valid_before": sum(1 for a in ex if a["probe_before"]["decision"] == "ALLOW"),
                   "relapsed_after": sum(1 for a in ex
                                         if a["probe_after"]["decision"] == "DENIED"
                                         and a["probe_after"]["revoked"] is True)}
    ne = [r["arms"]["NEW_EPOCH"] for r in rows]
    s["new_epoch"] = {"cells": n,
                      "lifted": sum(1 for a in ne if a["lift"].get("ok")),
                      "replay_refused": sum(1 for a in ne
                                            if a["replay"].get("ok") is False
                                            and a["replay"].get("reason") == "EPOCH_MISMATCH"),
                      "probe_denied": sum(1 for a in ne if a["probe"]["decision"] == "DENIED")}
    s["lifts"] = [a["lift"] for a in rs if a["lift"] and a["lift"].get("ok")] + \
                 [a["lift"] for a in ne if a["lift"] and a["lift"].get("ok")]
    return s


def decide(s):
    h1 = (s["resume"]["lifted"] == CELLS and s["resume"]["accepted"] == CELLS
          and s["resume"]["parity"] == CELLS)
    h2 = s["parity"]["matched"] == CELLS
    h3 = s["one"]["refused"] == CELLS and s["one"]["probe_denied"] == CELLS
    h4 = s["wrong"]["refused"] == CELLS and s["wrong"]["probe_denied"] == CELLS
    h5 = (s["expiry"]["lifted"] == CELLS and s["expiry"]["valid_before"] == CELLS
          and s["expiry"]["relapsed_after"] == CELLS)
    h6 = (s["new_epoch"]["lifted"] == CELLS and s["new_epoch"]["replay_refused"] == CELLS
          and s["new_epoch"]["probe_denied"] == CELLS)
    h7 = (s["self"]["refused"] == CELLS and s["self"]["probe_denied"] == CELLS
          and s["over"]["refused"] == CELLS and s["over"]["probe_denied"] == CELLS)
    vals = {"H1_signed_lift_resumes": h1, "H2_parity": h2,
            "H3_one_approval_refused": h3, "H4_wrong_signer_refused": h4,
            "H5_expiry_relapses": h5, "H6_new_epoch_invalidates": h6,
            "H7_self_and_over_window_refused": h7}
    verdict = ("SIGNED_TIMEBOXED_LIFT" if all(vals.values()) else "NOT_SUPPORTED")
    return vals, verdict


def main() -> int:
    d = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    rep = json.loads((d / "E346L_RUN_REPORT.json").read_text())
    pre = json.loads((d / "E346L_PREREGISTRATION.json").read_text())
    frz = json.loads((d / "E346L_PREREGISTRATION_FREEZE.json").read_text())
    salts = json.loads((d / "E346L_SALT_REVEALED.json").read_text())
    ext = json.loads((d / "E346L_EXTERNAL_REVIEW_STATUS.json").read_text())
    dev = json.loads((d / "E346L_DEVIATIONS.json").read_text())
    man = json.loads((d / "E346L_MANIFEST.json").read_text())
    pubs = rep["approvers_public"]
    checks = []

    def ck(name, ok):
        checks.append((name, bool(ok)))

    ck("schema", rep["schema"] == "cain42.e346l.run_report.v1")
    ck("evolution", rep["evolution"] == "E346-L")
    ck("status line", rep["status"] == S)
    ck("prereg hash", sha((d / "E346L_PREREGISTRATION.json").read_bytes())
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

    ok_res = ok_par = ok_one = ok_wrong = ok_self = ok_over = ok_exp = ok_ne = True
    for r in allr:
        a = r["arms"]
        if set(a) != {"PARITY", "RESUME", "ONE", "WRONG", "SELF", "OVER", "EXPIRY", "NEW_EPOCH"}:
            ok_res = False
            continue
        res = a["RESUME"]
        ok_res &= (res["lift"].get("ok") is True and res["decision"] == "ACCEPT"
                   and res["parity"] is True)
        ok_par &= a["PARITY"]["parity"] is True
        ok_one &= (a["ONE"]["lift"].get("reason") == "NEED_TWO_DISTINCT_APPROVERS"
                   and a["ONE"]["probe"]["decision"] == "DENIED")
        ok_wrong &= (a["WRONG"]["lift"].get("reason") == "BAD_SIGNATURE alice"
                     and a["WRONG"]["probe"]["decision"] == "DENIED")
        ok_self &= (a["SELF"]["lift"].get("reason") == "SELF_APPROVAL"
                    and a["SELF"]["probe"]["decision"] == "DENIED")
        ok_over &= (a["OVER"]["lift"].get("reason") == "WINDOW_TOO_LONG"
                    and a["OVER"]["probe"]["decision"] == "DENIED")
        ok_exp &= (a["EXPIRY"]["lift"].get("ok") is True
                   and a["EXPIRY"]["probe_before"]["decision"] == "ALLOW"
                   and a["EXPIRY"]["probe_after"]["decision"] == "DENIED"
                   and a["EXPIRY"]["probe_after"]["revoked"] is True)
        ok_ne &= (a["NEW_EPOCH"]["lift"].get("ok") is True
                  and a["NEW_EPOCH"]["replay"].get("reason") == "EPOCH_MISMATCH"
                  and a["NEW_EPOCH"]["probe"]["decision"] == "DENIED")
    ck("resume per cell", ok_res)
    ck("parity per cell", ok_par)
    ck("one approval per cell", ok_one)
    ck("wrong signer per cell", ok_wrong)
    ck("self approval per cell", ok_self)
    ck("over window per cell", ok_over)
    ck("expiry per cell", ok_exp)
    ck("new epoch per cell", ok_ne)

    # Re-verify every successful lift (RESUME + NEW_EPOCH + EXPIRY = 24) against the public keys.
    lifts = []
    for r in allr:
        for arm in ("RESUME", "NEW_EPOCH", "EXPIRY"):
            L = r["arms"][arm]["lift"]
            if L and L.get("ok"):
                lifts.append(L)
    ck("24 successful lifts present", len(lifts) == 24)
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        good = 0
        for L in lifts:
            st, sigs = L["statement"], L["signatures"]
            payload = lift_bytes(st)
            names = sorted(st["approvers"])
            ok = (st["schema"] == "cain42.jit.revocation_lift.v1"
                  and len(set(names)) >= 2 and st["principal"] not in names
                  and hashlib.sha256(payload).hexdigest() == L["statement_hash"])
            for name in names:
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubs[name])) \
                    .verify(bytes.fromhex(sigs[name]), payload)
            if ok:
                good += 1
        ck("lift signatures verified", good == 24)
    except Exception as e:  # noqa: BLE001
        ck(f"lift signatures ({type(e).__name__})", False)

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
    ck("replication direction", rep_s["resume"]["lifted"] == 4
       and rep_s["resume"]["parity"] == 4 and rep_s["one"]["refused"] == 4
       and rep_s["expiry"]["relapsed_after"] == 4 and rep_s["new_epoch"]["replay_refused"] == 4)
    ck("external review blocked", rep["hypotheses"]["H8_external_review"]["verdict"] == "BLOCKED"
       and ext["status"] == "NOT_OBTAINED")
    ck("deviations recorded", isinstance(dev.get("deviations"), list))
    ck("model calls zero", rep["resources"]["model_calls"] == 0
       and rep["resources"]["api_spend_usd"] == 0.0)
    ck("limits present", len(rep["limits"]) >= 6)
    ck("lift cap declared", "300" in (d / "E346L_PREREGISTRATION.json").read_text()
       and "window" in (d / "E346L_PREREGISTRATION.json").read_text().lower())

    for salt, fname in (("primary", "E346L_CHAIN_PRIMARY.json"),
                        ("replication", "E346L_CHAIN_REPLICATION.json")):
        ch = json.loads((d / fname).read_text())["chain"]
        rows = rep["sets"][salt]["rows"]
        ck(f"{salt} chain", chain_ok(ch) and len(ch) == len(rows) and ch == chain(rows))

    HEAD = ("resume", "parity", "one", "wrong", "self", "over", "expiry", "new_epoch")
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
        pk = serialization.load_pem_public_key((d / "E346L_PUBKEY.pem").read_bytes()) \
            if (d / "E346L_PUBKEY.pem").exists() else None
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
    ck("status in public summary", S in (d / "E346L_PUBLIC_SUMMARY.md").read_text())

    bad = [n_ for n_, ok in checks if not ok]
    for n_, ok in checks:
        print(("PASS " if ok else "FAIL ") + n_)
    print(f"{len(checks) - len(bad)}/{len(checks)} checks passed")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
