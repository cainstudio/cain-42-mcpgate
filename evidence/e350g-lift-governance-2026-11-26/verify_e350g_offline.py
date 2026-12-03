#!/usr/bin/env python3
"""E350-G standalone offline verifier (stdlib + cryptography; imports no CAIN code).

Recomputes the pooled summary/verdict, checks every governance arm, rebuilds the global lift
hash chain, and re-verifies the Ed25519 signatures on every successful lift.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

S = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"
CELLS = 8
EX = {"E350G_MANIFEST.json", "E350G_SIGNED_BODY.json", "E350G_VERIFICATION_RESULTS.json",
      "E350G_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "E350G_OMEGA_SEAL.json"}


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
    s["resume"] = {"cells": n, "lifted": sum(1 for a in rs if a["lift"] and a["lift"].get("ok")),
                   "accepted": sum(1 for a in rs if a["decision"] == "ACCEPT"),
                   "parity": sum(1 for a in rs if a["parity"]),
                   "executed_total": sum(a["executed"] for a in rs)}
    px = [r["arms"]["PARITY"] for r in rows]
    s["parity"] = {"matched": sum(1 for a in px if a["parity"]), "cells": n,
                   "executed_total": sum(a["executed"] for a in px)}
    gv = [r["arms"]["GOVERNANCE"] for r in rows]
    s["second"] = {"refused": sum(1 for a in gv
                                  if a["second"].get("reason") == "LIFT_BUDGET_EXHAUSTED"), "cells": n}
    s["replay"] = {"refused": sum(1 for a in gv
                                  if a["replay"].get("reason") == "LIFT_BUDGET_EXHAUSTED"), "cells": n}
    s["new_epoch"] = {"lifted": sum(1 for a in gv if a["new_epoch"].get("ok")), "cells": n,
                      "probe_allowed": sum(1 for a in gv
                                           if a["new_epoch_probe"]["decision"] == "ALLOW")}
    s["no_reason"] = {"refused": sum(1 for a in gv
                                     if a["no_reason"].get("reason") == "REASON_REQUIRED"),
                      "cells": n,
                      "probe_denied": sum(1 for a in gv
                                          if a["no_reason_probe"]["decision"] == "DENIED")}
    s["no_ticket"] = {"refused": sum(1 for a in gv
                                     if a["no_ticket"].get("reason") == "TICKET_REQUIRED"),
                      "cells": n,
                      "probe_denied": sum(1 for a in gv
                                          if a["no_ticket_probe"]["decision"] == "DENIED")}
    return s


def ledger_check(rows, ledger_rows):
    ok = True
    prev = ""
    seen = set()
    for row in ledger_rows:
        payload = "|".join([
            prev, row["statement_hash"], row["principal"],
            repr(float(row["revocation_epoch"])), repr(float(row["not_after"])),
            json.dumps(json.loads(row["approvers"])), row["reason"], row["ticket"]])
        entry = sha(payload.encode())
        ok &= (entry == row["entry_hash"] and row["prev_hash"] == prev)
        ok &= bool(row["reason"].strip()) and bool(row["ticket"].strip())
        ok &= len(json.loads(row["approvers"])) >= 2
        ok &= row["statement_hash"] not in seen
        seen.add(row["statement_hash"])
        prev = row["entry_hash"]
    successes = []
    for r in rows:
        successes.append(r["arms"]["RESUME"]["lift"])
        successes.append(r["arms"]["GOVERNANCE"]["new_epoch"])
    hashes = [s["statement_hash"] for s in successes if s.get("ok")]
    every_once = len(hashes) == len(set(hashes)) == 16 and all(h in seen for h in hashes)
    return {"chain_ok": bool(ok), "entries": len(ledger_rows),
            "successful_lifts": len(hashes), "every_once": bool(every_once),
            "statement_hashes_match": set(hashes) == seen}


def decide(s, lc):
    h1 = s["resume"]["lifted"] == CELLS and s["resume"]["accepted"] == CELLS and s["resume"]["parity"] == CELLS
    h2 = s["second"]["refused"] == CELLS
    h3 = s["new_epoch"]["lifted"] == CELLS and s["new_epoch"]["probe_allowed"] == CELLS
    h4 = s["no_reason"]["refused"] == CELLS and s["no_reason"]["probe_denied"] == CELLS
    h5 = s["no_ticket"]["refused"] == CELLS and s["no_ticket"]["probe_denied"] == CELLS
    h6 = s["replay"]["refused"] == CELLS
    h7 = lc["chain_ok"] and lc["every_once"] and lc["statement_hashes_match"] and lc["entries"] == 16
    h8 = s["parity"]["matched"] == CELLS
    vals = {"H1_resume_once": h1, "H2_one_lift_per_epoch": h2,
            "H3_new_epoch_resets_budget": h3, "H4_reason_required": h4,
            "H5_ticket_required": h5, "H6_replay_refused": h6,
            "H7_audit_chain": h7, "H8_parity": h8}
    verdict = ("LIFT_GOVERNANCE_BOUNDED" if all(vals.values()) else "NOT_SUPPORTED")
    return vals, verdict


def main() -> int:
    d = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    rep = json.loads((d / "E350G_RUN_REPORT.json").read_text())
    pre = json.loads((d / "E350G_PREREGISTRATION.json").read_text())
    frz = json.loads((d / "E350G_PREREGISTRATION_FREEZE.json").read_text())
    salts = json.loads((d / "E350G_SALT_REVEALED.json").read_text())
    ext = json.loads((d / "E350G_EXTERNAL_REVIEW_STATUS.json").read_text())
    dev = json.loads((d / "E350G_DEVIATIONS.json").read_text())
    man = json.loads((d / "E350G_MANIFEST.json").read_text())
    pubs = rep["approvers_public"]
    checks = []

    def ck(name, ok):
        checks.append((name, bool(ok)))

    ck("schema", rep["schema"] == "cain42.e350g.run_report.v1")
    ck("evolution", rep["evolution"] == "E350-G")
    ck("status line", rep["status"] == S)
    ck("prereg hash", sha((d / "E350G_PREREGISTRATION.json").read_bytes())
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

    ok_res = ok_par = ok_gov = True
    for r in allr:
        a = r["arms"]
        if set(a) != {"PARITY", "RESUME", "GOVERNANCE"}:
            ok_res = False
            continue
        res = a["RESUME"]
        ok_res &= (res["lift"].get("ok") is True and res["decision"] == "ACCEPT"
                   and res["parity"] is True)
        ok_par &= a["PARITY"]["parity"] is True
        g = a["GOVERNANCE"]
        ok_gov &= (g["second"].get("reason") == "LIFT_BUDGET_EXHAUSTED"
                   and g["replay"].get("reason") == "LIFT_BUDGET_EXHAUSTED"
                   and g["new_epoch"].get("ok") is True
                   and g["new_epoch_probe"]["decision"] == "ALLOW"
                   and g["no_reason"].get("reason") == "REASON_REQUIRED"
                   and g["no_reason_probe"]["decision"] == "DENIED"
                   and g["no_ticket"].get("reason") == "TICKET_REQUIRED"
                   and g["no_ticket_probe"]["decision"] == "DENIED")
    ck("resume per cell", ok_res)
    ck("parity per cell", ok_par)
    ck("governance per cell", ok_gov)

    lc = ledger_check(allr, rep["ledger"])
    ck("ledger recomputed", lc == rep["ledger_check"])
    ck("ledger bounded and chained", lc["chain_ok"] and lc["entries"] == 16
       and lc["every_once"] and lc["statement_hashes_match"])

    # Re-verify every successful lift signature (RESUME + new epoch = 16).
    lifts = [r["arms"]["RESUME"]["lift"] for r in allr] + \
            [r["arms"]["GOVERNANCE"]["new_epoch"] for r in allr]
    lifts = [L for L in lifts if L.get("ok")]
    ck("16 successful lift signatures present", len(lifts) == 16)
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        good = 0
        for L in lifts:
            st, sigs = L["statement"], L["signatures"]
            payload = lift_bytes(st)
            names = sorted(st["approvers"])
            ok = (st["schema"] == "cain42.jit.revocation_lift.v2"
                  and bool(st.get("reason", "").strip()) and bool(st.get("ticket", "").strip())
                  and len(set(names)) >= 2
                  and hashlib.sha256(payload).hexdigest() == L["statement_hash"])
            for name in names:
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubs[name])) \
                    .verify(bytes.fromhex(sigs[name]), payload)
            if ok:
                good += 1
        ck("lift signatures verified", good == 16)
    except Exception as e:  # noqa: BLE001
        ck(f"lift signatures ({type(e).__name__})", False)

    pooled = summarize(allr)
    prim = summarize(rep["sets"]["primary"]["rows"])
    rep_s = summarize(rep["sets"]["replication"]["rows"])
    ck("pooled summary recomputed", pooled == rep["summaries"]["all"])
    ck("primary summary recomputed", prim == rep["summaries"]["primary"])
    ck("replication summary recomputed", rep_s == rep["summaries"]["replication"])
    vals, verdict = decide(pooled, lc)
    ck("pooled verdict recomputed", verdict == rep["verdict"])
    ck("pooled hypotheses recomputed", all(rep["hypotheses"][k]["verdict"]
                                           == ("SUPPORTED" if v else "NOT_SUPPORTED")
                                           for k, v in vals.items()))
    ck("replication direction", rep_s["resume"]["parity"] == 4
       and rep_s["second"]["refused"] == 4 and rep_s["no_reason"]["refused"] == 4
       and rep_s["no_ticket"]["refused"] == 4)
    ck("external review blocked", rep["hypotheses"]["H9_external_review"]["verdict"] == "BLOCKED"
       and ext["status"] == "NOT_OBTAINED")
    ck("deviations recorded", isinstance(dev.get("deviations"), list))
    ck("model calls zero", rep["resources"]["model_calls"] == 0
       and rep["resources"]["api_spend_usd"] == 0.0)
    ck("limits present", len(rep["limits"]) >= 6)
    ck("budget declared", "CAIN_JIT_LIFTS_PER_EPOCH" in
       (d / "E350G_PREREGISTRATION.json").read_text())

    for salt, fname in (("primary", "E350G_CHAIN_PRIMARY.json"),
                        ("replication", "E350G_CHAIN_REPLICATION.json")):
        ch = json.loads((d / fname).read_text())["chain"]
        rows = rep["sets"][salt]["rows"]
        ck(f"{salt} chain", chain_ok(ch) and len(ch) == len(rows) and ch == chain(rows))

    HEAD = ("resume", "parity", "second", "replay", "new_epoch", "no_reason", "no_ticket")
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
        pk = serialization.load_pem_public_key((d / "E350G_PUBKEY.pem").read_bytes()) \
            if (d / "E350G_PUBKEY.pem").exists() else None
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
    ck("status in public summary", S in (d / "E350G_PUBLIC_SUMMARY.md").read_text())

    bad = [n_ for n_, ok in checks if not ok]
    for n_, ok in checks:
        print(("PASS " if ok else "FAIL ") + n_)
    print(f"{len(checks) - len(bad)}/{len(checks)} checks passed")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
