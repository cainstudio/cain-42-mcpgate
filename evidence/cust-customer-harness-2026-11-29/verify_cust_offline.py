#!/usr/bin/env python3
"""CUST verifier: the bundle's own claims, no CAIN imports, no data access."""
import hashlib, json, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
def canon(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def sha(b): return hashlib.sha256(b).hexdigest()
def main():
    d=Path(sys.argv[1]); cks=[]; fails=[]
    def ck(n,ok):
        cks.append(n)
        if not ok: fails.append(n)
    man=json.loads((d/"MANIFEST.json").read_text())
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(man["pubkey_ed25519"])).verify(bytes.fromhex(man["signature"]),canon({k:v for k,v in man.items() if k!="signature"})); ck("manifest signature",True)
    except Exception: ck("manifest signature",False)
    fs=sorted(p for p in d.rglob("*") if p.is_file() and p.name not in ("MANIFEST.json","MERKLE_ROOT.txt","PUBLICATION.json","CUST_OMEGA_SEAL.json","CUST_PUBKEY.pem","CUST_SIGNED_BODY.json"))
    h={str(p.relative_to(d)):sha(p.read_bytes()) for p in fs}
    ck("file hashes",all(man["files"].get(k)==v for k,v in h.items())); ck("no unlisted file",set(man["files"])==set(h))
    l=sorted(man["files"].values())
    while len(l)>1:
        if len(l)%2: l.append(l[-1])
        l=[sha((l[i]+l[i+1]).encode()) for i in range(0,len(l),2)]
    ck("merkle root",(l[0] if l else sha(b""))==man["merkle_root"])
    b=json.loads((d/"BUNDLE.json").read_text())
    ck("no leaked raw values",b["leak_check"]["leaked"]==0 and b["leak_check"]["sampled"]>0)
    ck("every aggregate allowed",all(x["decision"]=="ALLOW" and x["consumed"] for x in b["decisions"]))
    ck("no ip-ish column",all(c.lower() not in ("ip_hash","email","phone","ssn") for a in b["aggregates"] for c in a["columns"]))
    ck("aggregates present",len(b["aggregates"])>0)
    ck("status line",b["status"]=="AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL")
    ck("no model calls",b["model_calls"]==0)
    print(f"{len(cks)-len(fails)}/{len(cks)} checks passed")
    for n in fails: print("FAIL",n)
    print("verdict","CUSTOMER_HARNESS_VERIFIED" if not fails else "NOT_VERIFIED")
    return 0 if not fails else 1
if __name__=="__main__": raise SystemExit(main())
