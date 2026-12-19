"""Importe un ou plusieurs bundles STIX 2.x dans MISP (PyMISP).
Usage : python scripts/push_stix_to_misp.py --url https://localhost --key CLE fichier1.stix.json [fichier2 ...]
Non teste contre une instance MISP reelle au moment de l'ecriture.
"""
import argparse
import sys
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--url", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--verify", action="store_true", help="verifier le certificat TLS (desactive par defaut: certificat auto-signe)")
    ap.add_argument("files", nargs="+")
    a = ap.parse_args()
    try:
        from pymisp import PyMISP
    except ImportError:
        print("Installez PyMISP : python -m pip install pymisp")
        return 2
    misp = PyMISP(a.url, a.key, ssl=a.verify)
    ok = 0
    for f in a.files:
        p = Path(f)
        if not p.exists():
            print(f"[ABSENT] {p}")
            continue
        res = misp.upload_stix(str(p), version="2")
        if isinstance(res, dict) and res.get("errors"):
            print(f"[ECHEC] {p.name}: {res['errors']}")
        else:
            ok += 1
            print(f"[OK] {p.name}")
    print(f"{ok}/{len(a.files)} fichier(s) importe(s)")
    return 0 if ok == len(a.files) else 1


if __name__ == "__main__":
    sys.exit(main())
