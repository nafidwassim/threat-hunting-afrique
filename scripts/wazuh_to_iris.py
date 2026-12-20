"""Cree un cas DFIR-IRIS a partir des alertes Wazuh de la regle 100100.
Usage :
  docker exec NOM_MANAGER cat /var/ossec/logs/alerts/alerts.json | python scripts/wazuh_to_iris.py --url https://localhost --key CLE
  python scripts/wazuh_to_iris.py --url https://localhost --key CLE --demo
Teste le 2026-12-19 contre DFIR-IRIS v2.4.29 (Docker, port 8444) avec --demo : cas cree.
Teste le 2026-12-20 sur un fichier de 5 alertes reelles de la regle 100100 (agent moncef-linux01) : cas cree.
Non teste : lecture directe de alerts.json du manager avec docker exec.
"""
import argparse
import json
import ssl
import sys
import urllib.error
import urllib.request

RULE_ID = "100100"
DEMO = {"rule": {"id": RULE_ID, "description": "HB-01 password spraying (demo)", "mitre": {"id": ["T1110.003"]}},
        "data": {"srcip": "198.51.100.23"}, "agent": {"name": "demo"}, "timestamp": "2026-12-14T10:00:00"}


def create_case(url, key, alert, customer):
    srcip = alert.get("data", {}).get("srcip", "?")
    body = {
        "case_name": f"[HB-01] Password spraying depuis {srcip}",
        "case_description": json.dumps(alert, ensure_ascii=False, indent=2)[:4000],
        "case_customer": customer,
        "case_soc_id": f"wazuh-{alert.get('id', alert.get('timestamp', 'n/a'))}",
    }
    req = urllib.request.Request(url.rstrip("/") + "/manage/cases/add", data=json.dumps(body).encode(),
                                 headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"}, method="POST")
    ctx = ssl._create_unverified_context()  # certificat auto-signe en local
    with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
        return json.loads(r.read().decode())


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--url", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--customer", type=int, default=1)
    ap.add_argument("--demo", action="store_true")
    ap.add_argument("--max", type=int, default=3, help="nombre maximal de cas crees")
    a = ap.parse_args()
    alerts = [DEMO] if a.demo else []
    if not a.demo:
        sys.stdin.reconfigure(encoding="utf-8-sig", errors="replace")
        for line in sys.stdin:
            try:
                al = json.loads(line)
            except ValueError:
                continue
            if str(al.get("rule", {}).get("id")) == RULE_ID:
                alerts.append(al)
    if not alerts:
        print("Aucune alerte 100100 trouvee.")
        return 1
    for al in alerts[-a.max:]:
        try:
            res = create_case(a.url, a.key, al, a.customer)
            print("[OK]", json.dumps(res, ensure_ascii=False)[:300])
        except urllib.error.HTTPError as e:
            print("[ECHEC] HTTP", e.code, e.read().decode(errors="replace")[:1000])
            return 1
        except Exception as e:
            print("[ECHEC]", type(e).__name__, e)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
