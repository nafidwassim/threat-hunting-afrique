"""Cree un cas DFIR-IRIS a partir des alertes Wazuh de la regle 100100.
Usage :
  docker exec NOM_MANAGER cat /var/ossec/logs/alerts/alerts.json | python scripts/wazuh_to_iris.py --url https://localhost --key CLE
  python scripts/wazuh_to_iris.py --url https://localhost --key CLE --demo
Teste le 2026-12-19 contre DFIR-IRIS v2.4.29 (Docker, port 8444) avec --demo : cas cree.
Teste le 2026-12-20 sur un fichier de 5 alertes reelles de la regle 100100 (agent moncef-linux01) : cas cree.
Non teste : lecture directe de alerts.json du manager avec docker exec.
Version du 2026-12-20 (non testee contre IRIS) : le niveau et l'horodatage de l'alerte sont ajoutes au nom et aux
etiquettes du cas ; les alertes deja transformees en cas (meme SOC ID) sont ignorees si la liste des cas est lisible ;
option --dry-run pour afficher sans rien creer. La severite native du cas IRIS n'est pas renseignee.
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


def soc_id(alert):
    return f"wazuh-{alert.get('id', alert.get('timestamp', 'n/a'))}"


def _call(url, key, path, body=None):
    req = urllib.request.Request(url.rstrip("/") + path, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
                                 method="GET" if body is None else "POST")
    with urllib.request.urlopen(req, context=ssl._create_unverified_context(), timeout=30) as r:  # certificat auto-signe en local
        return json.loads(r.read().decode())


def existing_soc_ids(url, key):
    """SOC ID des cas deja presents ; ensemble vide si la liste n'est pas lisible."""
    try:
        data = _call(url, key, "/manage/cases/list").get("data", [])
        return {str(c.get("case_soc_id")) for c in data if isinstance(c, dict)}
    except Exception as e:
        print("[AVERTISSEMENT] liste des cas illisible, pas de controle des doublons :", type(e).__name__, e)
        return set()


def create_case(url, key, alert, customer):
    srcip = alert.get("data", {}).get("srcip", "?")
    level = alert.get("rule", {}).get("level", "?")
    body = {
        "case_name": f"[HB-01] Password spraying depuis {srcip} (niveau {level}, {str(alert.get('timestamp', ''))[:19]})",
        "case_tags": f"HB-01,T1110.003,wazuh-niveau-{level}",
        "case_description": json.dumps(alert, ensure_ascii=False, indent=2)[:4000],
        "case_customer": customer,
        "case_soc_id": soc_id(alert),
    }
    return _call(url, key, "/manage/cases/add", body)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--url", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--customer", type=int, default=1)
    ap.add_argument("--demo", action="store_true")
    ap.add_argument("--dry-run", action="store_true", help="affiche les cas qui seraient crees, sans rien envoyer")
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
    deja = set() if a.dry_run else existing_soc_ids(a.url, a.key)
    for al in alerts[-a.max:]:
        if a.dry_run:
            print("[DRY-RUN]", soc_id(al), al.get("data", {}).get("srcip"), al.get("rule", {}).get("level"))
            continue
        if soc_id(al) in deja:
            print("[IGNORE] cas deja cree pour", soc_id(al))
            continue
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
