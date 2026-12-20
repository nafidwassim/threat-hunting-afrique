"""Démonstration de bout en bout (mi-parcours), rejouable hors ligne et sans Wazuh.
Chaîne : renseignement -> catégorie -> score par entreprise -> hypothèse ATT&CK (règles) -> chasse sur les logs
synthétiques -> signal d'anomalie. Option --llm : ajoute une hypothèse du LLM local (Ollama) si disponible.
Usage : python scripts/demo_mi_parcours.py [--llm] [--profiles id1,id2] [--items chemin.json]
(--items : autre fichier de renseignements, ex. data/intel/collected/AAAA-MM-JJ_SRC-007.json ; défaut data/intel/go_nogo_items.json)
(--profiles : identifiants de config/profiles/<id>.yaml ; par défaut zellige_bank_ma et harmattan_telecom_ci ;
 pour un profil inédit, déposer son YAML dans config/profiles/ puis le nommer ici)"""
import argparse
import json
import sys
import tempfile
from datetime import date
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from generators import normal_activity
from hunts import offline_eval
from thab import classify, hypotheses
from thab.anomaly import VpnAnomalyModel, parse_vpn
from thab.profile import build_threat_profile, load_profile
from thab.scoring import Scorer, load_config

TODAY = date(2026, 11, 8)
COMPANIES = ["zellige_bank_ma", "harmattan_telecom_ci"]


def title(t):
    print("\n" + "=" * 78 + f"\n{t}\n" + "=" * 78)


def main(use_llm: bool, companies=None, items_path=None):
    global COMPANIES
    if companies:
        COMPANIES = companies
    items = json.loads(Path(items_path or ROOT / "data/intel/go_nogo_items.json").read_text(encoding="utf-8"))
    cfg, model = load_config(), classify.train()
    corpus = [r["title"] + ". " + r["text"] for r in classify.load_dataset()] + [i["text"] for i in items]
    for cid in COMPANIES:
        _p = load_profile(ROOT / f"config/profiles/{cid}.yaml", lenient=True)
        _tp = build_threat_profile(_p)
        print(f"Profil {_p['name']} : secteur {_p['sector']} (module {_tp['sector_module']}), pays {_p['country']}")
        for w in _tp.get("warnings", []):
            print("  [repli] " + w)
        for dflt in _p.get("_defaults", []):
            print("  [valeur par défaut, absente du profil fourni] " + dflt)
    title("ÉTAPE 1 - Renseignement réel -> catégorie -> score -> décision, par entreprise")
    for it in items:
        it["category"] = classify.predict_hybrid(it["title"] + ". " + it["text"], model)
        print(f"\n[{it['id']}] {it['title'][:90]}\n    source {it['source']} | cotation {it['admiralty']} | TLP {it['tlp']} | catégorie {it['category']}")
        for cid in COMPANIES:
            prof = load_profile(ROOT / f"config/profiles/{cid}.yaml", lenient=True)
            tp = build_threat_profile(prof)
            sc = Scorer(prof, tp, cfg, corpus).score(it, TODAY)
            print(f"    {prof['name']:<22} score {sc['score']:>5} -> {sc['action'].upper():<12} (P={sc['P']} F={sc['F']} C={sc['C']})")
            if sc["action"] == "chasse":
                h = hypotheses.propose_rules(it, prof, tp, TODAY)
                print(f"      hypothèse [{h['status']}] : {h['statement'][:110]}")
                print("      ATT&CK    : " + ", ".join(f"{t['id']} {t['name']}" for t in h["techniques"]))
                if use_llm:
                    r = hypotheses.propose_llm(it, prof, tp)
                    print("      LLM local : " + (f"{r['statement'][:100]} {r['techniques']}" if r else "sortie inexploitable (rejetée)"))
    title("ÉTAPE 2 - Chasse sur les journaux synthétiques (attaques injectées)")
    for cid in COMPANIES:
        prof = load_profile(ROOT / f"config/profiles/{cid}.yaml", lenient=True)
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            normal_activity.generate(prof, 14, 21, t / "atk", ["spray", "offhours_vpn"])
            normal_activity.generate(prof, 14, 121, t / "train", [])
            res = offline_eval.evaluate(t / "atk", prof)
            print(f"\n{prof['name']}")
            for k, v in res.items():
                print(f"  {k:<26} alertes {v['alerts']} | rappel {v['recall']} précision {v['precision']}")
            tr = parse_vpn((t / "train/vpn.log").read_text(encoding="utf-8").splitlines())
            te = parse_vpn((t / "atk/vpn.log").read_text(encoding="utf-8").splitlines())
            m = VpnAnomalyModel(seed=0).fit(tr)
            top = max(zip(m.score(te), te), key=lambda x: x[0])
            print(f"  Isolation Forest : événement le plus atypique -> {top[1]['user']} depuis {top[1]['country']} à {top[1]['ts']:%d/%m %H:%M}")
    title("STATUT HONNÊTE")
    print("Données 100 % synthétiques ; Wazuh 4.14.0 : règle 100100 déclenchée par un agent réel, règle HB-03 testée avec wazuh-logtest ; "
          "MISP et DFIR-IRIS déployés, cas IRIS créé avec une alerte fictive (alerte réelle en cours) ; hypothèses = CANDIDATES à valider.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--llm", action="store_true")
    ap.add_argument("--profiles", default="", help="ids de profils séparés par des virgules")
    ap.add_argument("--items", default="", help="fichier JSON de renseignements (défaut : go_nogo_items.json)")
    a = ap.parse_args()
    main(a.llm, [x.strip() for x in a.profiles.split(",") if x.strip()] or None, a.items or None)
