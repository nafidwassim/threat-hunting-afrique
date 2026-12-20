"""Score un fichier de renseignements collectés pour un ou plusieurs profils et affiche un RÉSUMÉ lisible.
Usage : python scripts/score_collected.py data/intel/collected/AAAA-MM-JJ_SRC-007.json [--profiles id1,id2] [--top 5]
Sortie : répartition chasse / surveillance / archivage par profil, puis les éléments les mieux classés avec leurs correspondances."""
import argparse
import json
import sys
from collections import Counter
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from thab import classify
from thab.profile import build_threat_profile, load_profile
from thab.scoring import Scorer, load_config

DEFAULT = ["zellige_bank_ma", "harmattan_telecom_ci", "test_inedit_sante_ke"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("items")
    ap.add_argument("--profiles", default=",".join(DEFAULT))
    ap.add_argument("--top", type=int, default=5)
    a = ap.parse_args()
    items = json.loads(Path(a.items).read_text(encoding="utf-8"))
    cfg, model = load_config(), classify.train()
    corpus = [r["title"] + ". " + r["text"] for r in classify.load_dataset()] + [i["text"] for i in items]
    for it in items:
        it["category"] = classify.predict_hybrid(it["title"] + ". " + it["text"], model)
    print(f"{len(items)} renseignements ; catégories : {dict(Counter(i['category'] for i in items))}")
    for pid in [p.strip() for p in a.profiles.split(",") if p.strip()]:
        prof = load_profile(ROOT / f"config/profiles/{pid}.yaml", lenient=True)
        sc = Scorer(prof, build_threat_profile(prof), cfg, corpus)
        res = sorted(((sc.score(i, date.today()), i) for i in items), key=lambda x: -x[0]["score"])
        c = Counter(r["action"] for r, _ in res)
        matched = sum(1 for r, _ in res if r["detail"]["hits"])
        print(f"\n== {prof['name']} : chasse {c['chasse']} | surveillance {c['surveillance']} | archivage {c['archivage']} | "
              f"{matched} élément(s) avec correspondance explicite au profil")
        for r, i in res[:a.top]:
            print(f"  {r['score']:>5} {r['action'].upper():<12} {i['title'][:70]}  {r['detail']['hits'] or ''}")


if __name__ == "__main__":
    main()
