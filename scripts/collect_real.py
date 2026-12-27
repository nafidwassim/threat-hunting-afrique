"""Collecte PASSIVE sur les sources publiques validées par l'encadrant (SRC-007 : CISA KEV et CERT-EU ; SRC-008 : canaux Telegram publics).
Chaque appel passe par le garde-fou thab.sources.require_validated : une source non validée ou avec réserves est refusée.
Sortie : data/intel/collected/<AAAA-MM-JJ>_<source>.json (même schéma que data/intel/go_nogo_items.json)
         + une ligne de journal dans journals/journal_collecte.csv (source, URL, horodatage, SHA-256 de la réponse brute).
SRC-008 : aperçu web t.me/s/<canal> des seuls canaux listés dans config/sources.yaml ; données personnelles masquées avant écriture.
Aucun compte, aucune interaction, aucune donnée personnelle. À lancer depuis votre poste (accès Internet nécessaire).
Usage : python scripts/collect_real.py [--source SRC-007|SRC-008] [--max 30] [--jours 45]"""
from __future__ import annotations
import argparse
import csv
import hashlib
import json
import re
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from thab import sources
from thab.collectors import rss, telegram_public
from thab.darkweb_ingest import mask_personal

KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
CERTEU_URL = "https://cert.europa.eu/publications/security-advisories-rss"
UA = "ProjetPIC-ThreatHunting/1.0 (projet pedagogique, collecte passive)"
MAX_BYTES = 8_000_000
MAX_CHANNELS = 5          # limite fixée par l'encadrant pour SRC-008
RE_CHANNEL = re.compile(r"[A-Za-z]\w{3,31}", re.A)


def fetch(url: str) -> bytes:
    import requests
    r = requests.get(url, headers={"User-Agent": UA}, timeout=30, stream=True)
    r.raise_for_status()
    data = r.raw.read(MAX_BYTES + 1, decode_content=True)
    if len(data) > MAX_BYTES:
        raise ValueError("Réponse trop volumineuse")
    return data


def items_from_kev(raw: bytes, reliability: str, sha: str, since: date, cap: int) -> list[dict]:
    out = []
    for v in json.loads(raw.decode("utf-8")).get("vulnerabilities", []):
        d = v.get("dateAdded", "")
        if not d or date.fromisoformat(d) < since:
            continue
        cve = v.get("cveID", "")
        text = (f"{v.get('vulnerabilityName', '')}. {v.get('shortDescription', '')} Produit : {v.get('vendorProject', '')} {v.get('product', '')}. "
                f"Action requise : {v.get('requiredAction', '')} Utilisée par des rançongiciels : {v.get('knownRansomwareCampaignUse', 'Unknown')}.")
        out.append({"id": f"REAL-KEV-{cve}", "title": f"{cve} : {v.get('vendorProject', '')} {v.get('product', '')} (exploitée activement)",
                    "text": text[:1500], "source": "CISA Known Exploited Vulnerabilities (miroir cisagov/kev-data)", "url": KEV_URL,
                    "published": d, "admiralty": f"{reliability}2", "admiralty_justification": "Catalogue officiel CISA ; faits recoupés par la méthode de la CISA (2).",
                    "tlp": "TLP:CLEAR", "origin": "CTI institutionnelle - flux ouvert", "capture": f"sha256:{sha}",
                    "subject": f"l'exploitation de {cve}"})
    out.sort(key=lambda x: x["published"], reverse=True)
    return out[:cap]


def items_from_certeu(raw: bytes, reliability: str, sha: str, since: date, cap: int) -> list[dict]:
    out = []
    for it in rss.parse(raw.decode("utf-8", errors="replace")):
        if not it["published"] or date.fromisoformat(it["published"]) < since:
            continue
        out.append({"id": f"REAL-CERTEU-{hashlib.sha256(it['url'].encode()).hexdigest()[:10]}", "title": it["title"][:200],
                    "text": it["text"][:1500], "source": "CERT-EU, avis de sécurité", "url": it["url"], "published": it["published"],
                    "admiralty": f"{reliability}2", "admiralty_justification": "CERT gouvernemental européen, avis officiel (2).",
                    "tlp": "TLP:CLEAR", "origin": "CTI institutionnelle - flux ouvert", "capture": f"sha256:{sha}", "subject": it["title"][:100]})
    out.sort(key=lambda x: x["published"], reverse=True)
    return out[:cap]


def items_from_telegram(raw: bytes, channel: str, sha: str, since: date, cap: int) -> list[dict]:
    """Messages d'un canal public. Le texte est masqué AVANT d'être tronqué : rien de brut n'est conservé."""
    out = []
    for m in telegram_public.parse(raw.decode("utf-8", errors="replace")):
        published = m["date"][:10]
        if published and date.fromisoformat(published) < since:
            continue
        text = mask_personal(m["text"])
        num = m["url"].rstrip("/").rsplit("/", 1)[-1]
        num = num if num.isdigit() else hashlib.sha256(m["text"].encode()).hexdigest()[:10]
        it = {"id": f"REAL-TG-{channel}-{num}", "title": text[:120], "text": text[:1500],
              "source": f"Canal Telegram public {channel} (aperçu web, texte masqué)", "url": m["url"] or f"https://t.me/s/{channel}",
              "published": published or date.today().isoformat(), "admiralty": "F6",
              "admiralty_justification": "Source non évaluable (F) ; crédibilité non jugeable (6) : publication non recoupée.",
              "tlp": "TLP:AMBER", "origin": "Canal Telegram public - observation passive", "capture": f"sha256:{sha}",
              "subject": f"une publication du canal Telegram {channel}"}
        if not published:
            it["published_note"] = "Date de collecte : le message n'est pas daté sur l'aperçu web."
        out.append(it)
    out.sort(key=lambda x: x["published"], reverse=True)
    return out[:cap]


def telegram_jobs(src: dict) -> list[tuple]:
    channels = src.get("channels") or []
    if not channels:
        sys.exit("SRC-008 : aucun canal dans config/sources.yaml (liste écrite de l'encadrant attendue). Rien n'est collecté.")
    if len(channels) > MAX_CHANNELS:
        sys.exit(f"SRC-008 : {len(channels)} canaux, {MAX_CHANNELS} au maximum. Rien n'est collecté.")
    for c in channels:
        if not isinstance(c, str) or not RE_CHANNEL.fullmatch(c):
            sys.exit(f"SRC-008 : nom de canal invalide {c!r} (nom seul attendu, sans @ ni URL). Rien n'est collecté.")
    return [(f"Telegram:{c}", f"https://t.me/s/{c}", lambda c=c: telegram_public.fetch_raw(c),
             lambda raw, sha, since, cap, c=c: items_from_telegram(raw, c, sha, since, cap)) for c in channels]


def feed_jobs(src: dict) -> list[tuple]:
    rel = src["reliability"]
    return [(name, url, lambda url=url: fetch(url), lambda raw, sha, since, cap, fn=fn: fn(raw, rel, sha, since, cap))
            for name, url, fn in (("CISA-KEV", KEV_URL, items_from_kev), ("CERT-EU", CERTEU_URL, items_from_certeu))]


def main(argv: list[str] | None = None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", default="SRC-007")
    ap.add_argument("--max", type=int, default=30)
    ap.add_argument("--jours", type=int, default=45)
    a = ap.parse_args(argv)
    src = sources.require_validated(a.source)          # lève SourceNotValidated si refusée
    builders = {"SRC-007": feed_jobs, "SRC-008": telegram_jobs}
    if a.source not in builders:
        sys.exit("Ce script ne sait collecter que SRC-007 (CISA KEV et CERT-EU) et SRC-008 (canaux Telegram publics).")
    jobs = builders[a.source](src)
    since = date.today() - timedelta(days=a.jours)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    all_items, log = [], []
    for name, url, get, build in jobs:
        try:
            raw = get()
        except Exception as e:
            print(f"[ECHEC] {name} : {type(e).__name__} {e}")
            continue
        sha = hashlib.sha256(raw).hexdigest()
        its = build(raw, sha, since, a.max)
        print(f"[OK] {name} : {len(its)} élément(s) depuis {since}, SHA-256 {sha[:12]}…")
        all_items += its
        log.append([now, a.source, name, url, sha, len(its)])
    if not log:
        sys.exit("Aucun élément collecté.")
    # toute requête aboutie est tracée, même si aucun élément n'est retenu
    jr = ROOT / "journals/journal_collecte.csv"
    new = not jr.exists()
    jr.parent.mkdir(parents=True, exist_ok=True)
    with open(jr, "a", encoding="utf-8", newline="") as h:
        w = csv.writer(h, lineterminator="\n")
        if new:
            w.writerow(["horodatage_utc", "source", "flux", "url", "sha256_reponse", "nb_elements"])
        w.writerows(log)
    if not all_items:
        sys.exit("Aucun élément collecté.")
    out = ROOT / "data/intel/collected"
    out.mkdir(parents=True, exist_ok=True)
    f = out / f"{date.today().isoformat()}_{a.source}.json"
    f.write_text(json.dumps(all_items, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Écrit : {f.relative_to(ROOT)} ({len(all_items)} éléments) ; journal : {jr.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
