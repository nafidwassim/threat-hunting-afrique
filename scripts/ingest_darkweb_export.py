"""Ingestion d'un export TEXTE de collecte, côté normal (SANS Tor).

Usage : python scripts/ingest_darkweb_export.py export.txt [--source SRC-010|SRC-008]

L'export est un fichier .txt copié à la main depuis la VM Whonix (texte seulement, jamais de fichier).
Le script :
 1. refuse de tourner si la source n'est pas validée par l'encadrant (voir « Garde-fous ») ;
 2. masque e-mails, numéros de téléphone et de carte, pseudos (regex) et remplace les adresses .onion par un repère ;
 3. calcule le SHA-256 du fichier d'origine ;
 4. extrait les indicateurs (thab/ioc.py) sur le texte masqué ;
 5. écrit une ligne dans journals/journal_collecte.csv (SHA-256, nombre d'éléments, aucune URL) ;
 6. écrit les éléments pour scripts/score_collected.py ;
 7. n'écrit rien de brut : le texte d'origine n'est jamais copié ni affiché.

Sorties : data/raw/darkweb/ (dossier ignoré par git : .gitignore contient data/raw/, donc `git add -A` ne l'emporte pas).
Seule la ligne de journal, sans contenu, est faite pour être versionnée.

Garde-fous
 - SRC-008 (Telegram public, clearnet) : thab.sources.require_validated doit passer (réserves levées) et la liste
   des canaux validés ne doit pas être vide.
 - SRC-010 (.onion) : require_validated refuse TOUJOURS une source Tor, car le code du dépôt ne collecte jamais
   par Tor. Ce script ne collecte rien, il lit un export déjà produit à la main. Il exige donc, à la place :
   statut « validated » dans config/sources.yaml ET, dans journals/journal_collecte_darkweb.csv, une dernière ligne
   dont validation_encadrant est renseignée et sans contenu illicite signalé. Sans cela : STOP.

Limite : le masquage par regex est un filet, pas une garantie. Relire le résultat avant tout partage.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from datetime import date, datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from thab import admiralty, ioc, sources, tlp  # noqa: E402
from thab.sources import SourceNotValidated  # noqa: E402

ALLOWED_SOURCES = ("SRC-008", "SRC-010")
MAX_BYTES = 2_000_000
MAX_ITEMS = 200
MIN_BLOCK = 40
ITEM_TEXT_MAX = 1200
DEFAULT_OUT = ROOT / "data" / "raw" / "darkweb"
JOURNAL = ROOT / "journals" / "journal_collecte.csv"
SESSION_JOURNAL = ROOT / "journals" / "journal_collecte_darkweb.csv"
JOURNAL_HEADER = ["horodatage_utc", "source", "flux", "url", "sha256_reponse", "nb_elements"]

# ---- Masquage ---------------------------------------------------------------------------------------------------
_DOT = r"(?:\.|\[\.\]|\(\.\)|\[dot\]|\(dot\))"
_AT = r"(?:@|\[@\]|\(@\)|\[at\]|\(at\))"
RE_MAIL = re.compile(rf"[A-Za-z0-9._%+\-]+ ?{_AT} ?(?:[A-Za-z0-9\-]+{_DOT})+[A-Za-z]{{2,24}}", re.I)
RE_ONION = re.compile(r"\b[a-z2-7]{16,56}(?:\.|\[\.\])onion\b", re.I)
RE_PHONE_INTL = re.compile(r"(?<![\w.])(?:\+|00)\d{1,3}(?:[ .\-]?\(?\d{1,4}\)?){2,6}(?!\d)")
RE_PHONE_NAT = re.compile(r"(?<![\w.:/\-])0\d(?:[ .\-]?\d{2}){4}(?!\d)")
RE_PHONE_NAT2 = re.compile(r"(?<![\w.:/\-])0\d{2,3}[ .\-]?\d{3}[ .\-]?\d{3,4}(?!\d)")
RE_CARD = re.compile(r"(?<![\w.])(?:\d{4}[ \-]){3}\d{1,7}(?!\d)")
RE_HANDLE = re.compile(r"(?<![\w@./\-])@[A-Za-z0-9_]{3,32}\b")
RE_LABEL = re.compile(r"\b(pseudo|username|user|nick(?:name)?|handle|alias|author|auteur|vendor|vendeur|seller|poster"
                      r"|admin|moderator)(\s*[:=]\s*)([^\s,;|]+?)(?=[.,;:!?]*(?:\s|$|\|))", re.I)
# Éléments à ne jamais abîmer : ce sont les indicateurs qu'on veut garder (URL, IP, CVE, empreintes).
_PROTECTED = re.compile("|".join([
    r"hxxps?://[^\s\"'<>)\]]+", ioc.RE_URL.pattern,
    r"\b\d{1,3}(?:\[\.\]|\(\.\))\d{1,3}(?:(?:\[\.\]|\(\.\))\d{1,3}){2}\b",
    ioc.RE_IPV4.pattern, ioc.RE_CVE.pattern, ioc.RE_SHA256.pattern, ioc.RE_SHA1.pattern, ioc.RE_MD5.pattern,
]), re.I)


def _mask_segment(seg: str, counts: dict[str, int]) -> str:
    def _num(label: str, lo: int, hi: int, repl: str):
        def f(m: re.Match) -> str:
            if lo <= len(re.sub(r"\D", "", m.group(0))) <= hi:
                counts[label] += 1
                return repl
            return m.group(0)
        return f

    def _label(m: re.Match) -> str:
        if m.group(3).startswith("["):
            return m.group(0)
        counts["pseudos"] += 1
        return f"{m.group(1)}{m.group(2)}[PSEUDO]"

    def _handle(_m: re.Match) -> str:
        counts["pseudos"] += 1
        return "[PSEUDO]"

    seg = RE_CARD.sub(_num("cartes", 13, 19, "[CARTE]"), seg)
    for rx in (RE_PHONE_INTL, RE_PHONE_NAT, RE_PHONE_NAT2):
        seg = rx.sub(_num("telephones", 8, 15, "[TEL]"), seg)
    seg = RE_LABEL.sub(_label, seg)
    return RE_HANDLE.sub(_handle, seg)


def mask(text: str) -> tuple[str, dict[str, int]]:
    """Retourne (texte masqué, compteurs). Échoue (ValueError) si un e-mail ou un @pseudo reste visible."""
    counts = {"emails": 0, "telephones": 0, "cartes": 0, "pseudos": 0, "onion": 0}

    def _mail(_m: re.Match) -> str:
        counts["emails"] += 1
        return "[EMAIL]"

    def _onion(m: re.Match) -> str:
        counts["onion"] += 1
        return "ONION_" + hashlib.sha256(re.sub(r"\[\.\]", ".", m.group(0)).lower().encode()).hexdigest()[:8]

    text = RE_MAIL.sub(_mail, text)
    text = RE_ONION.sub(_onion, text)
    out, pos = [], 0
    for m in _PROTECTED.finditer(text):
        out.append(_mask_segment(text[pos:m.start()], counts))
        out.append(m.group(0))
        pos = m.end()
    out.append(_mask_segment(text[pos:], counts))
    masked = "".join(out)
    if RE_MAIL.search(masked) or ioc.extract(masked)["emails"] or RE_HANDLE.search(masked) or RE_ONION.search(masked):
        raise ValueError("Masquage incomplet : rien n'est écrit.")
    return masked, counts


# ---- Garde-fous -------------------------------------------------------------------------------------------------
def require_session_validation(path: Path) -> None:
    """Dernière ligne du journal dark web : validation de l'encadrant renseignée, aucun contenu illicite signalé."""
    if not path.exists():
        raise SourceNotValidated(f"Journal de collecte dark web introuvable ({path.name}) : STOP.")
    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        raise SourceNotValidated("Journal de collecte dark web vide : aucune session préparée. STOP.")
    last = rows[-1]
    if not (last.get("validation_encadrant") or "").strip():
        raise SourceNotValidated("La dernière session du journal n'a pas de validation de l'encadrant. STOP.")
    if (last.get("contenu_illicite_rencontre") or "").strip().upper().startswith("OUI"):
        raise SourceNotValidated("Contenu illicite signalé pour la dernière session : arrêt, prévenir l'encadrant.")


def check_source(source_id: str, registry: dict | None = None, session_journal: Path | None = None) -> dict:
    if source_id not in ALLOWED_SOURCES:
        raise SourceNotValidated(f"Source non prévue pour ce script : {source_id} (autorisées : {', '.join(ALLOWED_SOURCES)})")
    reg = sources.load() if registry is None else registry
    entry = reg.get(source_id)
    if entry is None:
        raise SourceNotValidated(f"Source inconnue : {source_id}")
    if entry.get("access") == "tor":
        if not str(entry.get("validation_status", "")).startswith("validated"):
            raise SourceNotValidated(f"{source_id} n'est pas validée (statut : {entry.get('validation_status')}).")
        require_session_validation(session_journal or SESSION_JOURNAL)
        return entry
    entry = sources.require_validated(source_id, reg)
    if not entry.get("channels"):
        raise SourceNotValidated(f"{source_id} : la liste des canaux validés par l'encadrant est vide. STOP.")
    return entry


# ---- Lecture, éléments, journal ---------------------------------------------------------------------------------
def read_export(path: Path) -> tuple[str, str]:
    if path.suffix.lower() != ".txt":
        raise ValueError("Seul un export texte (.txt) est accepté : jamais de fichier d'origine.")
    raw = path.read_bytes()
    if len(raw) > MAX_BYTES:
        raise ValueError(f"Export trop volumineux (> {MAX_BYTES} octets).")
    if b"\x00" in raw:
        raise ValueError("Le fichier contient des octets nuls : ce n'est pas du texte.")
    return hashlib.sha256(raw).hexdigest(), raw.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")


def split_blocks(masked: str) -> list[str]:
    blocks, cur = [], []
    for line in masked.splitlines():
        s = line.strip()
        if s.startswith("#"):
            continue
        if not s or re.fullmatch(r"[-=*_]{3,}", s):
            if cur:
                blocks.append(" ".join(cur))
                cur = []
            continue
        cur.append(s)
    if cur:
        blocks.append(" ".join(cur))
    return [b for b in blocks if len(b) >= MIN_BLOCK][:MAX_ITEMS]


def build_items(blocks: list[str], entry: dict, sha: str, today: date) -> list[dict]:
    rel = str(entry.get("reliability", "F"))
    admiralty.parse(f"{rel}6")  # valide la lettre de fiabilité du registre
    level = tlp.DEFAULT_BY_SOURCE_TYPE.get(entry.get("type", ""), "TLP:AMBER+STRICT")  # inconnu -> le plus restrictif
    items = []
    for n, b in enumerate(blocks, 1):
        title = re.split(r"(?<=[.!?:])\s", b, maxsplit=1)[0][:120]
        items.append({
            "id": f"DW-{sha[:8]}-{n:03d}", "title": title, "text": b[:ITEM_TEXT_MAX],
            "source": f"{entry['name']} (export manuel, texte masqué)", "url": "", "published": today.isoformat(),
            "published_note": "Date d'ingestion : la date de publication d'origine n'est pas conservée.",
            "admiralty": f"{rel}6",
            "admiralty_justification": "Source non évaluable (F) ; crédibilité non jugeable (6) : observation passive non recoupée.",
            "tlp": level, "origin": "Observation passive (export texte masqué)", "capture": f"sha256:{sha}",
            "subject": title[:100]})
    return items


def journal_row(path: Path, source_id: str, sha: str, nb: int, now: datetime) -> bool:
    """Ajoute la ligne sauf si ce même export (source + SHA-256) y figure déjà. Retourne True si écrite."""
    rows = []
    if path.exists():
        with open(path, newline="", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
    if any(r.get("source") == source_id and r.get("sha256_reponse") == sha for r in rows):
        return False
    new = not path.exists() or path.stat().st_size == 0
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f, lineterminator="\n")
        if new:
            w.writerow(JOURNAL_HEADER)
        w.writerow([now.strftime("%Y-%m-%dT%H:%M:%SZ"), source_id, "export-manuel-txt", "", sha, nb])
    return True


def ingest(export: Path, source_id: str = "SRC-010", *, registry: dict | None = None, out_dir: Path | None = None,
           journal: Path | None = None, session_journal: Path | None = None, today: date | None = None,
           now: datetime | None = None) -> dict:
    entry = check_source(source_id, registry, session_journal)  # d'abord : aucune lecture si la source n'est pas validée
    today, now = today or date.today(), now or datetime.now(timezone.utc)
    sha, text = read_export(Path(export))
    masked, counts = mask(text)
    blocks = split_blocks(masked)
    items = build_items(blocks, entry, sha, today)
    iocs = ioc.extract(masked)
    iocs.pop("emails", None)  # toujours vide après masquage
    out = Path(out_dir or DEFAULT_OUT)
    out.mkdir(parents=True, exist_ok=True)
    base = f"{today.isoformat()}_{source_id}_{sha[:8]}"
    items_file, iocs_file = out / f"{base}.json", out / f"{base}_iocs.json"
    items_file.write_text(json.dumps(items, ensure_ascii=False, indent=2), encoding="utf-8")
    iocs_file.write_text(json.dumps(
        {"source": source_id, "capture": f"sha256:{sha}", "iocs": [{"type": k, "value": v} for k, v in ioc.flatten(iocs)]},
        ensure_ascii=False, indent=2), encoding="utf-8")
    logged = journal_row(Path(journal or JOURNAL), source_id, sha, len(items), now)
    return {"sha256": sha, "items": len(items), "masked": counts, "ioc_counts": {k: len(v) for k, v in iocs.items() if v},
            "items_file": items_file, "iocs_file": iocs_file, "journal_written": logged}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Ingestion d'un export texte de collecte (masquage, IOC, journal).")
    ap.add_argument("export", help="fichier .txt copié depuis la VM Whonix")
    ap.add_argument("--source", default="SRC-010", choices=ALLOWED_SOURCES,
                    help="source de l'export (défaut SRC-010 : la plus stricte)")
    ap.add_argument("--out-dir", default=str(DEFAULT_OUT), help="dossier de sortie (défaut : data/raw/darkweb, ignoré par git)")
    ap.add_argument("--registry", help="registre de sources alternatif (tests)")
    ap.add_argument("--journal", help="journal de collecte alternatif (tests)")
    ap.add_argument("--session-journal", help="journal dark web alternatif (tests)")
    a = ap.parse_args(argv)
    try:
        res = ingest(Path(a.export), a.source, registry=sources.load(Path(a.registry)) if a.registry else None,
                     out_dir=Path(a.out_dir), journal=Path(a.journal) if a.journal else None,
                     session_journal=Path(a.session_journal) if a.session_journal else None)
    except SourceNotValidated as e:
        print(f"REFUSÉ : {e}", file=sys.stderr)
        return 2
    except (ValueError, OSError) as e:
        print(f"ERREUR : {e}", file=sys.stderr)
        return 1
    print(f"SHA-256 de l'export : {res['sha256']}")
    print(f"{res['items']} élément(s) ; masqué : {res['masked']} ; indicateurs : {res['ioc_counts']}")
    print(f"Éléments : {res['items_file']}\nIndicateurs : {res['iocs_file']}")
    print("Journal : ligne ajoutée" if res["journal_written"] else "Journal : cet export y figure déjà, rien ajouté")
    print(f"Suite : python scripts/score_collected.py {res['items_file']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
