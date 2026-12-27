"""Collecte SRC-008 (canaux Telegram publics). Canal et messages FICTIFS (tests/fixtures/telegram_canal_fictif.html), jamais le réseau."""
import csv
import hashlib
import json
import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
import collect_real  # noqa: E402
from thab import sources  # noqa: E402
from thab.collectors import telegram_public  # noqa: E402
from thab.darkweb_ingest import mask_personal  # noqa: E402

RAW = (ROOT / "tests/fixtures/telegram_canal_fictif.html").read_bytes()
SHA = hashlib.sha256(RAW).hexdigest()
PII = ["jean.dupont", "vendeur_fictif", "12 34 56 78"]


class _Today(date):
    @classmethod
    def today(cls):
        return cls(2026, 12, 27)


class _Response:
    content = RAW

    def raise_for_status(self):
        pass


@pytest.fixture
def lab(tmp_path, monkeypatch):
    """Registre fictif, dossier de sortie temporaire, réseau remplacé par la page fictive. Renvoie (réglage du registre, URL appelées)."""
    calls = []
    src = {"id": "SRC-008", "name": "Telegram (test)", "access": "clearnet", "reliability": "F",
           "validation_status": "validated_by_supervisor (fictif)", "pending_conditions": [], "channels": ["canal_fictif"]}

    def get(url, **kw):
        calls.append(url)
        return _Response()
    monkeypatch.setattr("requests.get", get)
    monkeypatch.setattr(sources, "load", lambda path=None: {"SRC-008": src})
    monkeypatch.setattr(collect_real, "ROOT", tmp_path)
    monkeypatch.setattr(collect_real, "date", _Today)
    return src, calls


def _items(tmp_path):
    return json.loads((tmp_path / "data/intel/collected/2026-12-27_SRC-008.json").read_text(encoding="utf-8"))


def test_each_message_keeps_its_own_date_and_link():
    m = telegram_public.parse(RAW.decode("utf-8"))
    assert [(x["url"].rsplit("/", 1)[-1], x["date"][:10]) for x in m] == [("101", "2026-12-20"), ("102", "2026-12-22"), ("90", "2025-01-01")]
    assert "CVE-2026-0001 le" in m[0]["text"] and "Citation" not in m[1]["text"]


def test_collect_writes_masked_items_and_journal(lab, tmp_path):
    _, calls = lab
    collect_real.main(["--source", "SRC-008", "--max", "30"])
    assert calls == ["https://t.me/s/canal_fictif"]
    items = _items(tmp_path)
    assert [(i["id"], i["published"]) for i in items] == [("REAL-TG-canal_fictif-102", "2026-12-22"), ("REAL-TG-canal_fictif-101", "2026-12-20")]
    ref = json.loads((ROOT / "data/intel/collected/2026-12-20_SRC-007.json").read_text(encoding="utf-8"))[0]
    for i in items:
        assert set(ref) <= set(i), "même format que SRC-007"
        assert i["admiralty"] == "F6" and i["tlp"] == "TLP:AMBER" and i["capture"] == f"sha256:{SHA}"
    assert "CVE-2026-0001" in items[1]["text"] and "2026-12-20" in items[1]["text"] and "198.51.100.23" in items[1]["text"]
    rows = list(csv.DictReader(open(tmp_path / "journals/journal_collecte.csv", encoding="utf-8")))
    assert len(rows) == 1 and rows[0]["source"] == "SRC-008" and rows[0]["sha256_reponse"] == SHA and rows[0]["nb_elements"] == "2"
    written = "".join(p.read_text(encoding="utf-8") for p in tmp_path.rglob("*") if p.is_file())
    assert not [x for x in PII if x in written]


def test_max_applies_per_channel_and_empty_run_is_journaled(lab, tmp_path):
    collect_real.main(["--source", "SRC-008", "--max", "1"])
    assert len(_items(tmp_path)) == 1
    with pytest.raises(SystemExit):
        collect_real.main(["--source", "SRC-008", "--jours", "1"])
    rows = list(csv.DictReader(open(tmp_path / "journals/journal_collecte.csv", encoding="utf-8")))
    assert [r["nb_elements"] for r in rows] == ["1", "0"]


@pytest.mark.parametrize("change, error", [
    ({"channels": []}, SystemExit),
    ({"channels": [f"canal_{n}" for n in range(6)]}, SystemExit),
    ({"channels": ["https://t.me/s/canal_fictif"]}, SystemExit),
    ({"channels": ["@canal_fictif"]}, SystemExit),
    ({"pending_conditions": ["liste à valider"]}, sources.SourceNotValidated),
    ({"validation_status": "proposed"}, sources.SourceNotValidated),
])
def test_refusals_send_no_request_and_write_nothing(lab, tmp_path, change, error):
    src, calls = lab
    src.update(change)
    with pytest.raises(error):
        collect_real.main(["--source", "SRC-008"])
    assert calls == [] and not list(tmp_path.iterdir())


@pytest.mark.parametrize("text, expected", [
    ("CVE-2024-3400 vu le 2026-12-01", "CVE-2024-3400 vu le 2026-12-01"),
    ("198.51.100.7 203.0.113.9", "198.51.100.7 203.0.113.9"),
    ("06.39.98.12.34", "[TEL]"),
    ("+212 6 12 34 56 78 / 06 39 98 12 34", "[TEL] / [TEL]"),
    ("https://wa.me/212612345678", "https://wa.me/[TEL]"),
    ("https://t.me/vendeur_fictif et @vendeur_fictif", "https://t.me/[PSEUDO] et [PSEUDO]"),
    ("contact[at]example[.]net", "[EMAIL]"),
])
def test_mask_personal(text, expected):
    assert mask_personal(text) == expected


def test_validated_list_gives_one_public_preview_url_per_channel():
    src = sources.load()["SRC-008"]
    assert [j[1] for j in collect_real.telegram_jobs(src)] == [f"https://t.me/s/{c}" for c in src["channels"]]


def test_amber_outputs_are_ignored_by_git():
    if not (ROOT / ".git").exists():
        pytest.skip("hors dépôt git")
    for s in ("SRC-008", "SRC-010"):
        assert subprocess.run(["git", "check-ignore", "-q", f"data/intel/collected/2026-12-27_{s}.json"], cwd=ROOT).returncode == 0
