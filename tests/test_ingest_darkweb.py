"""Tests du script d'ingestion des exports de collecte. Toutes les données sont FICTIVES (tests/fixtures/export_fictif_darkweb.txt)."""
import csv
import hashlib
import json
import shutil
import subprocess
import sys
from datetime import date, datetime, timezone
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import ingest_darkweb_export as ing  # noqa: E402
from thab.sources import SourceNotValidated  # noqa: E402

FIXTURE = ROOT / "tests/fixtures/export_fictif_darkweb.txt"
ONION = "exemplefictifexemplefictifexemplefictifexemplefictifexem.onion"
HASH = hashlib.sha256(b"fictif").hexdigest()
# Tout ce qui doit disparaître des sorties (données personnelles fictives de la fixture)
PII = ["jean.dupont@example.org", "vendeur.fictif@example.net", "contact[at]example[.]net", "example[.]net",
       "+33 1 99 00 12 34", "99 00 12 34", "06 39 98 12 34", "202-555-0143", "@fictif_vendeur", "Zorglub_fictif",
       "Neon_fictif", "4000 0000 0000 0002", ONION, "exemplefictif"]
TODAY, NOW = date(2026, 12, 21), datetime(2026, 12, 21, 20, 30, tzinfo=timezone.utc)


def _source(**kw):
    base = {"name": "Source de test", "type": "darkweb_onion", "access": "tor", "reliability": "F",
            "validation_status": "validated_by_supervisor (2026-12-07)", "pending_conditions": []}
    base.update(kw)
    return base


def _registry(tmp_path, **overrides):
    reg = {"SRC-010": _source(id="SRC-010"),
           "SRC-008": _source(id="SRC-008", type="telegram_public", access="clearnet", channels=[{"name": "fictif"}])}
    for k, v in overrides.items():
        reg[k].update(v)
    return reg


def _session(tmp_path, validation="2026-12-21, message de l'encadrant (fictif)", illicite="non"):
    p = tmp_path / "session.csv"
    with open(p, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["horodatage", "membre", "objectif", "sources_consultees", "environnement", "validation_encadrant",
                    "constats", "contenu_illicite_rencontre"])
        w.writerow(["2026-12-21T20:00:00+00:00", "Test", "Test", "SRC-010", "Whonix Workstation", validation, "", illicite])
    return p


def _run(tmp_path, source="SRC-010", registry=None, session=None, export=FIXTURE):
    return ing.ingest(export, source, registry=registry or _registry(tmp_path), out_dir=tmp_path / "out",
                      journal=tmp_path / "journal.csv", session_journal=session or _session(tmp_path), today=TODAY, now=NOW)


def _all_output_text(tmp_path):
    return "\n".join(p.read_text(encoding="utf-8") for p in (tmp_path / "out").glob("*"))


# ---- Garde-fous -------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("source,overrides", [
    ("SRC-010", {"SRC-010": {"validation_status": "proposed"}}),
    ("SRC-008", {"SRC-008": {"validation_status": "proposed"}}),
    ("SRC-008", {"SRC-008": {"pending_conditions": ["Réserve : liste des canaux à valider"]}}),
    ("SRC-008", {"SRC-008": {"channels": []}}),
])
def test_refuse_source_non_validee_sans_rien_ecrire(tmp_path, source, overrides):
    with pytest.raises(SourceNotValidated):
        _run(tmp_path, source, registry=_registry(tmp_path, **overrides))
    assert not (tmp_path / "out").exists() and not (tmp_path / "journal.csv").exists()


@pytest.mark.parametrize("validation,illicite", [("", "non"), ("   ", "non"), ("2026-12-21, ok", "OUI - arrêt immédiat")])
def test_srg_010_exige_la_validation_de_session(tmp_path, validation, illicite):
    with pytest.raises(SourceNotValidated):
        _run(tmp_path, session=_session(tmp_path, validation, illicite))
    assert not (tmp_path / "out").exists()


def test_srg_010_refuse_sans_journal_ou_journal_vide(tmp_path):
    with pytest.raises(SourceNotValidated):
        _run(tmp_path, session=tmp_path / "absent.csv")
    vide = tmp_path / "vide.csv"
    vide.write_text("horodatage,membre,objectif,sources_consultees,environnement,validation_encadrant,constats,"
                    "contenu_illicite_rencontre\n", encoding="utf-8")
    with pytest.raises(SourceNotValidated):
        _run(tmp_path, session=vide)


def test_source_non_prevue_refusee(tmp_path):
    with pytest.raises(SourceNotValidated):
        ing.check_source("SRC-007", _registry(tmp_path))


def test_registre_reel_refuse_aujourdhui_src_008_et_le_journal_reel_vide_refuse_src_010():
    # État du dépôt : réserves non levées et aucune session validée -> le script doit refuser.
    with pytest.raises(SourceNotValidated):
        ing.check_source("SRC-008")
    if len(list(csv.DictReader(open(ROOT / "journals/journal_collecte_darkweb.csv", encoding="utf-8")))) == 0:
        with pytest.raises(SourceNotValidated):
            ing.check_source("SRC-010")


@pytest.mark.parametrize("nom,contenu", [("export.csv", b"a,b\n"), ("export.txt", b"texte\x00binaire"),
                                          ("export.txt", b"x" * (ing.MAX_BYTES + 1))])
def test_refuse_fichier_non_texte_ou_trop_gros(tmp_path, nom, contenu):
    f = tmp_path / nom
    f.write_bytes(contenu)
    with pytest.raises(ValueError):
        _run(tmp_path, export=f)


# ---- Masquage, indicateurs, journal -----------------------------------------------------------------------------
def test_aucune_donnee_personnelle_en_sortie(tmp_path):
    res = _run(tmp_path)
    sorties = _all_output_text(tmp_path) + (tmp_path / "journal.csv").read_text(encoding="utf-8") + str(res)
    for pii in PII:
        assert pii not in sorties, f"donnée fictive encore visible : {pii}"
    assert res["masked"] == {"emails": 3, "telephones": 3, "cartes": 1, "pseudos": 3, "onion": 1}
    for repere in ("[EMAIL]", "[TEL]", "[CARTE]", "[PSEUDO]", "ONION_"):
        assert repere in sorties


def test_indicateurs_conserves_et_emails_absents(tmp_path):
    res = _run(tmp_path)
    iocs = json.loads(res["iocs_file"].read_text(encoding="utf-8"))["iocs"]
    vals = {(i["type"], i["value"]) for i in iocs}
    assert ("ipv4", "198.51.100.23") in vals and ("ipv4", "203.0.113.7") in vals
    assert ("cves", "CVE-2026-0001") in vals and ("sha256", HASH) in vals
    assert ("domains", "c2.example") in vals and ("domains", "panel.example") in vals
    assert not any(t == "emails" for t, _ in vals)
    texte = _all_output_text(tmp_path)
    assert "2026-12-01" in texte  # une date n'est pas prise pour un numéro


def test_sha256_du_fichier_dorigine_et_ligne_de_journal(tmp_path):
    res = _run(tmp_path)
    attendu = hashlib.sha256(FIXTURE.read_bytes()).hexdigest()
    assert res["sha256"] == attendu and res["items"] == 3 and res["journal_written"]
    rows = list(csv.DictReader(open(tmp_path / "journal.csv", encoding="utf-8")))
    assert rows == [{"horodatage_utc": "2026-12-21T20:30:00Z", "source": "SRC-010", "flux": "export-manuel-txt", "url": "",
                     "sha256_reponse": attendu, "nb_elements": "3"}]


def test_meme_export_pas_journalise_deux_fois(tmp_path):
    assert _run(tmp_path)["journal_written"] is True
    assert _run(tmp_path)["journal_written"] is False
    assert len(list(csv.DictReader(open(tmp_path / "journal.csv", encoding="utf-8")))) == 1


def test_src_008_acceptee_quand_tout_est_valide(tmp_path):
    res = _run(tmp_path, "SRC-008")
    assert res["items"] == 3
    items = json.loads(res["items_file"].read_text(encoding="utf-8"))
    assert {i["tlp"] for i in items} == {"TLP:GREEN"}  # défaut thab.tlp pour telegram_public


def test_elements_compatibles_avec_score_collected(tmp_path):
    res = _run(tmp_path)
    items = json.loads(res["items_file"].read_text(encoding="utf-8"))
    cles = {"id", "title", "text", "source", "url", "published", "admiralty", "tlp", "origin", "capture", "subject"}
    assert all(cles <= set(i) for i in items) and all(i["url"] == "" for i in items)
    assert {i["tlp"] for i in items} == {"TLP:AMBER+STRICT"}  # type inconnu -> niveau le plus restrictif
    p = subprocess.run([sys.executable, str(ROOT / "scripts/score_collected.py"), str(res["items_file"]),
                        "--profiles", "zellige_bank_ma", "--top", "1"], capture_output=True, text=True, cwd=ROOT)
    assert p.returncode == 0, p.stderr
    assert "3 renseignements" in p.stdout


def test_sortie_par_defaut_ignoree_par_git():
    if shutil.which("git") is None or not (ROOT / ".git").exists():
        pytest.skip("git indisponible")
    r = subprocess.run(["git", "check-ignore", "-q", str(ing.DEFAULT_OUT / "2026-12-21_SRC-010_abcd1234.json")], cwd=ROOT)
    assert r.returncode == 0, "data/raw/darkweb doit rester ignoré : `git add -A` ne doit pas l'emporter"


# ---- Masquage : cas unitaires -----------------------------------------------------------------------------------
@pytest.mark.parametrize("brut,attendu_absent,attendu_present", [
    ("écrire à marie.fictive[@]example[.]org svp", "marie.fictive", "[EMAIL]"),
    ("appeler 0612345678 ou 0712 345 678", "0612345678", "[TEL]"),
    ("IP 198.51.100.23 et 192.0.2.10 ne sont pas des numéros", "[TEL]", "198.51.100.23"),
    ("empreinte " + "00" + "a" * 62 + " conservée", "[TEL]", "00" + "a" * 62),
    ("version 1.2.3, CVE-2026-12345, 2026-12-21", "[TEL]", "CVE-2026-12345"),
    ("poster: Nom_fictif | admin=Autre_fictif", "Nom_fictif", "poster: [PSEUDO]"),
    ("user: 198.51.100.23 observé", "[PSEUDO]", "198.51.100.23"),  # un indicateur n'est jamais pris pour un pseudo
    ("sha256 " + "0012345678" + "ab" * 27 + " conservé", "[TEL]", "0012345678" + "ab" * 27),  # empreinte qui commence par des chiffres
    ("Vendeur : @fictif_vendeur. Suite du texte", "fictif_vendeur", "[PSEUDO]. Suite du texte"),  # la ponctuation reste
    ("pseudo: jean.fictif, puis rien", "jean.fictif", "pseudo: [PSEUDO], puis rien"),
])
def test_masquage_cas_unitaires(brut, attendu_absent, attendu_present):
    masque, _ = ing.mask(brut)
    assert attendu_absent not in masque
    assert attendu_present in masque


def test_masquage_incomplet_arrete_tout(tmp_path, monkeypatch):
    monkeypatch.setattr(ing, "RE_MAIL", ing.re.compile(r"(?!)"))  # masque d'e-mails défaillant
    with pytest.raises(ValueError):
        ing.mask("contact : fictif@example.org")
    with pytest.raises(ValueError):
        _run(tmp_path)
    assert not (tmp_path / "out").exists()


def test_cli_refuse_avec_le_code_2(tmp_path, capsys):
    reg = tmp_path / "reg.yaml"
    reg.write_text(yaml.safe_dump({"sources": [_source(id="SRC-010", validation_status="proposed")]}), encoding="utf-8")
    code = ing.main([str(FIXTURE), "--registry", str(reg), "--out-dir", str(tmp_path / "out"),
                     "--journal", str(tmp_path / "j.csv"), "--session-journal", str(_session(tmp_path))])
    assert code == 2 and "REFUSÉ" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()
