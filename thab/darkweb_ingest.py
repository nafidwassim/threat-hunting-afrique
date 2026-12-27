"""Masquage des données personnelles dans un texte collecté. Aucune connexion réseau, aucun accès Tor.
Masquage heuristique (expressions régulières) : relire le résultat avant tout partage."""
from __future__ import annotations
import re

from thab import ioc

# Un CVE, une date ISO ou deux IP à la suite ressemblent à un numéro de téléphone : on les reconnaît d'abord et on les garde.
_NUMBER = re.compile("|".join([
    ioc.RE_CVE.pattern, ioc.RE_SHA256.pattern, ioc.RE_SHA1.pattern, ioc.RE_MD5.pattern,
    r"(?<![\d.])" + ioc.RE_IPV4.pattern + r"(?!\.?\d)",
    r"(?<![\d-])(?:19|20)\d\d-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])(?![\d-])",
    r"(?P<tel>(?<!\w)\+?\d[\d .()-]{7,}\d(?!\w))"]), re.I)
_TG_LINK = re.compile(r"\b((?:t|telegram)\.me/)(?!\[)[^\s\"'<>)\]]+", re.I)
_HANDLE = re.compile(r"(?<![\w@])@[A-Za-z0-9_]{3,32}\b")


def mask_personal(text: str) -> str:
    """Masque e-mails, numéros de téléphone, pseudos et liens t.me. Les IOC techniques (IP, domaines, hash, CVE) et les dates restent."""
    text = ioc.RE_EMAIL.sub("[EMAIL]", ioc.refang(text))
    text = _TG_LINK.sub(r"\1[PSEUDO]", text)
    text = _HANDLE.sub("[PSEUDO]", text)
    return _NUMBER.sub(lambda m: "[TEL]" if m.group("tel") else m.group(0), text)
