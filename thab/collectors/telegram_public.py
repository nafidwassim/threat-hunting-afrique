"""Canaux Telegram PUBLICS (aperçu web t.me/s/<canal>) - source SRC-008.

Règles du projet : lecture passive uniquement, aucun compte, aucune interaction, aucun téléchargement de fichier.
Seuls les canaux listés dans config/sources.yaml ET validés par l'encadrant peuvent être collectés.
Ce module ne fournit que l'analyse du HTML public déjà récupéré (testable hors ligne) et une fonction
`fetch` protégée par le garde-fou `sources.require_validated`.
"""
from __future__ import annotations
import re
from html.parser import HTMLParser
from .. import sources


class _Parser(HTMLParser):
    """Un message = un bloc div.tgme_widget_message. Sur t.me/s la date et le lien sont dans le pied du message,
    APRÈS le texte : le message n'est donc enregistré qu'à la fin de son bloc (sinon il prend la date du précédent)."""

    def __init__(self):
        super().__init__()
        self.messages: list[dict] = []
        self._cur: dict | None = None
        self._depth = 0          # profondeur de div dans le texte du message (0 = hors du texte)
        self._in_date = False

    def _message(self) -> dict:
        if self._cur is None:
            self._cur = {"text": "", "date": "", "url": ""}
        return self._cur

    def flush(self) -> None:
        if self._cur is not None:
            self._cur["text"] = re.sub(r"\s+", " ", self._cur["text"]).strip()
            if self._cur["text"]:
                self.messages.append(self._cur)
        self._cur, self._depth, self._in_date = None, 0, False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        cls = (a.get("class") or "").split()
        if tag == "div":
            if "tgme_widget_message" in cls:
                self.flush()
                self._message()
            elif self._depth:
                self._depth += 1
            elif "tgme_widget_message_text" in cls and "js-message_reply_text" not in cls:
                self._message()
                self._depth = 1
        elif tag == "a" and "tgme_widget_message_date" in cls:
            self._message()["url"] = a.get("href") or ""
            self._in_date = True
        elif tag == "time" and self._in_date and a.get("datetime"):
            self._message()["date"] = a["datetime"]
        if self._depth and tag in ("br", "div", "p", "blockquote", "pre"):
            self._message()["text"] += " "

    def handle_endtag(self, tag):
        if tag == "div" and self._depth:
            self._depth -= 1
        elif tag == "a":
            self._in_date = False

    def handle_data(self, data):
        if self._depth:
            self._message()["text"] += data


def parse(html: str) -> list[dict]:
    p = _Parser()
    p.feed(html)
    p.close()
    p.flush()
    return p.messages


def fetch_raw(channel: str, timeout: int = 30) -> bytes:
    """Page publique t.me/s/<canal>, telle que reçue (sert au SHA-256 du journal). Refuse tout canal hors liste validée."""
    src = sources.require_validated("SRC-008")
    if channel not in (src.get("channels") or []):
        raise sources.SourceNotValidated(f"Canal {channel!r} absent de la liste validée par l'encadrant")
    import requests
    r = requests.get(f"https://t.me/s/{channel}", timeout=timeout, headers={"User-Agent": "3pH-HESTIM-student-project"})
    r.raise_for_status()
    return r.content


def fetch(channel: str, timeout: int = 30) -> list[dict]:
    return parse(fetch_raw(channel, timeout).decode("utf-8", errors="replace"))
