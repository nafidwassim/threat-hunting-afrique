#!/usr/bin/env bash
# Rejoue les 12 premières lignes de l'attaque (IP 198.51.100.23) dans /var/log/auth_test.log,
# une par seconde, pour que l'agent les envoie au manager (règle 100100).
# À lancer depuis la racine du dépôt, après git pull : bash infra/wazuh-agent/replay-attack.sh
set -euo pipefail

SRC_LOG="${SRC_LOG:-data/generated/zellige/auth.log}"
ATTACK_IP="${ATTACK_IP:-198.51.100.23}"
AUTH_TEST_LOG="${AUTH_TEST_LOG:-/var/log/auth_test.log}"
DELAY="${DELAY:-1}"
NB_LINES="${LINES_TO_REPLAY:-12}"

if [ "$(id -u)" -eq 0 ]; then SUDO=""; else SUDO="sudo"; fi

[ -f "$SRC_LOG" ] || { echo "ERREUR : $SRC_LOG introuvable. Lancez le script depuis la racine du dépôt, après git pull." >&2; exit 1; }
[ -f "$AUTH_TEST_LOG" ] || { echo "ERREUR : $AUTH_TEST_LOG introuvable. Lancez d'abord install-agent.sh." >&2; exit 1; }

if [ -n "$SUDO" ]; then sudo -v; fi

# L'IP doit être entourée de caractères qui ne sont pas des chiffres ou des points (pas de 198.51.100.230).
ip_re="(^|[^0-9.])${ATTACK_IP//./\\.}([^0-9]|\$)"

count=0
while IFS= read -r line; do
  printf '%s\n' "$line" | $SUDO tee -a "$AUTH_TEST_LOG" >/dev/null
  count=$((count + 1))
  sleep "$DELAY"
done < <(tr -d '\r' < "$SRC_LOG" | grep -E "$ip_re" | head -n "$NB_LINES")

echo "$count lignes rejouées dans $AUTH_TEST_LOG. Wassim peut chercher l'alerte 100100 (capture 2)."
