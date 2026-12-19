#!/usr/bin/env bash
# Installe l'agent Wazuh 4.14.0 sur Ubuntu (WSL) et lui fait lire /var/log/auth_test.log.
# Usage : bash infra/wazuh-agent/install-agent.sh ADRESSE_MANAGER [NOM_AGENT]
# L'adresse du manager n'est jamais écrite dans le dépôt : elle est passée en argument.
set -euo pipefail

VERSION="4.14.0-1"
DEB="wazuh-agent_${VERSION}_amd64.deb"
BASE_URL="https://packages.wazuh.com/4.x"
OSSEC_CONF="${OSSEC_CONF:-/var/ossec/etc/ossec.conf}"
AUTH_TEST_LOG="${AUTH_TEST_LOG:-/var/log/auth_test.log}"

if [ "$(id -u)" -eq 0 ]; then SUDO=""; else SUDO="sudo"; fi

die() { echo "ERREUR : $*" >&2; exit 1; }
info() { echo "==> $*"; }

check_systemd() {
  [ "$(ps -p 1 -o comm= 2>/dev/null)" = "systemd" ] ||
    die "systemd n'est pas actif. Ajoutez [boot] puis systemd=true dans /etc/wsl.conf, lancez 'wsl --shutdown' dans PowerShell, puis rouvrez Ubuntu."
}

install_dependencies() {
  info "Installation des outils nécessaires"
  $SUDO apt-get update -qq
  $SUDO apt-get install -y -qq curl git netcat-openbsd lsb-release adduser procps
}

check_ports() {
  local port
  for port in 1514 1515; do
    nc -z -w 5 "$MANAGER" "$port" ||
      die "Le port $port de $MANAGER ne répond pas. Vérifiez Tailscale, le partage accepté et le pare-feu de Wassim."
    info "Port $port joignable"
  done
}

download_agent() {
  WORKDIR="$(mktemp -d)"
  trap 'rm -rf "$WORKDIR"' EXIT
  info "Téléchargement de $DEB"
  curl -fsSL -o "$WORKDIR/$DEB" "$BASE_URL/apt/pool/main/w/wazuh-agent/$DEB"
  curl -fsSL -o "$WORKDIR/$DEB.sha512" "$BASE_URL/checksums/wazuh/${VERSION%-*}/$DEB.sha512"
  local expected actual
  expected="$(awk '{print $1; exit}' "$WORKDIR/$DEB.sha512")"
  actual="$(sha512sum "$WORKDIR/$DEB" | awk '{print $1}')"
  if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
    die "La somme SHA-512 de $DEB ne correspond pas à celle publiée par Wazuh. Installation annulée."
  fi
  info "Somme SHA-512 vérifiée"
}

install_agent() {
  info "Installation de l'agent (manager : $MANAGER, nom : $AGENT_NAME)"
  $SUDO env WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_NAME="$AGENT_NAME" dpkg -i "$WORKDIR/$DEB"
}

start_agent() {
  $SUDO systemctl daemon-reload
  $SUDO systemctl enable --now wazuh-agent
}

# Ajoute le bloc <localfile> avant la dernière balise </ossec_config>, une seule fois.
add_localfile() {
  $SUDO touch "$AUTH_TEST_LOG"
  # ossec.conf n'est lisible que par root : lire avec sudo
  if $SUDO grep -qF "<location>$AUTH_TEST_LOG</location>" "$OSSEC_CONF"; then
    info "$AUTH_TEST_LOG est déjà surveillé"
    return 0
  fi
  local last
  last="$($SUDO grep -n '</ossec_config>' "$OSSEC_CONF" | tail -1 | cut -d: -f1)"
  [ -n "$last" ] || die "Balise </ossec_config> introuvable dans $OSSEC_CONF"
  $SUDO cp -a "$OSSEC_CONF" "$OSSEC_CONF.bak"
  $SUDO sed -i "${last}i\\
  <localfile>\\
    <log_format>syslog</log_format>\\
    <location>${AUTH_TEST_LOG}</location>\\
  </localfile>" "$OSSEC_CONF"
  info "Surveillance de $AUTH_TEST_LOG ajoutée (sauvegarde : $OSSEC_CONF.bak)"
}

report() {
  $SUDO systemctl restart wazuh-agent
  sleep 8
  echo "État du service : $($SUDO systemctl is-active wazuh-agent || true)"
  $SUDO grep -E "Connected to the server|Unable to connect|ERROR" /var/ossec/logs/ossec.log | tail -5 || true
  info "Terminé. Demandez à Wassim de vérifier que l'agent est Active (capture 1)."
}

main() {
  MANAGER="${1:-}"
  AGENT_NAME="${2:-moncef-linux01}"
  [ -n "$MANAGER" ] || die "Usage : bash $0 ADRESSE_MANAGER [NOM_AGENT]"
  [[ "$MANAGER" =~ ^[A-Za-z0-9._-]+$ ]] || die "Adresse du manager invalide"
  [[ "$AGENT_NAME" =~ ^[A-Za-z0-9._-]+$ ]] || die "Nom d'agent invalide"

  check_systemd
  install_dependencies
  check_ports
  if dpkg -s wazuh-agent >/dev/null 2>&1; then
    info "wazuh-agent est déjà installé : installation ignorée (le manager configuré n'est pas modifié)"
  else
    download_agent
    install_agent
  fi
  start_agent
  add_localfile
  report
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then main "$@"; fi
