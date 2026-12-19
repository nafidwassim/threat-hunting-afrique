# Agent Wazuh : moncef-linux01

> **Statut :** procédure préparée, pas encore exécutée. Après le test, ne garder que les commandes réellement utilisées et ajouter les captures.

**But :** une machine qui envoie des journaux d'attaque (rejoués) à Wazuh, pour déclencher la règle 100100 pour de vrai.

## 0. Préparation

### Wassim (manager)

Manager déployé avec `wazuh-docker` (voir `infra/soc/README.md`). Commandes à lancer depuis `wazuh-docker/single-node`.

1. Vérifier la version du manager (4.14.0 minimum) :
   ```bash
   docker compose exec wazuh.manager /var/ossec/bin/wazuh-control info
   ```
2. Copier la règle 100100 et redémarrer le manager :
   ```bash
   docker compose cp /chemin/vers/threat-hunting-afrique/hunts/wazuh/hb01_password_spraying.rule.xml wazuh.manager:/var/ossec/etc/rules/
   docker compose exec wazuh.manager chown wazuh:wazuh /var/ossec/etc/rules/hb01_password_spraying.rule.xml
   docker compose restart wazuh.manager
   ```
3. Vérifier que les mots de passe par défaut de Wazuh ont été changés, puis, sur login.tailscale.com, page **Machines** : « ... » à droite du PC qui héberge le manager, puis **Share**, saisir l'e-mail de Moncef et envoyer.

### Moncef (agent)

1. Installer Tailscale sous Windows seulement, pas dans WSL (tailscale.com/download), et se connecter avec son propre compte.
2. Accepter le partage reçu par e-mail.
3. Depuis Windows : `ping ADRESSE_MANAGER` (adresse Tailscale donnée par Wassim), puis lui envoyer le résultat.

## Version rapide (scripts)

Deux scripts regroupent les étapes 2 à 7 ci-dessous. L'adresse du manager est passée en argument et n'est jamais écrite dans le dépôt. Dans Ubuntu :

```bash
git clone https://github.com/nafidwassim/threat-hunting-afrique && cd threat-hunting-afrique
git checkout moncef/wazuh-agent   # seulement tant que la branche n'est pas fusionnée
bash infra/wazuh-agent/install-agent.sh ADRESSE_MANAGER   # ports, téléchargement vérifié, installation, démarrage
# Wassim : capture 1 (agent Active)
bash infra/wazuh-agent/replay-attack.sh                   # rejoue les 12 lignes
# Wassim : capture 2 (alerte 100100)
```

Statut : la modification de `ossec.conf` (une seule fois, sauvegarde `.bak`) et le rejeu (fins de ligne Windows, IP exacte) ont été testés hors ligne. L'installation elle-même reste à valider sur la machine ; si un script s'arrête, il indique pourquoi.

## 1. Ouvrir Ubuntu dans WSL

```powershell
wsl -d Ubuntu
# s'il manque :
wsl --install -d Ubuntu
```

## 2. Tester les ports du manager (depuis Ubuntu)

```bash
MANAGER=ADRESSE_MANAGER   # à remplacer par l'adresse donnée par Wassim
nc -zv "$MANAGER" 1514
nc -zv "$MANAGER" 1515
```

Les deux tests doivent réussir avant de continuer.

## 3. Télécharger et vérifier l'agent

```bash
curl -O https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.0-1_amd64.deb
curl -O https://packages.wazuh.com/4.x/checksums/wazuh/4.14.0/wazuh-agent_4.14.0-1_amd64.deb.sha512
sha512sum -c wazuh-agent_4.14.0-1_amd64.deb.sha512
```

## 4. Installer

```bash
sudo apt-get update && sudo apt-get install -y lsb-release adduser procps
sudo WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_NAME="moncef-linux01" dpkg -i wazuh-agent_4.14.0-1_amd64.deb
```

## 5. Démarrer

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent
```

Si systemd n'est pas actif : ajouter les deux lignes `[boot]` et `systemd=true` à `/etc/wsl.conf`, lancer `wsl --shutdown` dans PowerShell, puis rouvrir Ubuntu.

**Wassim :** vérifier que l'agent est **Active** (`docker compose exec wazuh.manager /var/ossec/bin/agent_control -l` ou page Agents). **Capture 1.**

## 6. Surveiller un fichier de test

À exécuter une seule fois :

```bash
sudo touch /var/log/auth_test.log
sudo tee -a /var/ossec/etc/ossec.conf >/dev/null <<'EOF'
<ossec_config>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/auth_test.log</location>
  </localfile>
</ossec_config>
EOF
sudo systemctl restart wazuh-agent
```

## 7. Rejouer l'attaque

Depuis la racine du dépôt (s'il est sous Windows, s'y rendre d'abord avec `cd /mnt/c/...`) :

```bash
git pull
sudo -v
grep "198.51.100.23" data/generated/zellige/auth.log | head -12 | tr -d '\r' | while IFS= read -r l; do echo "$l" | sudo tee -a /var/log/auth_test.log >/dev/null; sleep 1; done
```

La règle 100100 doit se déclencher à la 6e ligne (test `wazuh-logtest` noté dans l'en-tête de la règle). À partir de la 8e, la règle native 5712 passe avant elle : c'est attendu.

## 8. Vérifier l'alerte

**Wassim :** dans le tableau de bord, filtrer sur `rule.id: 100100`. **Capture 2.**

## Si l'agent reste « Disconnected »

- Vérifier l'adresse du manager : `sudo grep -A3 "<server>" /var/ossec/etc/ossec.conf`
- Vérifier le pare-feu Windows de Wassim (ports 1514 et 1515). Si le manager tourne dans WSL, rediriger ces ports depuis Windows.
- Envoyer à Wassim le résultat de : `sudo tail -30 /var/ossec/logs/ossec.log`

## Livrables

- [ ] Capture 1 : agent Active
- [ ] Capture 2 : alerte 100100
- [ ] Ce fichier : `infra/wazuh-agent/README.md`
