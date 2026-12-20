# Agent Wazuh : moncef-linux01

> **Statut : validé le 2026-12-19.** L'agent `moncef-linux01` (v4.14.0, Ubuntu en WSL) est **Active** sur le manager de Wassim et les alertes de la règle 100100 apparaissent dans le tableau de bord.

**But :** une machine qui envoie des journaux d'attaque (rejoués) à Wazuh, pour déclencher la règle 100100 (`hunts/wazuh/hb01_password_spraying.rule.xml`) pour de vrai, et pas seulement dans `wazuh-logtest`.

## Résultat

**Capture 1 : agent Active** (tableau de bord de Wassim, page Endpoints)

![Agent moncef-linux01 Active](../../docs/figures/agent_wazuh/capture1_agent_active.png)

**Capture 2 : alertes de la règle 100100** (Threat Hunting, agent `moncef-linux01`, groupe `hb01` ; 5 alertes, issues d'un rejeu de 30 lignes, voir ci-dessous)

![Alertes 100100 dans le tableau de bord](../../docs/figures/agent_wazuh/capture2_alerte_100100.png)

Le tableau de bord compte 5 alertes sur 24 h. Ce n'est pas le résultat attendu pour 12 lignes (2 alertes d'après VAL-015) : la première version de `replay-attack.sh` a rejoué **30 lignes** et non 12, car bash écrase la variable `LINES` avec la hauteur du terminal (30 lignes ici). Les horodatages relevés dans `alerts.json` le confirment : 5 alertes espacées de 6 s, une toutes les 6 lignes (lignes 6, 12, 18, 24 et 30 de l'attaque). Le script est corrigé (voir « Problèmes rencontrés » et VAL-019 dans `journals/journal_validation.csv`).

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
3. Partager le PC du manager avec Moncef sur login.tailscale.com (page **Machines**, « ... » puis **Share**). Le manager doit écouter sur les ports 1514 et 1515 et le pare-feu Windows doit les autoriser.

### Moncef (agent)

1. Installer Tailscale **sous Windows seulement**, pas dans WSL (tailscale.com/download), se connecter avec son propre compte et accepter le partage reçu par e-mail.
2. Installer Ubuntu dans WSL (Microsoft Store, ou `wsl --install -d Ubuntu` dans PowerShell). systemd doit être actif : si ce n'est pas le cas, ajouter `[boot]` puis `systemd=true` dans `/etc/wsl.conf`, lancer `wsl --shutdown` dans PowerShell, puis rouvrir Ubuntu.
3. Depuis PowerShell, vérifier le réseau avec l'adresse Tailscale donnée par Wassim :
   ```powershell
   ping ADRESSE_MANAGER
   Test-NetConnection ADRESSE_MANAGER -Port 1514
   Test-NetConnection ADRESSE_MANAGER -Port 1515
   ```
   Les deux derniers tests doivent afficher `TcpTestSucceeded : True` avant de continuer.

## Commandes exécutées (dans Ubuntu)

L'adresse du manager est passée en argument et n'est jamais écrite dans le dépôt, qui est public.

```bash
git clone https://github.com/nafidwassim/threat-hunting-afrique && cd threat-hunting-afrique
bash infra/wazuh-agent/install-agent.sh ADRESSE_MANAGER    # installe l'agent et le démarre
# Wassim : capture 1 (agent Active)
bash infra/wazuh-agent/replay-attack.sh                    # rejoue les 12 lignes d'attaque
# Wassim : capture 2 (alerte 100100)
```

Pendant le test, les deux scripts ont été copiés depuis Windows (`/mnt/c/...`) vers le dossier personnel d'Ubuntu, car la branche n'était pas encore fusionnée. Une fois fusionnée, ils se lancent depuis le dépôt comme ci-dessus.

### Ce que fait `install-agent.sh`

Dans l'ordre, et il s'arrête avec un message clair au premier problème :

```bash
sudo apt-get install -y curl git netcat-openbsd lsb-release adduser procps         # outils
nc -z -w 5 ADRESSE_MANAGER 1514 ; nc -z -w 5 ADRESSE_MANAGER 1515                  # ports du manager
curl -O https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.0-1_amd64.deb
curl -O https://packages.wazuh.com/4.x/checksums/wazuh/4.14.0/wazuh-agent_4.14.0-1_amd64.deb.sha512
# comparaison de la somme SHA-512 : le script s'arrête si elle ne correspond pas
sudo env WAZUH_MANAGER=ADRESSE_MANAGER WAZUH_AGENT_NAME=moncef-linux01 dpkg -i wazuh-agent_4.14.0-1_amd64.deb
sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent
# ajout, une seule fois, d'un bloc <localfile> pour /var/log/auth_test.log dans /var/ossec/etc/ossec.conf
# (sauvegarde ossec.conf.bak)
sudo systemctl restart wazuh-agent
```

### Ce que fait `replay-attack.sh`

Il copie, une ligne par seconde, les 12 premières lignes de l'IP `198.51.100.23` du journal synthétique dans `/var/log/auth_test.log`, que l'agent surveille :

```bash
grep "198.51.100.23" data/generated/zellige/auth.log | head -12 | tr -d '\r' | while IFS= read -r l; do echo "$l" | sudo tee -a /var/log/auth_test.log >/dev/null; sleep 1; done
```

L'en-tête de la règle indique (test `wazuh-logtest`) que 100100 se déclenche à la 6e ligne et que, à partir de la 8e, la règle native 5712 passe avant elle. En réel, les alertes 100100 relevées tombent aux lignes 6, 12, 18, 24 et 30 : la règle continue de se déclencher après la 8e ligne, donc le masquage annoncé n'apparaît pas dans ces alertes (les alertes 5712 n'ont pas été comptées). Avec 12 lignes, on attend 2 alertes (lignes 6 et 12), ce qui reste à confirmer par un nouveau rejeu.

## Problèmes rencontrés

- **Ports 1514 et 1515 injoignables** au premier essai alors que le ping Tailscale passait : le script s'est arrêté au contrôle des ports, sans rien installer. Corrigé avec Wassim, puis l'installation a été relancée.
- **Rejeu de 30 lignes au lieu de 12** : `replay-attack.sh` rangeait le nombre de lignes dans une variable nommée `LINES`, un nom réservé de bash. Après une commande externe comme `sudo -v`, bash la remplace par la hauteur du terminal (30 lignes ici), donc `head -n "$LINES"` a pris 30 lignes. Reproduit avec un terminal de 30 lignes (30 lignes rejouées) et corrigé en renommant la variable `NB_LINES` (12 lignes rejouées avec des terminaux de 24, 30 et 50 lignes). Le défaut a été repéré grâce aux horodatages d'`alerts.json` relevés par Wassim.
- **`ossec.conf` illisible sans `sudo`** : la première version du script lisait ce fichier (réservé à root) avec un `grep` simple et s'arrêtait après l'installation (`Permission denied`). Corrigé dans le script, qui peut être relancé sans danger : l'agent déjà installé n'est pas réinstallé et le bloc `<localfile>` n'est ajouté qu'une fois.

## Si l'agent reste « Disconnected »

- Vérifier l'adresse du manager : `sudo grep -A3 "<server>" /var/ossec/etc/ossec.conf`
- Vérifier que les ports 1514 et 1515 répondent (`Test-NetConnection` ci-dessus) et le pare-feu Windows de Wassim. Si le manager tourne dans WSL, rediriger ces ports depuis Windows.
- Envoyer à Wassim le résultat de : `sudo tail -30 /var/ossec/logs/ossec.log`

## Livrables

- [x] Capture 1 : agent Active (`docs/figures/agent_wazuh/capture1_agent_active.png`)
- [x] Capture 2 : alerte 100100 (`docs/figures/agent_wazuh/capture2_alerte_100100.png`)
- [x] Ce fichier : `infra/wazuh-agent/README.md`
