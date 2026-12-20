# DFIR-IRIS (lab HB-01)

Version : `v2.4.29`. Usage local uniquement (certificat auto-signé).

## Installation

```powershell
git clone https://github.com/dfir-iris/iris-web.git
cd iris-web
git checkout v2.4.29
Copy-Item .env.model .env
```

Dans `.env`, avant le premier lancement :

- remplacer `POSTGRES_PASSWORD`, `POSTGRES_ADMIN_PASSWORD`, `IRIS_SECRET_KEY`, `IRIS_SECURITY_PASSWORD_SALT` ;
- décommenter `IRIS_ADM_PASSWORD` et choisir un mot de passe ;
- `INTERFACE_HTTPS_PORT=8444` (le port 443 est utilisé par le tableau de bord Wazuh).

```powershell
docker compose pull
docker compose up -d
```

Interface : https://localhost:8444, utilisateur `administrator`.
Clé d’API : menu utilisateur > My settings > API Key. Ne jamais committer `.env` ni la clé.

## Statut

- Testé (2026-12-19) : IRIS v2.4.29 déployé en local, cas créé avec `--demo` (alerte fictive).
- Testé (2026-12-20) : script exécuté sur un fichier de 5 alertes réelles de la règle 100100, émises par l'agent `moncef-linux01` (export fourni par l'équipe) ; 1 cas créé (`--max 1`, cas #4).
- Non testé : lecture directe de `alerts.json` du manager avec `docker exec`.

## Création de cas

Depuis la racine du projet (pas depuis `iris-web`) :

```powershell
# Test avec une alerte fictive
python scripts/wazuh_to_iris.py --url https://localhost:8444 --key CLE --demo

# Alertes réelles de la règle 100100 exportées dans un fichier (1 cas, à partir de la dernière alerte)
$k = Read-Host "Cle API IRIS"
Get-Content .\alertes_100100.json | python scripts/wazuh_to_iris.py --url https://localhost:8444 --key $k --max 1

# Directement depuis le manager (non testé ; 3 dernières alertes par défaut, option --max)
docker exec NOM_MANAGER cat /var/ossec/logs/alerts/alerts.json | python scripts/wazuh_to_iris.py --url https://localhost:8444 --key CLE
```

Limite : le script se lance à la main et recrée les cas s’il est relancé sur les mêmes alertes.

Sans agent, une alerte 100100 peut être produite en rejouant les lignes 64 à 75 de `data/generated/zellige/auth.log` dans un fichier surveillé par le manager (`localfile`, format syslog, `/var/log/hb01_test.log`). `wazuh-logtest` seul n’écrit rien dans `alerts.json`.

## Preuves

1. `iris_capture1_dashboard.png` : tableau de bord IRIS v2.4.29 sur https://localhost:8444.
2. `iris_capture2_script_ok.png` : exécution de `wazuh_to_iris.py --demo` (réponse « Case created »).
3. `iris_capture3_cas.png` : cas `[HB-01] Password spraying depuis 198.51.100.23` dans la liste des cas.
4. `iris_capture4_alerte_reelle.png` : exécution du script sur les alertes réelles (« Case created »).
5. `iris_capture5_cas_reel.png` : cas #4 avec le contenu de l'alerte réelle (agent `moncef-linux01`).

Le test `--demo` a été lancé deux fois (cas #2 et #3) ; le cas #2 a ensuite été supprimé pour éviter un doublon. Le cas #3 reste comme cas de démonstration. Les journaux sous-jacents sont synthétiques ; les alertes, elles, ont été produites par Wazuh.
