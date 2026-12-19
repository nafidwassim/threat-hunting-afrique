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
- Non testé : création d'un cas à partir d'une alerte réelle Wazuh (règle 100100), car aucun agent n'est connecté à ce jour.

## Création de cas

Depuis la racine du projet (pas depuis `iris-web`) :

```powershell
# Test avec une alerte fictive
python scripts/wazuh_to_iris.py --url https://localhost:8444 --key CLE --demo

# Alertes réelles de la règle 100100 (3 dernières par défaut, option --max)
docker exec NOM_MANAGER cat /var/ossec/logs/alerts/alerts.json | python scripts/wazuh_to_iris.py --url https://localhost:8444 --key CLE
```

Limite : le script se lance à la main et recrée les cas s’il est relancé sur les mêmes alertes.

Aucun agent n’étant connecté, l’alerte réelle est produite en rejouant les lignes 64 à 75 de `data/generated/zellige/auth.log` dans un fichier surveillé par le manager (`localfile`, format syslog, `/var/log/hb01_test.log`). `wazuh-logtest` seul n’écrit rien dans `alerts.json`.

## Preuves

1. `iris_capture1_dashboard.png` : tableau de bord IRIS v2.4.29 sur https://localhost:8444.
2. `iris_capture2_script_ok.png` : exécution de `wazuh_to_iris.py --demo` (réponse « Case created »).
3. `iris_capture3_cas.png` : cas `[HB-01] Password spraying depuis 198.51.100.23` dans la liste des cas.

Le test `--demo` a été lancé deux fois, d'où deux cas HB-01 (#2 et #3).
