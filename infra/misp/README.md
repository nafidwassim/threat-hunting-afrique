
# Déploiement de MISP avec Docker et import STIX

## 1. Présentation

Dans le cadre du projet Threat Hunting à l'échelle africaine, cette infrastructure met en place MISP (Malware Information Sharing Platform), une plateforme open source de partage et de gestion de renseignements sur les menaces (Threat Intelligence).

L'objectif est de déployer une instance locale de MISP avec Docker, puis d'importer un événement généré par le pipeline du projet au format STIX 2.x.

## 2. Environnement technique

| Composant | Version / configuration |
|---|---|
| Système | Ubuntu sous WSL 2 |
| Docker Engine | 29.10.1 |
| Docker Compose | 5.8.1 |
| MISP | 3.0.1 |
| MariaDB | 10.11 |
| Valkey | 7.2 |
| PyMISP | 3.0.0 |
| Python | 3.14.4 |

Les images Docker MISP utilisées proviennent du dépôt officiel `MISP/misp-docker`.

## 3. Architecture et ports

Les services déployés sont :

- `misp-core` : application principale MISP.
- `misp-modules` : modules complémentaires.
- `misp-nginx` : serveur web et reverse proxy.
- `db` : base de données MariaDB.
- `redis` : service Valkey utilisé pour le stockage en mémoire.
- `mail` : service de messagerie.

### Ports exposés

| Service | Port hôte | Port conteneur |
|---|---:|---:|
| MISP HTTP | 80 | 8080 |
| MISP HTTPS | 8443 | 8443 |
| MariaDB | Interne | 3306 |
| Valkey | Interne | 6379 |

L'accès utilisé et vérifié pendant les tests est :

`http://localhost`

Le port HTTPS 8443 est publié, mais son fonctionnement TLS n'a pas été validé. L'accès HTTP est utilisé pour cet environnement de laboratoire local.

## 4. Installation et démarrage

### 4.1 Clonage du dépôt officiel

```bash
git clone https://github.com/MISP/misp-docker.git
cd misp-docker
```

### 4.2 Configuration

Copier le fichier modèle :

```bash
cp template.env .env
```

Configurer les paramètres nécessaires dans `.env` :

- `ADMIN_EMAIL`
- `ADMIN_ORG`
- `ADMIN_PASSWORD`
- `BASE_URL=http://localhost`
- `NGINX_HTTPS_PORT=8443`

Le fichier `.env` contient des informations sensibles. Il ne doit jamais être publié sur GitHub.

### 4.3 Vérification de la configuration

```bash
docker compose config --quiet
```

### 4.4 Démarrage des services

```bash
docker compose up -d
```

### 4.5 Vérification

```bash
docker compose ps
```

Consulter les journaux :

```bash
docker compose logs --tail 100 misp-core
```

L'interface web est accessible à l'adresse :

`http://localhost`

## 5. Création de la clé API

Après connexion à l'interface MISP avec le compte administrateur :

1. Accéder au profil utilisateur.
2. Ouvrir la section des clés d'authentification (Auth Keys).
3. Générer une nouvelle clé API.
4. Conserver cette clé de manière confidentielle.

La clé API est utilisée par PyMISP pour communiquer avec l'instance MISP.

## 6. Préparation de l'environnement Python

Depuis le dépôt du projet :

```bash
cd ~/threat-hunting-afrique
python3 -m venv .venv
source .venv/bin/activate
```

Installer PyMISP :

```bash
python -m pip install pymisp
```

Vérifier la version :

```bash
python -c "import pymisp; print(pymisp.__version__)"
```

## 7. Import du fichier STIX

Le fichier sélectionné pour le test est :

`data/generated/go_nogo_challenge/INTEL-001__zellige_bank_ma.stix.json`

Il décrit un renseignement relatif à une fuite de données revendiquée au Maroc.

### Commande d'import

Saisir la clé API de manière interactive afin de ne pas l'inscrire directement dans la commande :

```bash
read -s -p "MISP API key: " MISP_KEY
echo

python scripts/push_stix_to_misp.py \
  --url http://localhost \
  --key "$MISP_KEY" \
  data/generated/go_nogo_challenge/INTEL-001__zellige_bank_ma.stix.json

unset MISP_KEY
```

### Résultat obtenu

```text
[OK] INTEL-001__zellige_bank_ma.stix.json
1/1 fichier(s) importe(s)
```

L'événement a ensuite été vérifié dans l'interface web MISP.

**Remarque :** le bundle STIX INTEL-001 contient un objet `report` et un objet `identity`. Aucun indicateur IOC n'a été extrait de cette source. L'absence d'attributs IOC est donc conforme au contenu du fichier importé.

## 8. Captures d'écran

Les captures d'écran réalisées pendant le déploiement et la vérification sont disponibles dans `infra/misp/screenshots/`.

| Fichier | Description |
|---|---|
| `01-misp-dashboard.png` | Tableau de bord MISP |
| `02-events-list.png` | Liste des événements |
| `03-intel-001-details.png` | Détails de l'événement INTEL-001 |

## 9. Sécurité et limites

- Les identifiants administrateur et les clés API ne doivent pas être versionnés.
- Le fichier `.env` reste local et doit être exclu du dépôt Git.
- L'instance est destinée à un environnement de laboratoire local.
- L'accès HTTP n'est pas chiffré et ne doit pas être exposé à un réseau non fiable.
- L'import réalisé concerne un renseignement OSINT représenté dans un fichier STIX.
- L'absence d'IOC dans INTEL-001 ne permet pas de conclure à l'existence d'indicateurs techniques exploitables.

## 10. Conclusion

Le déploiement de MISP avec Docker a été réalisé avec succès. L'interface est accessible localement et l'import du fichier STIX INTEL-001 a été effectué et vérifié.

Cette intégration constitue une première étape vers la centralisation et l'exploitation des renseignements sur
les menaces dans le pipeline Threat Hunting du projet.
