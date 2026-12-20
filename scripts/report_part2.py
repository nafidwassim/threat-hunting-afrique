# Partie II du rapport : suivi n°2 (mi-parcours). Exécuté dans l'espace de noms de build_report.py.
MP = "mi_parcours/"

pagebreak()
HH(1, "Suivi n°2 (mi-parcours) : vue d’ensemble")
P("Les chapitres 10 à 15 rendent compte de ce qui a été fait entre le Go/noGo (état au 08/11/2026) et la séance de mi-parcours (état au 07/12/2026). Chaque chapitre explique le but, la méthode, le résultat, l’écart constaté et la correction apportée. Les captures d’écran proviennent des exécutions réelles sur le poste du chef de projet ; les journaux et les entreprises restent synthétiques et fictifs.")
T(["Composant", "Ce qui a été fait", "Preuve", "Statut"],
  [["Détection d’anomalies", "Isolation Forest sur les connexions VPN ; première version en échec, corrigée", "Chapitre 11 ; VAL-011, VAL-012", "Réalisé (données synthétiques)"],
   ["LLM local", "Ollama + Mistral 7B ; 20 renseignements évalués par entreprise ; banc corrigé pour distinguer timeout et sortie invalide", "Chapitre 12 ; VAL-016, VAL-017", "Réalisé ; relecture humaine à faire"],
   ["Wazuh", "Wazuh 4.14.0 déployé (Docker, nœud unique) ; règle HB-01 testée avec wazuh-logtest", "Chapitre 13 ; VAL-014, VAL-015", "Réalisé, sans agent ni journaux réels"],
   ["Démonstration", "Script de bout en bout : renseignement, score, hypothèse ATT&CK, chasse, anomalie", "Chapitre 14", "Réalisé"],
   ["Qualité et dépôt", "35 tests automatisés (34 à la capture du 05/12) ; dépôt GitHub public ; journal de validation à 18 entrées", "Chapitre 15", "Réalisé"],
   ["Non réalisé", "MISP, DFIR-IRIS, agents Wazuh, règle HB-03 dans Wazuh, collecte dark web, relecture humaine du LLM, recalibrage sur items réels, profil inédit de l’encadrant", "Chapitre 15, section « Écarts et suite »", "À faire"]],
  [3.0, 6.6, 3.8, 3.0], "Synthèse du suivi n°2", size=8)

# ------------------------------------------------------------------ 11 anomalies
pagebreak()
HH(1, "Détection d’anomalies par Isolation Forest")
HH(2, "Objectif et principe")
P("Les règles de chasse HB-01 et VPN-01 dépendent de la configuration du profil (pays habituels, horaires de travail). Un modèle non supervisé apprend la « normale » d’une entreprise à partir de son propre historique, sans liste de pays ni d’horaires écrite à la main : c’est un signal complémentaire qui reste utilisable sur un profil inédit. L’algorithme retenu est l’Isolation Forest [14] : il isole chaque point par des coupures aléatoires, et les points atypiques sont isolés plus vite que les points ordinaires.")
T(["Variable", "Définition", "Rôle"],
  [["Heure (sinus, cosinus)", "Heure de la connexion projetée sur un cercle de 24 h", "Capter les connexions nocturnes"],
   ["Week-end", "1 si samedi ou dimanche", "Capter les jours inhabituels"],
   ["Rareté du pays", "−log de la fréquence du pays dans l’historique appris", "Pays rarement observés"],
   ["Pays jamais vu pour l’utilisateur", "1 si cet utilisateur ne s’est jamais connecté depuis ce pays", "Détournement de compte"],
   ["Écart horaire", "Distance circulaire à l’heure déjà observée la plus proche", "Heures jamais vues"]],
  [4.0, 8.0, 4.4], "Variables du modèle d’anomalies", size=8)
HH(2, "Protocole")
P("Les journaux VPN sont générés par `generators/normal_activity.py` pour les deux entreprises fictives. Le modèle est entraîné sur 14 jours d’activité saine (une graine), puis testé sur 14 jours contenant une connexion nocturne depuis la Russie (autre graine). Le test est répété sur 5 graines par entreprise, soit 5 attaques par entreprise, et comparé à la règle déterministe HB-03.")
HH(2, "Première version : échec")
P("La première version (variables calculées sur tout l’historique, contamination 0,02) a échoué : rappel 0,40 pour Zellige Bank avec 46 faux positifs, rappel 0,00 pour Harmattan Télécom avec 20 faux positifs (VAL-011). En classant les événements par score, la connexion malveillante n’apparaissait pas parmi les premiers.")
CALLOUT("**Cause.** Un Isolation Forest n’isole pas plus vite une valeur située hors de la plage vue à l’apprentissage. Ici, « pays jamais vu » et « heure jamais vue » valaient toujours la même chose à l’entraînement (le pays de l’attaque n’y figure pas), donc ces variables ne servaient à rien. **Correction (v2).** Les variables de nouveauté sont calculées de façon séquentielle : chaque événement d’entraînement est décrit par l’historique qui le précède, comme en production. Une variable d’écart horaire est ajoutée et la contamination passe à 0,01.")
HH(2, "Résultats et lecture")
T(["Entreprise", "Méthode", "VP", "FP", "FN", "Précision", "Rappel", "F1"],
  [["Zellige Bank", "Isolation Forest v1", "2", "46", "3", "0,04", "0,40", "0,08"],
   ["Zellige Bank", "Isolation Forest v2", "5", "8", "0", "0,385", "1,00", "0,556"],
   ["Zellige Bank", "Règle VPN-01", "5", "0", "0", "1,00", "1,00", "1,00"],
   ["Harmattan Télécom", "Isolation Forest v1", "0", "20", "5", "0,00", "0,00", "0,00"],
   ["Harmattan Télécom", "Isolation Forest v2", "5", "4", "0", "0,556", "1,00", "0,714"],
   ["Harmattan Télécom", "Règle VPN-01", "5", "0", "0", "1,00", "1,00", "1,00"]],
  [3.3, 3.6, 1.0, 1.0, 1.0, 2.0, 1.8, 1.7], "Détection d’anomalies sur 5 graines par entreprise (VP : vrais positifs, FP : faux positifs, FN : faux négatifs)", size=8)
FIGURE(MP + "anomaly_eval.png", "Exécution de hunts/anomaly_eval.py (résultat de la version 2)", 14.5)
P("La version 2 retrouve toutes les connexions injectées (rappel 1,00) mais produit des faux positifs : 8 pour 5 vraies détections chez Zellige Bank, 4 pour 5 chez Harmattan Télécom. La précision est donc insuffisante pour déclencher une alerte seule. Le modèle est présenté comme un signal de tri complémentaire qui classe les connexions pour l’analyste. La règle HB-03 garde de meilleurs résultats quand la configuration du profil est connue, mais elle dépend justement de cette configuration.")
HH(2, "Limites")
B(["Cinq positifs par entreprise, une seule typologie d’attaque (connexion nocturne depuis un pays inhabituel) : les valeurs sont un plancher de validation, pas une performance réelle.",
   "Données synthétiques : le comportement humain réel (déplacements, télétravail) est plus bruité.",
   "Aucune comparaison avec d’autres algorithmes (par exemple LOF) à ce stade.",
   "Suite prévue : rejouer des attaques réelles au laboratoire et mesurer les faux positifs sur du trafic normal collecté par des agents Wazuh."])

# ------------------------------------------------------------------ 12 LLM
pagebreak()
HH(1, "Évaluation du LLM local")
HH(2, "Mise en place")
P("Le modèle Mistral 7B est servi en local par Ollama [15] (4,4 Go ; modèle décrit dans [12]), sans envoi de données à un service externe, ce qui est cohérent avec le cadre éthique du projet. Le script `thab/hypotheses.py` demande une hypothèse de chasse au format JSON avec une température de 0,2, en fournissant le profil de l’entreprise et la liste des techniques ATT&CK autorisées. Deux garde-fous s’appliquent : tout identifiant de technique hors de la liste est rejeté, et toute sortie reste une hypothèse « candidate », à valider par un analyste.")
FIGURE(MP + "ollama_list.png", "Modèle mistral:7b disponible dans Ollama", 9.0)
HH(2, "Protocole")
P("Le banc `hunts/llm_eval.py` tire 20 renseignements du jeu annoté (catégories hors « hors sujet », tirage équilibré par catégorie et déterministe) pour chaque entreprise. Trois mesures sont calculées : le taux de réponses exploitables (JSON valide avec au moins une technique autorisée), le taux de techniques proposées hors de la liste autorisée, et l’accord avec les hypothèses par règles (indice de Jaccard sur les techniques), qui est un repère et non une vérité terrain. Une revue humaine des hypothèses (colonne `verdict_analyste` du fichier CSV) est prévue mais n’a pas encore été faite.")
HH(2, "Résultats")
T(["Entreprise", "Renseignements", "Réponses exploitables", "Techniques hors liste", "Accord avec les règles (Jaccard)"],
  [["Zellige Bank", "20", "70 %", "0 %", "0,74"],
   ["Harmattan Télécom", "20", "80 %", "2,1 % (rejetées par le garde-fou)", "0,664"]],
  [3.6, 2.6, 3.4, 3.8, 3.0], "Évaluation de Mistral 7B sur 20 renseignements par entreprise (VAL-016, 02/12/2026)", size=8)
P("Entre 20 % et 30 % des sorties sont inexploitables, ce qui justifie le repli par règles déjà en place. Chez Harmattan Télécom, environ 1 technique proposée sur 47 était hors de la liste ; sans le garde-fou, elle aurait pu entrer dans une hypothèse. Avec 20 éléments par profil, la différence entre les deux entreprises n’est pas interprétable : ce sont des ordres de grandeur.")
HH(2, "Variabilité observée et correction du banc")
P("Deux exécutions identiques sur 3 éléments ont donné des résultats opposés : 66,7 % de réponses exploitables la première fois, 0 % la seconde (figures ci-dessous). La seconde exécution a eu lieu pendant que Wazuh occupait la mémoire du poste. Le banc comptait une erreur réseau ou un dépassement de délai comme une « sortie inexploitable », ce qui masquait la cause. Il a été corrigé (VAL-017) : les échecs sont maintenant séparés en « réseau ou timeout » et « sortie invalide », et une option `--timeout` (300 s par défaut) a été ajoutée. Les évaluations à 20 éléments (VAL-016) ont été exécutées le 02/12/2026, avant le déploiement de Wazuh (04/12) ; elles sont probablement peu touchées par ce problème, mais la v1 du banc n’enregistrait pas la cause de chaque échec : elles doivent être refaites avec le banc corrigé pour le confirmer.")
FIGURE(MP + "llm_n3_run1.png", "Évaluation sur 3 éléments, première exécution (2 réponses exploitables sur 3)", 14.5)
FIGURE(MP + "llm_n3_run2.png", "Évaluation sur 3 éléments, seconde exécution identique (0 réponse exploitable)", 14.5)
HH(2, "Limites et suite")
B(["Revue humaine non faite : le taux de pertinence des hypothèses est inconnu ; il faut au moins deux relecteurs pour mesurer l’accord.",
   "Un seul modèle et un seul prompt ont été testés ; temps de réponse non mesuré.",
   "Refaire l’évaluation à 20 éléments avec le banc corrigé et sans autre charge sur le poste."])

# ------------------------------------------------------------------ 13 Wazuh
pagebreak()
HH(1, "Déploiement de Wazuh et validation d’une règle")
HH(2, "Objectif")
P("Jusqu’au Go/noGo, les règles Wazuh étaient écrites mais jamais exécutées dans un vrai SIEM. L’objectif de ce chapitre est de déployer Wazuh et de vérifier qu’une règle de chasse issue d’une hypothèse ATT&CK se charge et se déclenche correctement.")
HH(2, "Déploiement")
P("Wazuh 4.14.0 est déployé en nœud unique avec les fichiers officiels `wazuh-docker` [16] sur Docker Desktop (WSL 2). Les étapes sont : génération des certificats, `docker compose up -d`, puis réglage `vm.max_map_count=262144` côté WSL, nécessaire au démarrage de l’indexeur. Les trois conteneurs (indexeur, manager, tableau de bord) tournent ; Docker dispose de 7,26 Go de mémoire, dont 2,2 à 2,7 Go utilisés par Wazuh. Un incident a eu lieu : le moteur Docker s’est bloqué (erreur 500 sur `docker compose`) et a été résolu en arrêtant WSL (`wsl --shutdown`) puis en relançant Docker Desktop.")
T(["Conteneur", "Rôle", "Port"],
  [["wazuh.manager-1", "Analyse des événements, règles, décodeurs", "1514 (agents), 55000 (API)"],
   ["wazuh.indexer-1", "Stockage et recherche (OpenSearch)", "9200"],
   ["wazuh.dashboard-1", "Interface web", "443"]],
  [4.5, 7.4, 4.5], "Composants Wazuh déployés", size=8)
FIGURE(MP + "docker_wazuh.png", "Les trois conteneurs Wazuh en fonctionnement dans Docker Desktop", 12.5)
FIGURE(MP + "wazuh_dashboard.png", "Tableau de bord Wazuh : aucun agent enregistré ; les alertes des dernières 24 h sont celles du système lui-même", 14.5)
HH(2, "Test de la règle HB-01 avec wazuh-logtest : version 1")
P("La règle `hunts/wazuh/hb01_password_spraying.rule.xml` (identifiant 100100) détecte des tentatives de connexion sur des comptes inexistants depuis une même adresse IP. Elle est copiée dans `/var/ossec/etc/rules/`, puis 12 lignes d’attaque extraites de `data/generated/zellige/auth.log` (même IP, un intervalle d’environ 12 secondes) sont passées dans l’outil `wazuh-logtest` [17]. Avec un seuil de 8 tentatives, les sept premières lignes déclenchent la règle native 5710 ; à la huitième, c’est la règle native 5712 (niveau 10, « brute force », technique T1110) qui se déclenche. La règle 100100 n’apparaît jamais (VAL-014).")
FIGURE(MP + "wazuh_5712.png", "Sortie de wazuh-logtest : la règle native 5712 se déclenche, la règle 100100 n’apparaît pas", 11.0)
CALLOUT("**Cause.** Wazuh contient déjà une règle de même logique (8 tentatives en 2 minutes, règle 5712), évaluée avant la nôtre : elle masque notre règle sur une attaque rapide. Ce n’est pas une erreur de syntaxe : le fichier était bien chargé.")
HH(2, "Test de contrôle et correction : version 2")
P("Pour confirmer que la règle est chargée et valide, le seuil a été abaissé à 6 tentatives (le reste de la règle est inchangé) et le test refait avec les mêmes 12 lignes. La règle 100100 se déclenche alors avant la règle native, avec la technique T1110.003 (Password Spraying) (VAL-015). La description a ensuite été mise en cohérence avec le seuil, et la règle apparaît dans l’interface Wazuh avec ses paramètres (fréquence 6, fenêtre 600 s, `if_matched_sid` 5710, même adresse IP source).")
FIGURE(MP + "wazuh_logtest_100100.png", "Sortie de wazuh-logtest : la règle 100100 se déclenche (technique T1110.003)", 11.0)
FIGURE(MP + "wazuh_regle_ui.png", "La règle 100100 dans l’interface Wazuh (Server management > Rules)", 14.5)
T(["Version", "Seuil", "Règle qui se déclenche", "Résultat"],
  [["v1", "8 tentatives en 10 min", "5712 (native)", "100100 masquée (VAL-014)"],
   ["v2", "6 tentatives en 10 min", "100100", "Se déclenche, T1110.003 (VAL-015)"]],
  [2.0, 4.6, 4.6, 5.2], "Résultats des tests de la règle HB-01 dans wazuh-logtest", size=8)
HH(2, "Interprétation et limites")
B(["Wazuh couvre déjà le password spraying rapide. L’apport de HB-01 est le lien avec l’hypothèse ATT&CK du profil et la fenêtre plus longue de 10 minutes.",
   "Le seuil de 6 est un choix de priorité, non calibré : les faux positifs n’ont pas été mesurés sur du trafic normal.",
   "La règle compte des tentatives et non des comptes distincts ; la requête OpenSearch avec cardinalité (`hb01_password_spraying.opensearch.json`) reste à exécuter sur des données indexées. Une piste est de surcharger la règle native 5712 avec `overwrite`.",
   "`wazuh-logtest` teste le décodage et les règles sur des lignes données ; ce n’est pas une ingestion de bout en bout. Aucun agent n’est connecté, la règle HB-03 n’est pas testée dans Wazuh, MISP et DFIR-IRIS ne sont pas déployés."])

# ------------------------------------------------------------------ 14 démonstration
pagebreak()
HH(1, "Démonstration de bout en bout")
P("Le script `scripts/demo_mi_parcours.py` rejoue toute la chaîne hors ligne, sans Wazuh : les trois renseignements du Go/noGo sont classés, notés pour chaque entreprise fictive, transformés en hypothèses ATT&CK candidates ; puis les chasses sont rejouées sur des journaux synthétiques avec attaques injectées, et le modèle d’anomalies désigne l’événement le plus atypique. L’option `--llm` ajoute l’hypothèse du LLM local.")
T(["Renseignement", "Catégorie", "Zellige Bank (banque, Maroc)", "Harmattan Télécom (opérateur, Côte d’Ivoire)"],
  [["INTEL-001 : fuite CNSS (cotation B1)", "data_leak_sale", "51,2 : chasse", "33,4 : archivage"],
   ["INTEL-002 : SIM swap Kenya (A2)", "mobile_money_fraud", "37,1 : archivage", "59,3 : chasse"],
   ["INTEL-003 : dark web africain +62 % (B2)", "data_leak_sale", "43,4 : surveillance", "55,3 : chasse"]],
  [5.2, 3.3, 3.9, 4.0], "Décisions du scoring sur les trois renseignements, par entreprise", size=8)
FIGURE(MP + "demo_etape1.png", "Démonstration, étape 1 : renseignement, score, décision et hypothèse par entreprise", 15.0)
FIGURE(MP + "demo_etape2.png", "Démonstration, étape 2 : chasses sur journaux synthétiques et signal d’anomalie", 15.0)
P("Le même code donne des décisions opposées selon le profil : la fuite CNSS est à chasser pour la banque et à archiver pour l’opérateur, le SIM swap fait l’inverse. C’est la démonstration que le modèle est piloté par la configuration et non par du code propre à un secteur. Les chasses HB-01 et HB-03 ont chacune une alerte avec rappel et précision de 1,00 sur ces journaux : les scénarios sont volontairement simples et ne prouvent pas la performance réelle.")
CALLOUT("**Défaut connu.** Dans l’hypothèse d’INTEL-003, la phrase générée se lit mal (« liés à les identifiants… ») : le modèle de phrase insère le titre du renseignement tel quel. C’est un défaut de rédaction du gabarit, à corriger ; il n’affecte pas le score ni les techniques.", "FDE9E7")

# ------------------------------------------------------------------ 15 qualité, suivi
pagebreak()
HH(1, "Qualité, dépôt et suivi")
HH(2, "Tests automatisés")
P("Le dépôt contenait 34 tests automatisés à la date de la capture (05/12/2026) et en compte 35 depuis la mise à jour du registre des sources (07/12/2026) (`pytest`) couvrant le scoring, l’Amirauté et le TLP, les profils, les collecteurs, les générateurs, les chasses hors ligne, le garde-fou du LLM, le modèle d’anomalies et le banc d’évaluation du LLM. Tous passent.")
FIGURE(MP + "pytest.png", "Exécution de pytest le 05/12/2026 : 34 tests réussis (35 depuis le 07/12)", 14.0)
HH(2, "Dépôt GitHub")
P("Tout le code, les profils, les règles, les journaux et les rapports sont versionnés dans le dépôt public https://github.com/nafidwassim/threat-hunting-afrique (licence MIT, guide de contribution, `.gitignore` excluant données réelles et secrets). Le travail a été mené en séances collectives sur le poste du chef de projet ; les validations passent donc par un seul compte GitHub à ce jour. Chaque membre peut ajouter ses propres contributions sous son nom, conformément au règlement.")
FIGURE(MP + "github.png", "Dépôt GitHub du projet (état au 05/12/2026)", 14.5)
HH(2, "Journal de validation : entrées de la période")
T(["ID", "Artefact", "Résultat observé", "Écart", "Correction"],
  [[r["id"], r["artefact"], r["resultat_observe"], r["ecart"], r["correction"]] for r in val_rows[10:]],
  [1.2, 3.0, 4.0, 4.2, 4.0], "Journal de validation, entrées VAL-011 à VAL-018 (fichier complet journals/journal_validation.csv)", size=7)
HH(2, "Décision de l’encadrant sur les sources (07/12/2026)")
P("L’encadrant a validé le registre des sources et le garde-fou, pour SRC-001 à SRC-009, avec trois réserves. Le registre `config/sources.yaml` et le code `thab/sources.py` appliquent cette décision : une source dont les réserves ne sont pas levées reste bloquée à la collecte, et l’accès Tor est toujours refusé par le code (VAL-018).")
T(["Source", "Décision", "Réserve de l’encadrant", "Suite donnée"],
  [["SRC-001 à 005 (crt.sh, InternetDB, dnstwist, INTERPOL, CybelAngel)", "Validées", "Aucune", "Utilisables"],
   ["SRC-006 (CERT nationaux)", "Validée avec réserve", "Renseigner les URL exactes des flux", "Rapport trimestriel du régulateur kényan renseigné ; URL officielles de maCERT et CI-CERT à confirmer : source bloquée tant que ce n’est pas fait"],
   ["SRC-007 (flux CTI ouverts)", "Validée avec réserve", "Renseigner les URL exactes des flux", "CISA KEV (dépôt kev-data, catalogue officiel) et RSS CERT-EU renseignés : utilisables. abuse.ch exige une clé gratuite : isolé dans SRC-011, non couvert par la décision, à soumettre à l’encadrant"],
   ["SRC-008 (Telegram)", "Validée avec réserve", "Liste de 5 canaux maximum à valider d’abord ; canaux publics via t.me/s, sans compte, sans interaction ni téléchargement ; données personnelles masquées ; rien de brut sur GitHub ni dans le rapport", "Aucun canal collecté ; liste à envoyer ; le code reste bloqué"],
   ["SRC-009 (Ahmia)", "Validée", "Métadonnées seulement ; le .onion passe uniquement par Whonix, avec une entrée séparée (access: tor) et le journal rempli avant chaque session", "Entrée SRC-010 créée (access: tor), toujours refusée par le code ; sessions manuelles dans Whonix avec le journal de collecte"]],
  [3.6, 2.4, 5.2, 5.2], "Décision de l’encadrant sur le registre des sources (07/12/2026)", size=7)
HH(2, "Écarts et suite")
T(["Condition du GO conditionnel", "État au mi-parcours"],
  [["Déployer la stack MISP, Wazuh et DFIR-IRIS et rejouer les chasses", "Partiel : Wazuh déployé, HB-01 testée avec wazuh-logtest ; MISP, DFIR-IRIS, agents et HB-03 restent à faire"],
   ["Faire valider les sources par l’encadrant", "Obtenu le 07/12/2026 : SRC-001 à 009 validées avec réserves (tableau ci-dessous) ; registre et code mis à jour (VAL-018) ; aucune collecte dark web lancée, journal de collecte vide"],
   ["Captures des renseignements et dépôt GitHub", "Dépôt GitHub ouvert et public ; captures d’exécution réalisées ; captures (archive et empreinte SHA-256) des trois renseignements à faire"],
   ["Profil inédit de l’encadrant et recalibrage sur items réels", "Non fait : profil inédit non encore reçu ; scoring non recalibré sur des items réels"]],
  [6.2, 10.2], "Conditions du GO conditionnel : état au mi-parcours", size=8, first_bold=True)
HH(2, "Prochaines étapes jusqu’à la soutenance")
T(["Action", "Livrable attendu"],
  [["Connecter des agents Wazuh, tester HB-03, mesurer les faux positifs", "Rapport de chasse avec métriques sur trafic normal et attaques rejouées"],
   ["Déployer MISP, importer les bundles STIX, déployer DFIR-IRIS", "Capture d’import STIX, cas ouvert dans DFIR-IRIS"],
   ["Envoyer à l’encadrant la liste Telegram (5 canaux maximum), les URL maCERT et CI-CERT et la question sur abuse.ch (clé gratuite)", "Réserves de l’encadrant levées ou refusées par écrit"],
   ["Collecte journalisée une fois les réserves levées, avec le journal rempli avant chaque session", "Journal de collecte dark web renseigné et validé par l’encadrant"],
   ["Refaire l’évaluation du LLM avec le banc corrigé et relecture humaine par deux personnes", "Taux de pertinence et accord entre relecteurs"],
   ["Recalibrer le scoring sur des items réels, double annotation", "Nouvelles métriques et seuils justifiés"],
   ["Passer le profil inédit de l’encadrant", "Résultat du test de généricité"],
   ["Rapport PDF final, PowerPoint, démonstration déployée", "Livrables de la soutenance"]],
  [8.6, 7.8], "Plan jusqu’à la soutenance", size=8)
HH(2, "Risques mis à jour")
T(["Risque", "Probabilité / impact", "Mitigation"],
  [["Mémoire du poste insuffisante quand Docker, Wazuh et Ollama tournent ensemble", "Forte / moyenne", "Ne pas lancer l’évaluation du LLM pendant les tests Wazuh ; option `--timeout` ; arrêter les services inutiles"],
   ["Règles personnalisées masquées par des règles natives", "Moyenne / moyenne", "Toujours tester dans wazuh-logtest ; utiliser `overwrite` ou des seuils justifiés"],
   ["Sorties du LLM variables ou inexploitables", "Forte / moyenne", "Garde-fou et repli par règles ; relecture humaine ; banc qui sépare timeout et sortie invalide"]],
  [5.6, 3.0, 7.8], "Risques ajoutés ou mis à jour au mi-parcours", size=8)
