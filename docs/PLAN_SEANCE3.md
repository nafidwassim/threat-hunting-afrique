# Plan de la séance 3 (mi-parcours, 3 h) - minimum de démonstration

1. **Rappel (5 min)** : modèle générique en 7 étapes, 2 entreprises fictives + 1 profil inédit.
2. **Démonstration de bout en bout (10 min)** : `python scripts/demo_mi_parcours.py` (option `--llm` si Ollama tourne).
   Montrer : même renseignement, décisions différentes selon l'entreprise (INTEL-001 -> chasse pour la banque, archivage pour l'opérateur).
3. **Composants d'IA et métriques (15 min)** : scoring (F1 macro 0,706), classifieur (0,50 ML / 0,90 lexique optimiste),
   anomalies (rappel 1,0 / précision 0,39-0,56), LLM (70-80 % exploitables, 0-2 % techniques inventées rejetées).
4. **Chasses MITRE / Wazuh (15 min)** : HB-01 et HB-03, hypothèses candidates, règles XML ; dire clairement si Wazuh est déployé ou non.
5. **Honnêteté (5 min)** : données synthétiques, collecte dark web non commencée tant que l'encadrant n'a pas validé les sources,
   résultats provisoires. Montrer `journals/journal_validation.csv` (échecs et corrections inclus).
6. **Suite jusqu'à la soutenance** : déployer Wazuh/MISP, relecture humaine du LLM, recalibrage sur éléments réels, profil inédit du jury.
