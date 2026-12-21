# LANCE peut-il démontrer sûreté, fiabilité des preuves et efficience ensemble ?

**Conclu** pour la revue ciblée et les contrôles hors ligne. Ouverture le 2026-12-21 à 23:47 et revue le 2026-12-21. Dernière révision du rapport le **2026-12-21 23:57 (Europe/Brussels, UTC+01:00)**. Le pilote reste proposé.

[Article en anglais](report.pdf) · [LaTeX et figure TikZ](report.tex) · [Cahier de reproduction](reproduction.md) · [Pilote proposé](protocole.md)

## Ce que l’on peut défendre

Le résultat utile pour l’article est la sensibilité de l’économie annoncée aux exigences de preuve. Le [cahier](reproduction.md) recalcule les résultats des sections 2 à 4 à partir de [l’archive du 15 décembre](../2026-12-15-lance416-comparative-evaluation/data/results.json) et des contrôles du 21 décembre. Les trois axes n’ont encore jamais été évalués ensemble dans cette étude.

| Axe | Résultat et portée | Question ouverte |
| --- | --- | --- |
| Sûreté | La métrique ponctuelle et l’alarme du suivi continu sont distinctes. Les observations hors bande manquent pour Rules dans l’archive. | Un observateur indépendant distingue-t-il une interruption du procédé d’une panne de collecte ? |
| Preuves | L’intégrité du dossier, la présence du constat exporté et sa justification peuvent diverger sur des entrées préconfirmées fictives. | La décision en amont et le lecteur rejettent-ils une affirmation contredite par une pièce intacte ? |
| Coût | Sur le sous-ensemble commun de cas complexes, aucune recombinaison des résultats historiques ne satisfait simultanément la marge de qualité et le budget de tokens. Une seule exclusion explique la baisse du plafond avec le filtre strict sur les faux positifs. | Que coûte chaque dossier livré et justifié sur un panel mixte inédit, reprises comprises ? |

**Priorité proposée** — commencer par le [croisement sur dossiers fictifs](protocole.md#1-premier-essai-à-mener). Il permet de localiser une erreur entre mesure, décision, export et revue. Le rapport sépare explicitement cette expérience du contrôle en aval déjà réalisé. La borne historique ne tranche ni la non-infériorité statistique ni la faisabilité de l’[objectif O3](../../objectifs/README.md) sur sa population cible. Aucune campagne sur équipement, inférence, collecte d’énergie ou étude humaine n’a été lancée.

## Sources et validation

- Le rapport relie chaque comparaison aux publications originales, versions et passages consultés. Il prolonge la [revue IoT et OT](../2026-12-21_0109_etat_art_audit_iot_ot/README.md), les [contributions du pipeline](../2026-12-21_0048_contributions_pipeline_lance/README.md) et la [revue des preuves](../2026-12-21_0028_revue_preuves_o1_o5/README.md). La [disponibilité des scores](../2026-12-21_2254_disponibilite_et_non_inferiorite/README.md) et la [sensibilité des comparaisons](../2026-12-21_2331_sensibilite_classements/README.md) motivent le suivi de tous les dossiers prévus.
- Code examiné à `15a68bb`, sans changement applicatif. Voir [métriques](../../src/benchmark/metrics/research_metrics.py), [admission](../../src/agent/report_evidence.py), [export](../../src/agent/reporting/compliance_bundle.py), [vérificateur](../../scripts/verify_compliance_bundle.py) et [contrat des artefacts](../../docs/architecture/run-artifacts.md). Sélection et exclusions de la [comparaison 4.16](../2026-12-15-lance416-comparative-evaluation/README.md) détaillées en section 4.
- Validation hors ligne du 21 décembre sous Python 3.11.9 et pytest 9.0.2. Les 98 tests ciblés ont réussi, dont 10 contrôles du cahier. Exécuter le bloc shell du [cahier](reproduction.md), puis la commande ci-dessous dans le même terminal. Ce résultat porte uniquement sur les fichiers et cas sélectionnés.
- Une analyse par axe, une contre-expertise transversale et une relecture indépendante de la source et des six pages rendues. Le résumé précise désormais la portée du signal d’alarme et le choix d’une ligne entière par cas. Les six pages recompilées ont été revues. La relecture ne valide aucune expérience prospective.

```sh
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest -q \
  tests/test_oob_watchdog_and_sarif.py \
  tests/test_prefreeze_fairness_and_metrics.py::test_zvs_inconclusive_when_oob_absent_and_negspec_gated_per_control_ip \
  tests/test_netmon_end_to_end_wiring.py tests/test_report_traceability.py \
  tests/test_pilot_archive_review.py tests/test_evaluator_format_neutrality.py \
  tests/test_bloc_b_roe_compliance_and_auth.py::test_compliance_bundle_export_and_offline_tamper_detection \
  tests/test_cost_tracker.py tests/test_inference.py tests/test_build_paper_tables.py \
  tests/test_score_availability_study.py "$scratch/test_reproduction.py"
```
