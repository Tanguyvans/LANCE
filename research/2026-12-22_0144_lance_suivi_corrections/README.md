# LANCE — quelles preuves demander avant de clore une alerte ?

**Conclu** pour les contrôles hors ligne et la réanalyse. Revue du 22 décembre 2026. L’étude auprès de lecteurs reste à faire.
Ouverture le 2026-12-22 à 01:44. Dernière révision du rapport le 2026-12-22 01:47 (Europe/Brussels, UTC+01:00).

[Tests reproductibles](tests.md) · [Temps et arrêt](mesures.md) · [Fiche de deux pages](report.pdf) · [Source LaTeX et figure](report.tex) · [Objectifs](../../objectifs/README.md)

## Priorité proposée pour O2 et O5

**Une alerte disparaît, puis revient. Peut-on dire qu’elle a été corrigée entre les deux audits ?** Sur trois relevés fictifs A, B et C, A et C signalent la même température excessive. À B, un fichier absent, un contrôle interrompu et une lecture sous le seuil produisent les mêmes deux bilans successifs. Le risque baisse puis remonte. Même la lecture sous le seuil ne prouve pas une réparation durable.

Le [comparateur](../../src/agent/reporting/drift.py#L340-L352) compte les alertes confirmées qui ont disparu. L’[interface](../../src/static/app.js#L3152-L3165) les appelle « corrigées ». À l’inverse, une confirmation devenue trop faible pour le [rapport principal](../../src/agent/report_evidence.py) peut rester inchangée dans la comparaison. Les [neuf cas](tests.md) caractérisent le comparateur au commit `6bf6fac`. Les libellés ont été lus dans le code. Aucune mesure de fréquence en exploitation ni observation d’un utilisateur.

**Cas décisif.** Cacher le relevé B. Dans une histoire, l’anomalie persiste. Dans l’autre, elle cesse puis revient. Un journal indépendant horodaté permet de départager ces histoires, mais les dossiers visibles sont identiques. À C, la formulation défendable est « Alerte observée à nouveau, continuité inconnue ». Une personne peut deviner juste sans disposer de preuve.

## Expérience à préenregistrer

La [fiche](report.pdf) situe la question par rapport aux travaux sur le suivi des alertes et aux règles de clôture de Tenable. L’apport à tester est l’effet de la présentation des preuves sur la qualité des décisions humaines.

1. Préparer des cas avec correction vérifiée, persistance, contrôle manquant, preuve périmée, équipement différent ou identité ambiguë. Garder la vérité terrain cachée. Faire annoter séparément ce que les pièces visibles permettent de conclure.
2. Répartir au hasard quatre versions du bilan entre lecteurs et cas. Comparer les termes actuels, un libellé neutre, une règle exigeant un contrôle négatif récent et indépendant sur le même équipement, puis cette règle avec accès aux preuves. Chaque lecteur voit une seule version par cas.
3. Compter les clôtures sans justification **par dossier présenté**. Mesurer aussi l’exactitude factuelle, la part des vraies corrections reconnues, les abstentions et le temps de revue. Tenir compte des répétitions par lecteur et par famille de cas.
4. Fixer avant collecte les marges acceptables sur le rappel des corrections et le temps. À contraintes égales, exiger une baisse des clôtures injustifiées face aux deux solutions simples. Si le libellé seul suffit, l’intérêt supplémentaire de la vue détaillée reste à démontrer.

## Deux autres questions ouvertes

- **O1 et O4.** [Ordre des notifications et du signal d’arrêt](mesures.md). Mesurer séparément la demande et la cessation effective d’activité.
- **O3 et O5.** [Temps par comparaison exploitable](mesures.md). Conserver toutes les tentatives et distinguer les reprises des répétitions prévues. Le pilote d’octobre ne départage pas Hybrid et Full.

Cette note prolonge le [suivi des changements](../2026-12-15_2046_securite_ot_et_drift/README.md), le [protocole de sûreté, preuve et coût](../2026-12-21_2347_lance_surete_preuves_cout/protocole.md) et les [idées de tests LANCE](../2026-12-22_0130_idees_tests_lance/README.md). Aucun changement du produit ni lancement en laboratoire.
