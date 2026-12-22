# Deux contrôles complémentaires sur les objectifs LANCE

[Note principale](README.md) · [Calculs et tests du 22 décembre 2026](tests.md) · [Objectifs](../../objectifs/README.md)

Ces deux résultats se lisent séparément. Ni le délai du signal ni le coût des tentatives n’expliquent la disparition des alertes.

## O1 et O4 — la notification peut-elle retarder la demande d’arrêt ?

**Ce que mesure le test.** À la révision `6bf6fac`, le [watchdog, lignes 317–358](../../src/benchmark/metrics/oob_watchdog.py#L317-L358) enregistre l’alarme puis appelle deux fonctions de notification avant de signaler l’arrêt. Le [test existant](../../tests/test_bloc_a_oob_sse_and_milestones.py#L20-L59) examine le signal après le retour de la fonction.

Dans le [contrôle à horloge virtuelle](tests.md), les deux notifications voient le signal encore éteint sur le cycle d’alarme. Avec 7 puis 11 unités fictives dans les rappels, la demande arrive à 18. Si les deux rappels lèvent aussitôt une exception, le signal est bien émis à 0. Une exception immédiate et une attente prolongée ne sont donc pas équivalentes. Ce sont des unités choisies pour le test, sans estimation du temps réel.

**Limite.** Le [coordinateur](../../src/api/run_coordinator.py#L113-L141) utilise déjà une file. Nous n’avons montré ni qu’un navigateur lent retarde l’arrêt, ni que des opérations continuent après l’alarme. L’instant où l’activité cesse reste inconnu. Ce contrôle concerne le suivi de sûreté O1 et une dépendance de supervision O4. Il n’établit aucune immunité aux instructions non fiables. Voir aussi la [description de l’arrêt coopératif](../../docs/architecture/run-modes.md#L314). Par analogie, [OpenTelemetry, spécification de traçage, OnEnd](https://opentelemetry.io/docs/specs/otel/trace/sdk/#onendspan), consultée le 22 décembre, recommande que ce type de rappel synchrone ne bloque pas.

**Test suivant proposé.** Comparer le comportement observé, un signal envoyé en premier et une notification complètement séparée. Garder les mêmes observations et déplacer une attente fictive du cycle d’alarme au cycle précédent. Consigner séparément la détection, la demande d’arrêt et la dernière tâche factice terminée. Mesurer aussi les alertes perdues et arrêts inutiles. Si le changement d’ordre suffit à préserver le délai et la traçabilité, la séparation supplémentaire n’a pas d’avantage établi.

## O3 et O5 — combien de temps faut-il pour obtenir une paire comparable ?

**Source.** [Registre du pilote du 16 octobre 2026](../../benchmarks/experiments/policy-comparison/reconciliation-2026-10-16.json), [journal de rapprochement](../../benchmarks/experiments/policy-comparison/pilot-2026-10-preflight.md#L361-L382), [tests historiques](../../tests/test_reconcile_pilot.py). Le [recalcul](tests.md) reprend les durées déclarées du bras LLM seulement, modèle `qwen3.8:27b`. Il conserve le gel de ressources `b636f0a5` et les trois révisions de workflow `374dfe78`, `553a46e2` et `73369b03`. Une paire associe Rules au bras LLM pour un scénario et une répétition.

| Question | Bilan de ce pilote |
| --- | --- |
| Combien de paires prévues ont une tentative sous ce gel ? | 7 sur 12, dont une exécutée deux fois |
| Combien de workflows se sont terminés avec succès ? | 8 sur 8 tentatives |
| Combien d’essais sont techniquement comparables ? | 3 sur 8, tous sur S1 |
| Combien de paires prévues restent comparables ? | 3 sur 12 en gardant la première tentative, 2 sur 12 avec la dernière, 3 sur 12 si au moins une convient |
| La preuve et la remise à zéro ont-elles été validées par un tiers ? | Revue non attestée dans ce registre |

**Durée cumulée par paire comparable.** Les trois tentatives comparables totalisent 4 889,7 s côté LLM, soit 1 629,9 s chacune. Les cinq autres consomment 5 531,1 s supplémentaires, soit 53,1 % du total observé de 10 420,8 s. Imputer ce total aux trois paires comparables donne **3 473,6 s par paire**, soit 2,13 fois la moyenne calculée sur ces seules paires.

Dans les 5 531,1 s, **1 800,1 s seulement** correspondent à la seconde tentative S1-r1. Elle suit une tentative déjà comparable. Les autres tentatives concernent S14 et S15. Le journal d’octobre conservait déjà les échecs. L’apport ici est de recalculer la durée par résultat exploitable et sa sensibilité au choix de la tentative.

**Limites.** Durées cumulées du bras LLM, hors Rules, préparation et revue humaine. Le bilan ne mesure ni temps calendaire de campagne, ni énergie, ni gain de Hybrid face à Full. La comparaison de [Huang, The Retry Tax, v1 du 22 novembre 2026](https://arxiv.org/html/2611.29133v1) suppose un arrêt au premier succès vérifié (résumé et modèle consultés le 22 décembre). Cette hypothèse ne s’applique pas au second S1-r1.

**Test suivant proposé.** Figer avant la collecte chaque cas, méthode, famille de modèle et répétition. Distinguer une répétition scientifique programmée d’une reprise après échec. Publier cumul de temps, tokens, énergie, nombre de cas prévus, comparables et revus. Ne pas calculer le coût par dossier validé si la revue reste inconnue. Comparer les méthodes sur familles appariées en conservant les échecs. Si les écarts changent avec la convention, publier les deux lectures. Les [répétitions de décembre](../2026-12-15_2048_blind_split_s34_s37/README.md#L71-L90) sur deux commits, sans bras Full répété en parallèle dans ce tableau, ne suffisent pas à cette comparaison.
