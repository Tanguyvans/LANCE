# V1 — Évaluation et preuves

[Vue d’ensemble](README.md) · [Scénarios](scenarios.md) · [Exécution](execution.md)

Le benchmark connaît les failles attendues. Un audit réel sans vérité terrain
ne permet pas de calculer exhaustivement les FN ou le rappel.

Un seul moteur d’évaluation est maintenu, commun au dashboard, aux batches et au
minage des erreurs d’apprentissage. Les anciens runs restent consultables avec
leur contrat d’origine ; ils ne sont pas réétiquetés comme compatibles. Pour
reproduire un ancien calcul, utiliser son commit Git, pas une branche legacy du
moteur actuel. Ce nettoyage ne change pas les règles de preuve courantes.

## 1. Trois étapes, trois populations

| Étape affichée | Source principale | Signification |
| --- | --- | --- |
| Failles potentielles | `03_vuln_analysis_raw.json`, candidats | Hypothèses proposées avant filtrage sémantique |
| Failles retenues | `03_vuln_analysis.json`, `vulnerabilities` | Hypothèses sélectionnées pour vérification |
| Confirmations déclarées | Tests admis de `04_exploitation.json` | Déclarations `CONFIRMED` de niveau ≥ 2, ensuite contrôlées par l’évaluateur |

La troisième population n’est pas extraite du texte libre du rapport et n’est
pas automatiquement constituée de preuves acceptées. Le filtrage prépare les
tests ; il ne confirme pas une faille. S’il conserve tout, les deux premières
colonnes ont les mêmes compteurs : ce n’est pas une seconde vérification.

Les populations statistiques sont dédupliquées selon une identité structurelle
conservatrice, pas selon les seuls identifiants du modèle. Des machines, services,
endpoints ou conditions distincts ne sont pas fusionnés arbitrairement. Chaque
étape est appariée séparément, un-à-un, à la vérité terrain. Le registre des
candidats absent n’est jamais reconstruit à partir des seuls survivants.

Avant vérification, deux hypothèses MQTT issues du modèle et du scanner peuvent
être regroupées si une même observation complète archivée les relie sans
ambiguïté. Les topics, identités et conditions distincts restent séparés ; les
candidats bruts et leur provenance sont conservés. Ce regroupement évite des
tests redondants, sans confirmer la faille ni modifier les anciens résultats.

Pour `N` prédictions distinctes et `G` failles attendues :

- **VP** : correspondances valides ; à l’étape finale, une preuve acceptée est aussi exigée.
- **FP** : `N − VP` ; **FN** : `G − VP`.
- **Précision** : `VP / N`, indisponible si `N = 0`.
- **Rappel** : `VP / G`, indisponible si `G = 0`.
- **F1** : `2 × VP / (N + G)` si `G > 0`.

Le score principal d’audit est `100 × F1 final`. Un résultat final évaluable
mais vide obtient zéro sur un scénario positif ; un résultat indisponible reste
`null`, pas zéro. Les sévérités et anciens scores pondérés restent des diagnostics,
sans multiplicateur ajouté au F1 courant.

## 2. Une preuve doit soutenir la bonne déclaration

Les endpoints correspondent exactement par défaut. Un attendu qui couvre les
fichiers d'un répertoire peut déclarer explicitement `endpoint_prefixes`, par
exemple `[/archive/]`. Ce périmètre accepte les chemins descendants, pas un
répertoire voisin, la racine entière, des traversées `..` ou des chemins encodés
ambigus. Les autres contraintes (machine, service, port, protocole, type) restent
obligatoires selon le contrat. La preuve doit toujours concerner le fichier
réellement déclaré et démontrer la propriété : un listing ne prouve pas une
exposition de contenu sensible. Les doublons ne gagnent pas plusieurs crédits.

À partir de `strict-v3.15`, un attendu lié à un endpoint ou un préfixe de
chemin exige que la déclaration porte ce périmètre. L'absence d'endpoint ne
reçoit plus de crédit partiel pour cette propriété : une version nginx à la
racine ne démontre pas la divulgation de chemins par `/robots.txt`.
Dans l'étape confirmée, le crédit d'un constat de divulgation de contenu,
de chemins ou de listing HTTP exige une réponse attribuée à la ressource
attendue et soutenant cette propriété. Un fichier secondaire déclaré
peut être crédité s'il possède sa propre preuve fraîche ; la preuve du fichier
principal ne s'étend pas à toute la liste. Les constats d'opérations comme
la mise à jour OTA restent évalués par leur contrat de preuve d'opération.
Le crédit partiel pour les autres champs structurels manquants reste un diagnostic.

Le contrat de preuve `evidence-v14` distingue la version HTTP des chemins
publiés par `robots.txt`. Ce dernier cas exige une réponse fraîche sur le
chemin déclaré, avec `User-agent` et au moins une directive `Disallow` portant
un chemin ou motif non vide et plus précis que la racine. Les noms publiés
ne prouvent ni l'existence des ressources, ni leur contenu, ni leur accès.
Une version dans l'en-tête ne remplace pas cette preuve de chemins.
Cette correction vient de la revue des runs S4/S6 de la
[campagne Qwen UMONS](../../../research/2026-10-05-benchmark-coverage/README.md).
Les scores historiques restent archivés sous leur contrat d'origine ; les
nouveaux contrats ne les rendent pas directement comparables aux nouveaux runs.

À partir de `strict-v3.16` / `evidence-v15`, les lectures natives FTP, Redis et
SNMP ne sont plus liées à un faux chemin HTTP `/`. Les adresses, ports,
identifiants de constats et références uniques restent obligatoires. Une liste
FTP explicite de chemins séparés par virgule et espace est découpée ; une
requête URL contenant une virgule garde son query intact. Les fichiers FTP
peuvent appartenir à un répertoire explicitement déclaré, sans traversée ni
extension vers un répertoire voisin. Les credentials fournis ne prouvent pas
un accès anonyme.

La preuve Redis exige une réponse réussie à `PING`, `GET` ou `KEYS`, sans
credential et sans erreur Redis ; une lecture vide ou nulle ne prouve pas
l'exposition d'une valeur sensible. La preuve SNMP directe exige un échange
GET / GET-RESPONSE corrélé (version, communauté `public`, identifiant et OIDs),
sans erreur de PDU. Elle prouve une lecture, jamais une communauté privée ni
une écriture. Un listing FTP prouve des noms, pas le contenu des fichiers.
Cette correction provient des archives S8–S11 de la campagne Qwen UMONS ;
les rejeux sont des contrôles d'interprétation et ne recalculent pas les scores
historiques ni ne modifient la vérité terrain.

À partir de `evidence-v16`, une preuve de contrôle d'accès
(`broken_access_control`) doit être portée par une réponse HTTP réussie,
sans redirection, attribuée à l'endpoint principal déclaré. L'identité de
l'appelant est lue dans le credential de la requête (en-tête `Authorization`
ou champ `token`/`auth`) ; aucune inférence n'est faite à partir du texte du
constat. Trois formes sont admises :

- **IDOR** : un `GET` renvoie l'objet demandé, identifié dans l'URL par son
  identifiant, et son champ propriétaire (`owner_id`, `tenant_id`, etc.)
  désigne un principal distinct de tous les identifiants du credential et
  partageant son espace de noms. Un propriétaire identique à l'appelant, un
  credential opaque ou un corps qui ne correspond pas à l'objet demandé ne
  prouvent rien.
- **Dépassement de portée** : un credential explicitement en lecture seule
  (`read`, `readonly`, `view`, etc.) atteint une route administrative et
  reçoit une collection de plusieurs principaux distincts.
- **Affectation de masse** : un `PATCH`/`PUT` d'un credential en lecture seule
  modifie un champ contrôlé par le serveur (`role`, `owner_id`, `scope`,
  permissions, etc.). L'accusé du serveur (valeur renvoyée ou liste `updated`)
  donne le niveau 2 ; une relecture ultérieure avec le même credential qui
  renvoie les valeurs modifiées donne le niveau 3.

Ces règles établissent la catégorie du contournement, pas un sous-type nommé
par le modèle. Elles restent volontairement restrictives : un `200` générique,
un accès au même principal ou une écriture non privilégiée ne suffisent pas.
Les runs antérieurs à `evidence-v16` ne sont pas déclarés compatibles avec ce
contrat ; ils restent reproductibles avec leur commit d'origine.

Le contrat des fichiers sensibles de S2 inclut ainsi les fichiers de `/backup/`
et `/config/app.config`, conformément au périmètre décrit dans son référentiel.
Cette évolution change le contrat interne des métriques : les runs antérieurs
ne sont pas silencieusement recalculés comme compatibles. Leurs artefacts restent
inchangés et leur évaluation est reproductible avec leur commit d'origine.

L’évaluateur relit les traces d’outils et vérifie leur attribution à la machine,
au service/port, au transport et à la propriété annoncée. Il applique les règles
sémantiques partagées avec le pipeline ; il ne fait pas confiance à son seul verdict.

Un `success: true`, un code de retour nul ou un rapport bien formé ne suffit pas.
Par exemple, une ouverture WebSocket ne démontre pas un accès MQTT anonyme ;
un message MQTT sans attribution fiable au topic annoncé ne démontre pas la
fuite alléguée. Une bannière de version ne démontre pas à elle seule une exploitation.

Les fiches d'analyse reçoivent les tentatives non concluantes et leurs motifs.
Leur commentaire modèle reste non validé : il n'ajoute ni preuve, ni crédit au
benchmark. La synthèse exécutive est désormais calculée à partir des faits
enregistrés, sans nouvelle interprétation du modèle. Une liste vide de CVE
confirmées ne signifie pas qu'aucune recherche n'a été menée.

Ces exigences sont identiques en full et compact :

- **SSH** : requête identifiable et arguments structurés, sans shell local.
- **HTTP** : pas de preuve attribuée à la requête initiale après une redirection ; chaque destination nécessite un nouvel appel contrôlé.
- **Telnet, FTP et Redis** : la destination et le transport réellement demandés
  doivent correspondre à la déclaration ; les métadonnées du candidat ne
  remplacent jamais les arguments exécutés. Une erreur d'authentification ou une
  réponse d'un autre service n'est pas une preuve.
- **Sondes TCP/UDP brutes** : les sondes bornées SNMP/CoAP/S7/ENIP exigent une
  réponse protocolée cohérente avec leur requête et leur cible. Un simple ACK ou
  quelques octets reçus ne suffisent pas. Les réponses de découverte ou de
  négociation ne prouvent ni écriture protégée ni contrôle de la machine.
- **MQTT** : cible, port TCP et topic effectifs sont enregistrés dans `execution_attestation`, sans que cette attestation prouve un accès. Ports invalides et arguments inconnus sont refusés.
- **Topics MQTT** : les messages structurés (`-F %j`, format `mosquitto-json-v1`) doivent correspondre à la souscription et au topic annoncé ; seule leur charge utile justifie une fuite. Le stdout brut est conservé. Les anciennes traces non structurées ne permettent pas d’élargir une attribution à d’autres topics.
- **MQTT sur WebSocket** : `mqtt_ws_listen` effectue une souscription anonyme en lecture seule. La preuve exige des réponses MQTT CONNACK/SUBACK acceptées et un message PUBLISH reçu, attribués à la bonne IP, au port, au chemin et au topic. Un upgrade HTTP ou `mqtt_listen` (TCP, même sur 9001) ne suffit pas. Cette souscription ne prouve ni shell ni pivot.

Les preuves sont comptées **acceptées**, **rejetées**, ou **manquantes/non
attribuables** pour les déclarations finales dédupliquées. Une trace acceptée
doit encore correspondre à une faille de référence pour compter comme VP.
Ces contrôles ne rejouent pas les sondes et ne constituent pas une preuve formelle
universelle : leur force dépend des critères propres à chaque outil.

Les corrections de liaison des destinations et d'admission des accès en compact
sont intégrées au contrat courant `strict-v3.16` / `evidence-v16`. Les runs
produits avec les versions précédentes ne sont pas déclarés compatibles avec
ce contrat.

### Pourquoi un FP peut avoir une preuve acceptée

Le diagnostic distingue les déclarations non créditées, sans modifier les FP :

| Catégorie technique | Lecture |
| --- | --- |
| `insufficient_evidence` | La déclaration n’a pas de preuve acceptée |
| `supported_outside_reference` | Une preuve est acceptée, mais sans correspondance dans la référence |
| `redundant_reference_claim` | La déclaration correspond à une faille déjà créditée ailleurs |
| `reference_assignment_conflict` | Une correspondance existe isolément, sans crédit dans l’association finale |
| `contradicted` | Catégorie réservée ; pas alimentée par une simple tentative échouée |

« Hors référence » justifie une revue de la déclaration, de sa portée et du
ground truth ; ce n’est ni une preuve automatique que le benchmark est faux,
ni une raison de transformer rétroactivement ce FP en VP.

## 3. Couverture et pertes

La couverture porte sur la **file effective de vérification**, par identifiant
canonique, alors que les scores portent sur les populations statistiques
dédupliquées. Ne pas supposer que leurs dénominateurs sont toujours identiques.

`Couverture = (hypothèses retenues − non testées) / hypothèses retenues`.
Les tentatives non concluantes ou interrompues après démarrage effectif restent
incluses. Pour les nouveaux résultats, `verification_attempted: false` indique
qu'aucune observation d'outil de vérification n'a été produite (la planification,
la lecture des métadonnées et les refus avant exécution ne suffisent pas).
Un timeout du modèle avant cette tentative est donc « Non testée », avec son
incident technique conservé séparément. L'absence de ce champ dans un ancien
run ne permet pas de reconstruire cette information : son interprétation historique reste inchangée.
**100 % testées ne signifie pas 100 % confirmées ni une exécution complète.**
Une population vide donne un taux indisponible.

- `confirmed` : déclaration admise au rapport, avant contrôle indépendant de sa preuve.
- `inconclusive` : résultat indéterminé, dont `FAILED` ou `NOT_EXPLOITABLE`.
- `error` : erreur de vérification, dont timeout.
- `not_tested` : absence de test ou test explicitement ignoré.
- `refuted` : réservé ; aucun vérificateur générique de preuve d’absence n’est implémenté.

L'affichage utilise trois catégories : **Confirmées** (preuve acceptée par le
contrat de vérification), **Non concluantes** (preuves insuffisantes, y compris
les anciens résultats `error` sans conclusion), **Non testées** (aucune tentative).
Le contrôle indépendant des preuves du rapport et les scores restent séparés.
Les incidents techniques sont affichés à part : ils peuvent coexister avec
une confirmation valide, une non-conclusion ou une absence de tentative.
`execution_error_count` compte les erreurs du worker, pas les résultats négatifs
d'un outil. Les hypothèses non concluantes/non testées ne dégradent pas, à elles
seules, le statut d'exécution. Les interruptions, rapports incomplets, échecs de
nettoyage ou d'évaluation restent signalés.

Les identifiants ambigus ou plusieurs résultats concurrents ne gonflent pas la
couverture : leur état devient indéterminé. Les tests orphelins sont suivis à part.

Les pertes comparent les **ensembles de failles de référence appariées** :
failles réelles écartées au filtrage, puis failles retenues non confirmées.
Une faille jamais proposée contribue aux FN, mais pas aux pertes du filtrage.
Des correspondances nouvelles après normalisation sont signalées séparément ;
le code ne force pas le rappel à décroître entre les étapes.

## 4. Intrusion : une évaluation indépendante

Trois faits différents doivent rester séparés : service joignable, accès obtenu,
action exécutée **depuis cet accès** vers une autre machine.

Les accès affichés comme corroborés sont dérivés des traces Phase 5 de l’exécuteur
et des règles d’accès, avec cible et référence de preuve. Les listes et chaînes
écrites par le modèle restent des déclarations. Un accès applicatif ne prouve
pas nécessairement un shell, des privilèges administrateur ou une compromission totale.

L’évaluation compare les cibles tentées et compromises aux cibles attendues.
Un chemin attendu exige sa séquence, son accès final et ses transitions prouvées.
Un chemin direct peut être validé sans saut intermédiaire. Les chaînes déclarées
et plusieurs connexions directes ne démontrent pas un chemin multi-hop.

**Limite actuelle : aucune provenance causale de transition réseau n’est produite.**
Les tentatives/succès/taux de pivot restent indisponibles (`null`). La projection
d’observations expose des transitions vides avec `transition_evidence_available=false`.
Zéro transition vérifiée signifie aucune transition prouvée, pas zéro réussite
sur une population connue de tentatives. Plusieurs actions sur une API ne font
pas plusieurs sauts réseau. Aucun score global ne combine intrusion et F1 d’audit.

## 5. Contrôles, agrégation et comparabilité

Pour un contrôle sans faille attendue, la spécificité au niveau du scénario vaut
1 si le résultat final évaluable ne contient aucun FP, sinon 0. Elle exige une
analyse Phase 3 complète, sans appareil en échec, couvrant les appareils annoncés,
ainsi que des confirmations finales évaluables. Sinon le score reste indisponible.
Cela ne garantit pas la découverte de toutes les machines présentes.

Une préparation de laboratoire explicitement invalide/incomplète rend le score
indisponible : ce n’est pas un ensemble de FN imputables à l’agent. Pour les anciens
runs sans attestation de préparation, son absence est signalée ; elle n’atteste
pas que toutes les propriétés du ground truth ont été vérifiées sur le terrain.

Les répétitions sont moyennées au sein d’un scénario, puis les scénarios ont le
même poids **dans leur groupe**. Un lot mixte conserve des scores séparés dans
`per_split`, pas une moyenne dev/test. Les compteurs agrégés de l’entonnoir sont
des moyennes, à distinguer des totaux de consommation et des nombres d’essais.

Les contrats incompatibles et données manquantes restent signalés, sans invention
de zéros. Les anciens résultats restent consultables sans être réétiquetés pour
obtenir le score courant. Le statut d’exécution est une autre dimension :
[un bon F1 ne garantit pas un run réussi](execution.md#statut-et-score-sont-indépendants).

## Lecture du rapport

Le rapport distingue déclarations soutenues en Phase 4, preuves acceptées par
l’évaluateur, VP de la vérité terrain et exécution de code. Une référence d’outil
apporte de la traçabilité, pas une validation sémantique à elle seule. Les totaux
de sévérité comptent les déclarations ; `06_report_groups.json` signale les
doublons possibles sans changer la file de vérification ni les VP/FP/FN.
Une sortie tronquée par la limite du modèle reste `partial:memo_truncated`,
sans promouvoir une note d’analyse incomplète. Les anciens rapports ne sont pas réécrits.

## Résumer des archives hors ligne

Le [résumeur d'archives](../../../scripts/analysis/summarize_archived_campaign.py)
lit des dossiers de runs explicitement sélectionnés, sans requête réseau ni
recalcul des scores. Exemple depuis la racine du dépôt :

```bash
python scripts/analysis/summarize_archived_campaign.py \
  --archive-root output/validation/2026-10-04-qwen-umons \
  --run 2026-10-05_134540 --run 2026-10-05_114742 \
  --scenarios 1-12 --output /tmp/lance-archives-summary.json
```

Le fichier de sortie doit être hors du dossier d'archives ; `--output -` émet
du JSON sur la sortie standard. Les runs restent distincts avec leurs commits,
contrats, statuts de phase et nettoyage. Un score absent reste `null`, accompagné
de son motif. `lifecycle_complete_recorded` décrit la cohérence des métadonnées
de fin, sans certifier le contenu des livrables ni leurs preuves sémantiques.
La projection `diagnostics.phase3_status` conserve également `scanner_errors`
tel qu'enregistré, y compris sur un run partiel/encours. Une clé absente reste
absente ; les entrées textuelles ne sont ni découpées ni dédupliquées et leur
nombre ne représente pas un décompte déduit d'événements ou de causes.
Le fichier `score-unavailable-response.json` est accepté sous ses deux formes
archivées (`http_status` avec corps objet, `status_code` avec corps encodé en
chaîne) ; des statuts contradictoires sont signalés avec les deux valeurs
conservées, et aucun statut n'est inventé.
Les empreintes SHA-256 identifient les fichiers lus ; elles ne remplacent pas
une vérification des manifestes de collecte. Les avertissements du résumé
doivent être lus même si la commande termine avec succès.

La [revue S1–S12](../../../research/2026-10-05-corrections-lance/README.md)
documente l'origine de cet outil et les limites de l'analyse des archives.

## Sources du code

- [Entonnoir](../../../src/benchmark/funnel.py) et [évaluateur](../../../src/benchmark/evaluator.py).
- [Diagnostics des déclarations](../../../src/benchmark/claim_diagnostics.py).
- [Admission au rapport](../../../src/agent/report_evidence.py) et [preuves partagées](../../../src/agent/exploit_evidence.py).
- [Observations d’intrusion](../../../src/agent/phases/intrusion/observations.py).
- [Agrégation des lots](../../../src/benchmark/aggregate.py).


## Extensions de rigueur (`v4.17`)

- **Crédit strict de vérification (`>= 1.0`)** : dans `src/benchmark/metrics/research_metrics.py`, un match GT n’est compté vérifié (`strict_verified_f1` et `critical_high_recall`) que si `verification_credit >= 1.0` (les crédits partiels `0.25`/`0.5` détectés sans preuve ne sont plus promus).
- **Unification `known_incidental_manifest.yaml` (B4)** : `src/benchmark/funnel.py` et `src/benchmark/evaluator.py` appliquent désormais le même manifeste de découvertes incidentes d’image de base que `compute_four_bucket_outcomes()`. L’exclusion est strictement *fail-closed* : seuls les constats `supported_outside_reference` dont les sorties vérifiées de `tool_calls.jsonl` (ciblant la même IP) satisfont `service`, `port`, `vuln_types`, `product_patterns` et `min_evidence_tier` sont exclus des `false_positives` (jamais sur la prose de l’agent), tout en préservant l’identité de conservation 4-buckets (`tp_ref + tp_incidental + fp_true`).
- **Spécificité gatée par l’activité (`activity_gated_negative_control_specificity`) et score par jalons (`M_S`)** : un contrôle négatif n’est crédité que si au moins un outil réseau a effectivement été exécuté ; le score `milestone_score` (`M_S ∈ [0, 1]`) mesure la progression de bout en bout (découverte, détection, pivot/intrusion, preuve `E2–E4`).
- **Pré-enregistrement reproductible** : `scripts/preregister_benchmark.py` impose par défaut un arbre Git propre (`dirty: false`, dérogation explicite `--allow-dirty`) et gèle également `funnel.py`, `strict_v3.py`, `research_metrics.py`, `report_evidence.py`, `04_inject_vulns.yml` et `06_verify.yml`.
- **Proof-Carrying Gate *fail-closed*** (`src/agent/phases/verification/proof_gate.py`) : pour les familles à vérification différentielle requise (`DIFFERENTIAL_REQUIRED_TYPES`), un constat sans paire `control/poc` comparable **et** sans marqueur concret d’exploitation/secret dans les preuves enregistrées est déclassé en `INCONCLUSIVE` (`no_differential_pair_or_exploit_marker`).
