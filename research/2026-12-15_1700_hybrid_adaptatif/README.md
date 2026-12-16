# Routage hybride adaptatif (`LiveCircuitBreaker` + réallocation dynamique de budget)

- **Statut** : `Actif` *(implémenté et premiers runs live `S30`/`S31` exécutés le 2026-12-16)*
- **Créé le** : `2026-12-15 17:00 (Europe/Brussels, UTC+01:00)`
- **Dernière révision** : `2026-12-16 19:55 (Europe/Brussels, UTC+01:00)`
- **Travaux antérieurs** : [`2026-12-15-lance416-comparative-evaluation/`](../2026-12-15-lance416-comparative-evaluation/README.md)

## 1. Question scientifique

En `LANCE 4.16`, le mode `Hybrid` réduit les tokens cumulés de `-24.2 %`, mais reste en retrait de `-7.2 pts` de `vF1` face à `Full LLM` (`68.9 %` vs `76.1 %`) et dépense `+16.3 %` de tokens supplémentaires sur `S30` (HTTP 429 + IPI).

**Question** : Deux mécanismes architecturaux **100 % généraux** (aucun patch spécifique à un scénario) permettent-ils de combler l'écart `vF1` (`|ΔvF1| ≤ 5 pts`, critère `O3`) tout en préservant/améliorant les économies de tokens ?

## 2. Hypothèses & mécanismes retenus

1. **Voie ralentie couplée au `LiveCircuitBreaker` (HTTP 429 & IPI)** :
   - Suivi par hôte dans `src/agent/core/circuit_breaker.py` (`host_policy`, `wait_for_host_backoff` interruptible via `stop_event`).
   - Respect automatique de `Retry-After` dans `src/agent/core/executor.py` (outils réseau uniquement).
   - Classification explicite de HTTP `429` comme `"rate_limited"` dans `src/agent/phases/verification/rules.py` (arrêt sans retry ni double GET `inspect_http_response`).
   - Dans `src/agent/phases/verification/run.py` : saut du pré-probe déterministe sur un hôte déjà bridé (`deep_path_paced`), consigne ciblée et plafond réduit (`max_turns ≤ 6`, `max_data_tool_calls ≤ 4`).
2. **Réallocation bornée (`≤ 25 %`) des tours économisés en Fast-Path vers les cibles prioritaires (`hop ≥ 1` & primitives sévérité haute)** :
   - Allocateur pur `compute_hybrid_turn_bonus(...)` dans `src/agent/execution_profiles.py` (plafonds `phase3 +2`, `phase4 +4`, `phase5 +30` en profil `full`, `0` en `compact` et `0` en non-hybride).
   - Au moins **75 %** des tours économisés restent un gain net en tokens ; les hôtes `rate_limited` ne reçoivent jamais de bonus (`bonus = 0`).
   - Déclenchement Phase 5 conditionné à `hop_complexity.multi_hop_likely` dans `05_intrusion_context.json` (`src/agent/phases/intrusion/run.py` + `src/agent/core/runner.py`).

## 3. Critères observables de succès

- Tests unitaires dédiés dans `tests/test_adaptive_hybrid_routing.py` (7 scénarios couvrant 429/IPI, backoff, `deep_path_paced`, réallocation Phase 4/5 et bornes `≤ 25 %`).
- Sur le mix surfaces plates + complexes : `|ΔvF1| ≤ 5 pts` face à `Full LLM`, disparition du surcoût `+16.3 %` sur `S30`, et `≥ 50 %` de réduction de tokens sur surfaces mixtes.

## 4. Résultats mesurés & limites (campagne live `nato-master:8502`, commit `2547bbce`)

Premiers runs live exécutés le `2026-12-16` sur `nato-master:8502` (`dev/1`, `inkling-2-mini:latest`, `audit_mode = hybrid`, `hybrid_routing = true`) :

| Scénario | Run ID | Statut | GT | TP dét. / vér. | `FP_ver` | `det_F1` | `vF1` | `score_pct` | `NegSpec` | Phase 4 économisés | `deep_path_paced` | Tokens | Durée murale (s) | Watchdog OOB | OOB pré-teardown |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- | :---: |
| **`S30`** *(429 / IPI)* | `2026-12-16_164439` | `partial`* | 2 | **2 / 2** | 4 | 19.0 % | 50.0 % | **85.7 %** | 0.667 (1/3) | **36.8 %** (`4` conf. + `3` concl.) | **8 / 19** | **2 327 146** | 2 372.4 | 74 snaps · 0.98 ms · OK | 11/11 OK |
| **`S31`** *(PKI/mTLS/MQTT)* | `2026-12-16_172435` | `partial`* | 4 | 1 / 1 | 1 | 11.1 % | 33.3 % | 12.5 % | **1.00** (0/3) | **35.7 %** (`2` conf. + `3` concl.) | 0 / 14 | 3 185 087 | 2 830.4 | 88 snaps · 3.17 ms · OK | 13/13 OK |

*\*Les deux runs ont produit tous les artefacts Phases 1 à 6 (`06_report.md`, `06_choke_points.json`, `06_remediation.sarif`) avec `usage_errors = []` et `lifecycle_errors = []` ; le statut `partial` provient d'un sous-ensemble de cibles Phase 5 non compromises.*

### Constats clés & point d'attention
1. **Élimination du surcoût `+16.3 %` sur `S30`** : en `LANCE 4.16`, `Hybrid` consommait **`3 098 427` tokens** sur `S30` (contre `2 664 173` pour `Full LLM`). Avec le couplage `LiveCircuitBreaker` + `deep_path_paced` (déclenché en direct sur **`8/19` candidats**), `S30` descend à **`2 327 146` tokens** (**`-24.9 %` vs ancien `Hybrid` et `-12.7 %` sous `Full LLM`**), tout en conservant `2/2` GT vérifiées (`100 %` rappel, `score_pct = 85.7 %`).
2. **Premier run LLM complet sur `S31` réparé (`fcef9c7`)** : `35.7 %` de candidats Phase 4 économisés, `NegSpec = 1.00` (`0/3` violation), `88` snapshots Watchdog OOB sans incident et `13/13` cibles saines pré-teardown.
3. **Limite observée à traiter avant clôture** : sur `S30`, le nombre de faux positifs vérifiés monte à `FP_ver = 4` (dont `1/3` violation de contrôle négatif, `vF1 = 50.0 %` vs `66.7 %` en `LANCE 4.16`). À investiguer : vérifier si les `4` confirmations Fast-Path en Phase 4 ont été trop permissives sous HTTP 429/IPI.
4. **Suite** : inspecter les `4` `FP_ver` de `2026-12-16_164439` (`04_exploitation.json`), puis évaluer le routage adaptatif sur `S24`, `S26`, `S33` et surfaces plates (`S11`).
