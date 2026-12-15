# Routage hybride adaptatif (`LiveCircuitBreaker` + réallocation dynamique de budget)

- **Statut** : `Actif` *(implémenté le 2026-12-15 — tests unitaires validés, en attente de validation campagne labo)*
- **Créé le** : `2026-12-15 17:00 (Europe/Brussels, UTC+01:00)`
- **Dernière révision** : `2026-12-15 18:45 (Europe/Brussels, UTC+01:00)`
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

## 4. Résultats & limites

*(En attente d'implémentation — passe à `Actif` après la campagne SOTA `2026-12-15_1602_baselines_sota` afin de ne pas mélanger deux commits en cours de campagne.)*
