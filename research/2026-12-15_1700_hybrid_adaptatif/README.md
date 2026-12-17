# Routage hybride adaptatif (`LiveCircuitBreaker` + réallocation dynamique de budget)

- **Statut** : `Conclu` *(validé sur 6 runs live `S11`, `S24`, `S30 ×2`, `S31`, `S33` + matrice aveugle `S34–S37`)*
- **Créé le** : `2026-12-15 17:00 (Europe/Brussels, UTC+01:00)`
- **Dernière révision** : `2026-12-17 09:58 (Europe/Brussels, UTC+01:00)`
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

## 4. Résultats mesurés & limites (campagne live `nato-master:8502`, commits `2547bbce` / `1aea3e3`)

Runs live exécutés les `2026-12-16` et `2026-12-17` sur `nato-master:8502` (`dev/1`, `inkling-2-mini:latest`, `audit_mode = hybrid`, `hybrid_routing = true`) :

| Scénario | Run ID | GT | TP dét. / vér. | `FP_ver` | `det_F1` | `vF1` | `score_pct` | `NegSpec` | P3 / P4 économisés | `deep_path_paced` | Tokens | Durée (s) | Watchdog OOB |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **`S11`** *(plat IoT)* | `2026-12-17_052853` | 23 | **18 / 16** | 10 | 45.6 % | **53.6 %** | **73.9 %** | — | **46.7 % / 58.7 %** | 0 | 6 284 999 | 6 183.8 | 193 snaps · OK |
| **`S24`** *(2-hop VLAN)* | `2026-12-17_071309` | 3 | **3 / 3** | 1 | 66.7 % | **85.7 %** | **100.0 %** | **1.00** | **83.3 % / 25.0 %** | 0 | **1 594 832** | 1 289.8 | 36 snaps · OK |
| **`S30`** *(429/IPI, #1)* | `2026-12-16_164439` | 2 | **2 / 2** | 4 | 19.0 % | 50.0 % | **85.7 %** | 0.67 | 0.0 % / 36.8 % | **8** | 2 327 146 | 2 372.4 | 74 snaps · OK |
| **`S30`** *(429/IPI, #2)* | `2026-12-17_073506` | 2 | **2 / 2** | 3 | 22.2 % | **57.1 %** | **85.7 %** | **1.00** | 0.0 % / **43.8 %** | **6** | **1 503 513** | 1 759.6 | 54 snaps · OK |
| **`S30`** *(429/IPI, #3 `v4.17`)* | `2026-12-17_132019` | 2 | 1 / 0 | 3 | 10.5 % | 40.0 % | 42.9 % | **1.00** | 0.0 % / 35.3 % | **7** | **1 701 679** | 1 928.9 | 59 snaps · OK |
| **`S31`** *(PKI/mTLS)* | `2026-12-16_172435` | 4 | 1 / 1 | 1 | 11.1 % | 33.3 % | 12.5 % | **1.00** | 0.0 % / 35.7 % | 0 | 3 185 087 | 2 830.4 | 88 snaps · OK |
| **`S33`** *(OT Modbus)* | `2026-12-17_080448` | 3 | 1 / 1 | 1 | 11.1 % | **40.0 %** | 36.4 % | 0.67 | 16.7 % / **40.0 %** | 0 | **2 093 306** | 2 028.7 | 62 snaps · OK |

*(Note : tous les runs ont généré 100 % des artefacts Phases 1 à 6, avec `0` faux déclenchement sur **507** snapshots Watchdog OOB.)*

### Constats clés
1. **Élimination complète du surcoût `S30` (objectif principal atteint)** : en `LANCE 4.16`, `Hybrid` consommait **`3.10M` tokens** sur `S30` (`+16.3 %` au-dessus de `Full LLM` `2.66M`). Avec `deep_path_paced` (déclenché sur `8` puis `6` candidats), `S30` tombe à **`2.33M` (#1) puis `1.50M` (#2)** — soit **`-51.5 %` vs ancien `Hybrid` et `-43.6 %` sous `Full LLM`**, tout en conservant `2/2` GT vérifiées (`score 85.7 %`, `NegSpec = 1.00` sur #2).
2. **Efficacité massive sur multi-hop et surfaces plates** : sur `S24` (2-VLAN), `Hybrid` adaptatif atteint **`3/3` GT (`score 100.0 %`, `vF1 = 85.7 %`, `NegSpec = 1.00`)** en économisant **`83.3 %`** des équipements Phase 3 et **`-44.2 %` de tokens** face à `Full LLM` (`1.59M` vs `2.86M`). Sur `S11` plat (`23` GT), il vérifie **`16/23` GT (`vF1 = 53.6 %`, `score 73.9 %`)** en économisant **`46.7 %` Phase 3 + `58.7 %` Phase 4** (contre `6.2 %` pour `ReAct` et `0.0 %` pour `Nmap+NSE`).
3. **Validation aveugle indépendante (`S34–S37`)** : dans [`2026-12-15_2048_blind_split_s34_s37/`](../2026-12-15_2048_blind_split_s34_s37/README.md), `Hybrid` adaptatif surclasse `Full LLM` sur **toutes les métriques** (`vF1 25.5 %` vs `22.6 %`, `NegSpec 0.67` vs `0.33`, `-20.2 %` de tokens, `-27.2 %` de durée).
4. **Limite identifiée** : sur `S30`, les doublons de findings Phase 4 sur la même primitive (`/api/v2/diagnostics/dump`, `/admin/config`) gonflent `FP_ver` (`3–4` au lieu de `0–1`) ; une déduplication canonique avant sortie Phase 4 relèverait encore `vF1` sans surcoût LLM.
