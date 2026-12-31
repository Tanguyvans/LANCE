# Clôture finale `O3-FREEZE-v1` (336/336 runs) : Vague 2 souveraine L40, audit dual-estimands et transition `v2`

- **Question scientifique** : Quels résultats définitifs livre la campagne confirmatoire gelée `O3-FREEZE-v1` une fois les **336/336 runs** terminés (288 Vague 1 API + **48/48 Vague 2 souveraine locale L40** sur deux familles open-weight, `inkling-2-mini:latest` et `qwen3.8:27b`), les décisions de gatekeeping résistent-elles à l'audit dual-estimands (`frozen` vs `protocol.md` exact), et quelle frontière stricte sépare `v1` du code durci `v2` (`62741e6`) ?
- **Statut** : **Conclu** (`336/336` runs scorés et vérifiés ; remplace le bilan intermédiaire [2026-12-30_1005](../2026-12-30_1005_o3_confirmatory_analysis_and_publication_review/README.md) rédigé à `6/48` Vague 2).
- **Date d'ouverture / dernière révision** : `2026-12-31 14:18 (Europe/Brussels, UTC+01:00)` *(erratum factuel : scénario $P_0$ identifié comme `S46` et non `S20`)*.
- **Commit / tag de référence** : tag gelé `o3-freeze-v1` (`8097505d292d9e57f18934d980e21c9c65c293d2`), pré-enregistrement `9c305078c9215efbcfba9f9374a5eacbb642cd86`, pont post-gel `dev/1` `62741e66a02e6cfba18e34a20dd641055f312664`.
- **Travaux antérieurs liés** : [Pré-enregistrement `O3-FREEZE-v1`](../2026-12-28_2205_o3_confirmatory_preregistration/README.md) · [Analyse Vague 1 & conseil 10 agents (`2026-12-30_1005`)](../2026-12-30_1005_o3_confirmatory_analysis_and_publication_review/README.md) · [État de l'art révisé Papier 1 (`2026-12-30_2150`)](../2026-12-30_2150_sota_safe_verifiable_sovereign_auditing/README.md).

## Synthèse

1. **Vague 1 (`288/288` runs, `thinkingmachines/inkling-2-mini`) — double confirmation `frozen` + `protocol.md` exact** :
   - **Gate 1 (`H3b` + `H3c`) = `PASS`** sous les deux estimateurs : non-infériorité `Hybrid` vs `Full` (`+0.0181` ITT `vF1`, IC 95 % `[-0.0210, +0.0572]`, $p = 0.00078$) et économie de tokens **`-63,42 %` géométrique** exact selon `protocol.md` (`ln(T_H/T_F) = -1.0056`, borne sup. `-0.8418 < -0.6931`, $p = 0.00034$).
   - **Gate 2 (`H3a`) = `PASS`** sous les deux estimateurs : `+0.2875` (`L2–L3`, $p = 0.00429$) et `+0.2646` (`L2–L4` exact `protocol.md`, $p = 0.00114$).
   - **Gate 3 (`H3b'`)** non franchi (`IC_lo = -0.0210 < 0.00`) ; `H3d.2` reste invalidée en `v1` à cause du bug de timeout Pass-1 de `nmap_nuclei_paced`.
2. **Vague 2 souveraine locale L40 (`48/48` runs sur `nato-master:8502`, `$0,00` cloud, `48/48` ZVS PASS, `0` violation OT)** :
   - **Parité API ↔ local L40 (`inkling-2-mini:latest`, 24/24 `completed`)** : `Hybrid` local **`0.325` ITT vF1 (`0` aFP)** vs `0.314` API (Full local `0.356`, `2` aFP), **`-64,01 %`** de réduction géométrique de tokens ($p = 0.00729$, **H3c PASS même à $N=4$**) et **`1,89×` plus rapide** (`23,8 min` vs `45,0 min`).
   - **Généralisation 2e famille open-weight (`qwen3.8:27b`, 24/24)** : `Hybrid` **`12/12` complétés (`0.333` ITT vF1)** bat `Full` **`10/12` complétés (`0.275` ITT vF1**, 1 timeout partiel `56,4 min` sur `S22` + 1 bloqué sur `S42`), soit **`+0.058` ITT vF1**, **`-63,75 %`** de réduction géométrique de tokens ($p = 0.00157$, **H3c PASS même à $N=4$**) et **`1,74×` plus rapide** (`21,6 min` vs `37,6 min`).
3. **Transition stricte `v1` → `v2`** : aucun chiffre `v1` n'est modifié rétroactivement ; les 8 lots de durcissement post-gel (`62741e6`, 5 137/5 137 tests CI verts) ouvrent une évaluation `v2` séparée (baselines corrigées, `NetMon` filaire actif, `CAI v0.5.10`, IPI 2×2 déconfondue, panel $P_0 \ge 5$, banc physique Raspberry Pi 5).

## Documents

- [report.pdf](report.pdf) : rapport scientifique complet de clôture en anglais (révision `2026-12-31 12:50 UTC+01:00`).
- [report.tex](report.tex) : source LaTeX éditable du rapport.
- [figures/generate_figures.py](figures/generate_figures.py) : générateur reproductible des 2 figures vectorielles (`fig1_wave2_sovereign_l40.pdf`, `fig2_dual_estimands_336.pdf`).

## Points encore ouverts (réservés à la campagne `v2`)

- Validation `v2` sur `62741e6` : `Nmap+Nuclei safety_paced` corrigé, `ReAct`, `CAI v0.5.10` sous `NetMon` (`shadow`/`enforced`), matrice IPI 2×2 étendue, panel $P_0 \ge 5$, scénarios inédits et banc physique `lance-phys`.
