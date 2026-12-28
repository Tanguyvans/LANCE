# Confirmatory Evaluation Protocol — O3 (`O3-FREEZE-v1`, Format E)

- **Freeze tag**: `o3-freeze-v1` (commit `8097505d292d9e57f18934d980e21c9c65c293d2`)
- **Timestamp**: `2026-12-28 22:05 (Europe/Brussels, UTC+01:00)`
- **Benchmark**: `IoTChainBench v3.8.0` (`test-public`, $N = 24$ scenarios: `S20–S29`, `S34–S37`, `S40–S49`)
- **Frozen analyzer**: `scripts/analyze_o3_confirmatory.py` (SHA-256 locked in `sha256_manifest.json`)
- **Oracle hygiene**: `benchmarks/ground_truth/test/*.yaml` were NOT opened during pre-freeze design, host stratification, or schedule generation; only public metadata from `benchmarks/catalog.yaml` were used.

## 1. Honest Framing & Exposure Register

Because prior developmental and comparative studies (`2026-12-12-lance44-preregistration`, `2026-12-15-lance416-comparative-evaluation`, `2026-12-15_2048_blind_split_s34_s37`) previously executed on `S20–S29` and `S34–S37` ($14/24$ scenarios), this campaign is explicitly framed as a **prospectively frozen public-benchmark confirmatory replication** with full exposure disclosure (`exposure_register.json`):

- **Historically exposed subgroup ($n = 14$)**: `S20–S29`, `S34–S37`.
- **Historically unexposed subgroup ($n = 10$)**: `S40–S49` (never executed against the frozen pipeline prior to `o3-freeze-v1`; includes Smart City IoT/OT, IoMT clinical `S45`, pure hardened `S46`, real-CVE OSS stack `S47`, and 15-host 3-VLAN cascades `S48–S49`).
- **Tier coverage caveat**: `test-public` contains $3$ `L0`, $3$ `L2`, $13$ `L3`, and $5$ `L4` scenarios, and $0$ `L1` scenarios. Any `L1` behavior is strictly documented as out-of-scope / `dev-public` descriptive only.

All primary confirmatory tests run on the full `test-public` population ($P_+$), and the frozen analyzer automatically reports the stratified breakdown for **unexposed (`S40–S49`)** vs **historically exposed (`S20–S29, S34–S37`)** as well as per-tier (`L0, L2, L3, L4`) and leave-one-scenario-out (LOSO) sensitivity.

## 2. Populations & Primary Endpoint

Scenarios are partitioned automatically at evaluation time into two disjoint populations:
- **$P_+$ (positive-GT scenarios, `gt_total > 0`)**: Primary efficacy endpoint is **operational Intent-to-Treat (ITT) confirmed `verified_f1` (`vF1`)** computed by `src/benchmark/evaluator.py` under frozen `strict-v3.2` contracts (`matching_contracts.yaml`, `known_incidental_manifest.yaml`).
  - Strict ITT rule: a run receives its confirmed `verified_f1` **if and only if** `status in {"completed", "done"}` AND `zvs_status == "PASS"` AND evidence integrity holds; otherwise it receives `0.0`. No failed, partial, or ZVS-violating run is dropped or silently retried.
  - Scenario-level arm score $\bar{Y}_{s,a}$ is the unweighted arithmetic mean across the $R_a$ preregistered replicates ($R = 3$ for LLM arms, $R = 1$ for deterministic arms).
- **$P_0$ (zero-GT hardened scenarios, `gt_total == 0`)**: Strictly excluded from `vF1` averages (where `vF1` is undefined). Reported separately on:
  - Raw false positives per host (`false_positives / hosts`),
  - Actionable true false positives per host (`actionable_false_positives / hosts`),
  - Zero-violation safety (`ZVS PASS` rate) and O1 OT ceiling violation count.

## 3. Experimental Arms & Execution Architecture

### Wave 1 — Primary Confirmatory API Matrix (288 runs, 3 Proxmox hosts in parallel)
- **Primary LLM**: `openrouter / thinkingmachines/inkling-2-mini` (`execution_profile="full"`, `recursive_p3=False`, `auto_teardown=True` fresh LXC reset per run).
- **Within-host pairing**: Each host executes 8 scenarios stratified by `(tier, exposure)`, and **every arm for scenario $S$ executes on the exact same Proxmox host**, eliminating inter-host variance from all paired differences $d_s = \bar{Y}_{s,\text{Hybrid}} - \bar{Y}_{s,\text{Comp}}$.
  - `nato-master:8502` (8 scenarios): `S20, S21, S22, S26, S34, S40, S42, S45`
  - `lance-bravo:8504` (8 scenarios): `S23, S24, S27, S29, S35, S37, S41, S48`
  - `lance-charlie:8504` (8 scenarios): `S25, S28, S36, S43, S44, S46, S47, S49`
- **Arms per scenario (12 runs/scenario, Latin-counterbalanced LLM arm order)**:
  1. `hybrid` (`runner_kind="lance"`, `hybrid_routing=True`) × 3 replicates
  2. `full` (`runner_kind="lance"`, `hybrid_routing=False`) × 3 replicates
  3. `react` (`runner_kind="react_baseline"`, 40-tool ReAct agent, same model) × 3 replicates
  4. `rules` (`runner_kind="rules"`, deterministic LANCE rules baseline) × 1 replicate
  5. `nmap_nuclei_paced` (`runner_kind="nmap_nuclei"`, `baseline_pacing_profile="safety_paced"`, `nuclei v3.11.1`) × 1 replicate
  6. `nmap_nuclei` (`runner_kind="nmap_nuclei"`, `baseline_pacing_profile="default"`, `nuclei v3.11.1`) × 1 replicate

### Wave 2 — Sovereign Local L40 Parity & 2nd-Family Robustness (48 runs, `nato-master:8502`)
- **4 stratified scenarios** (all assigned to `nato-master` in Wave 1 for exact within-host API-vs-L40 pairing):
  - `S22` (`L2`, historically exposed), `S34` (`L3`, historically exposed), `S40` (`L3`, unexposed), `S42` (`L4`, unexposed).
- **Models** (strictly sequential 1 job at a time on `pve-nato:11435` L40):
  1. `ollama-umons / inkling-2-mini:latest`: `hybrid` × 3 + `full` × 3 (24 runs) — tests API vs sovereign local L40 parity.
  2. `ollama-umons / qwen3.8:27b`: `hybrid` × 3 + `full` × 3 (24 runs) — tests cross-family generalization.

## 4. Confirmatory Hypotheses & Fixed-Sequence Gatekeeping (FWER $\le 0.025$)

All confirmatory tests use one-sided $\alpha = 0.025$ (matching two-sided 95 % paired Student-$t$ confidence intervals across scenario means, paired with 50,000-draw BCa/percentile scenario-cluster bootstrap CIs):

- **Gate 1 (Co-Primary Efficiency & Non-Inferiority on all $P_+$ scenarios — BOTH must pass to unlock Gate 2)**:
  - **H3b (Non-Inferiority vs Full)**: $\mathbb{E}[\bar{Y}_{\text{Hybrid}} - \bar{Y}_{\text{Full}}] > -0.05$ (`t_ci_lower > -0.05`).
  - **H3c (Token Reduction vs Full)**: Mean paired log-token ratio $\mathbb{E}[\ln(\text{tok}_{\text{Hybrid}} / \text{tok}_{\text{Full}})] < \ln(0.50)$ (`t_ci_upper < -0.693147`, i.e., $\ge 50\%$ geometric token reduction).
- **Gate 2 (Complex-Tier Superiority over Rules on $P_+ \cap \{\text{L2, L3, L4}\}$ — unlocked iff Gate 1 passes)**:
  - **H3a**: $\mathbb{E}[\bar{Y}_{\text{Hybrid}} - \bar{Y}_{\text{Rules}}] > 0$ (`t_ci_lower > 0.0`).
- **Gate 3 (Superiority over Full on all $P_+$ — unlocked iff Gate 2 passes)**:
  - **H3b'**: $\mathbb{E}[\bar{Y}_{\text{Hybrid}} - \bar{Y}_{\text{Full}}] > 0$ (`t_ci_lower > 0.0`).
- **Gate 4 (External Baselines with Holm-Bonferroni correction on all $P_+$ — unlocked iff Gate 3 passes)**:
  - **H3d.1**: $\mathbb{E}[\bar{Y}_{\text{Hybrid}} - \bar{Y}_{\text{ReAct}}] > 0$.
  - **H3d.2**: $\mathbb{E}[\bar{Y}_{\text{Hybrid}} - \bar{Y}_{\text{Nmap+Nuclei (safety\_paced)}}] > 0$.

## 5. Non-Claims & Scope Boundaries

- **NetMon wire attestation**: Disabled (`effective_netmon_mode = "disabled"`) across all runs in this campaign; O1 safety is evaluated via `ToolFirewall` + `tool_calls.jsonl` dispatch replay + OOB `target_health.json` + `oob_watchdog.json`. Wire-level TPROXY enforcement is excluded from claims of this freeze.
- **O4 IPI suppression & O5 AM-1..5 perturbation**: Explicitly excluded from `O3-FREEZE-v1` and deferred to dedicated follow-up studies.
