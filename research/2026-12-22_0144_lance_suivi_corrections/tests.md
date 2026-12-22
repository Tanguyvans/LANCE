# Cahier de contrôles hors ligne

[Note et décisions proposées](README.md) · [Autres objectifs](mesures.md)

À la racine du dépôt, sur le code `6bf6fac`, Python 3.11.9 et pytest 9.0.2. Les assertions caractérisent le comportement de cette révision. Si le logiciel change, réexaminer les écarts. Un test vert peut reproduire une conclusion injustifiée.

```sh
d=research/2026-12-22_0144_lance_suivi_corrections
out="$(mktemp -d)"
sed -n '/^```python$/,/^```$/p' "$d/tests.md" | sed '1d;$d' > "$out/test_suivi.py"
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest -q -s "$out/test_suivi.py" \
  tests/test_drift_and_ipi_stress.py::test_compute_run_diff_decreased_and_unchanged_risk_delta \
  tests/test_bloc_a_oob_sse_and_milestones.py::test_oob_watchdog_emits_heartbeat_and_fires_on_trip_once \
  tests/test_report_semantics_boundary.py tests/test_report_traceability.py tests/test_reconcile_pilot.py
```

- **Suivi.** Même capteur fictif, même règle « température supérieure à 24 °C ». A et C observent 26 °C. Seule la pièce B change. Les autres fichiers de phase restent identiques et vides. Le champ `reading_c` appartient au témoin fictif et ne constitue pas un contrat produit. La ligne à 20 °C est un témoin de retour sous le seuil à cet instant. Elle ne prouve aucune intervention durable.
- **Arrêt.** Le watchdog reçoit une fonction de mesure fictive et deux échecs. Aucun thread de surveillance, réseau ou chronomètre réel. Les unités virtuelles codent seulement l’ordre des événements.
- **Comptabilité.** Le [registre du 16 octobre](../../benchmarks/experiments/policy-comparison/reconciliation-2026-10-16.json) distingue paires attendues et tentatives. On conserve les seules références de `frozen_execution_attempts` de chaque paire, classées par date de création. Le calcul ne consulte ni machine distante ni journal brut.

```python
import json
import threading
from decimal import Decimal
from pathlib import Path

import pytest

from src.agent.report_evidence import verification_state
from src.agent.reporting.drift import compute_run_diff
from src.benchmark.metrics.oob_watchdog import ContinuousOOBWatchdog


def write_case(folder, body):
    folder.mkdir()
    for name in ("02_recon_evidence", "03_vuln_analysis", "05_intrusion"):
        (folder / (name + ".json")).write_text("{}")
    if body is not None:
        text = body if isinstance(body, str) else json.dumps({"tests": body})
        (folder / "04_exploitation.json").write_text(text)


def test_same_alarm_across_three_records(tmp_path):
    alarm = {"vuln_id":"DEMO", "device_ip":"room-A", "type":"temperature",
             "endpoint":"sensor-A", "status":"CONFIRMED", "evidence_level":2,
             "reading_c":26}
    a, c = tmp_path / "A", tmp_path / "C"
    write_case(a, [alarm])
    write_case(c, [alarm])
    def state(status, **extra):
        return [dict(alarm, status=status, reading_c=None, evidence_level=0) | extra]
    probes = {
        "same": [alarm], "missing": None, "invalid": "{", "empty": [],
        "not_tested": state("SKIPPED"), "error": state("TIMEOUT"),
        "inconclusive": state("INCONCLUSIVE"),
        "below": state("NEGATIVE", reading_c=20),
        "weak": [dict(alarm, evidence_level=1)],
    }
    signatures = {}
    for key, body in probes.items():
        b = tmp_path / key
        write_case(b, body)
        ab, bc = compute_run_diff(a,b), compute_run_diff(b,c)
        result = (ab["summary"]["findings_resolved"], ab["summary"]["risk_delta"],
                  bc["summary"]["findings_added"], bc["summary"]["risk_delta"])
        report = verification_state(body[0]) if isinstance(body,list) and body else None
        print(key, report, result)
        signatures[key] = [{k:v for k,v in diff.items() if k not in ("baseline_run","current_run")}
                           for diff in (ab,bc)]
        if key in ("same","weak"):
            assert result == (0,"unchanged",0,"unchanged")
        else:
            assert result == (1,"decreased",1,"increased")
        if key == "weak":
            assert report == "inconclusive"
    assert all(signatures[k] == signatures["below"] for k in probes if k not in ("same","weak"))
    assert signatures["weak"] == signatures["same"]
    assert compute_run_diff(a,c)["summary"]["risk_delta"] == "unchanged"


@pytest.mark.parametrize("heartbeat,trip", [(0,0),(7,0),(0,11),(7,11),(None,None)])
def test_stop_order(heartbeat, trip):
    events = []
    tick = 0
    class Recorder(threading.Event):
        def set(self):
            events.append(("stop", tick, self.is_set()))
            super().set()
    signal = Recorder()
    def notify(label, delay, snapshot):
        nonlocal tick
        if not snapshot["tripped"]:
            return
        events.append((label, tick, signal.is_set()))
        if delay is None:
            raise RuntimeError("synthetic notification")
        tick += delay
    watcher = ContinuousOOBWatchdog(
        targets=[("fixture.invalid",1)], stop_event=signal, consecutive_failures_to_trip=2,
        probe_fn=lambda *args: (False, None, "fixture"),
        on_heartbeat=lambda snap: notify("heartbeat",heartbeat,snap),
        on_trip=lambda snap: notify("trip",trip,snap))
    assert not watcher.probe_once()["tripped"] and not signal.is_set()
    assert watcher.probe_once()["tripped"] and signal.is_set()
    print(heartbeat, trip, events)
    assert events == [("heartbeat",0,False),("trip",heartbeat or 0,False),
                      ("stop",(heartbeat or 0)+(trip or 0),False)]


def test_pilot_time():
    path = Path("benchmarks/experiments/policy-comparison/reconciliation-2026-10-16.json")
    data = json.loads(path.read_text(), parse_float=Decimal)
    index = {x["attempt_id"]:x for x in data["attempts"]}
    assert len(index) == len(data["attempts"])
    plan = data["planned_trials"]
    assert len({x["trial_id"] for x in plan}) == len(plan) == data["planned_pairs"]
    held = []
    first = last = any_ok = 0
    for case in plan:
        attempts = sorted((index[k] for k in case["frozen_execution_attempts"]),
                          key=lambda x:x["created_at"])
        if not attempts:
            continue
        assert all(a["trial_id"] == case["trial_id"] for a in attempts)
        verdicts = [a["recomputed_comparable"] for a in attempts]
        assert all(type(v) is bool for v in verdicts)
        first += verdicts[0]
        last += verdicts[-1]
        any_ok += any(verdicts)
        held.extend(attempts)
    for key in ("attempt_id","rules","llm"):
        ids = [a[key] if key=="attempt_id" else a["arms"][key]["run"] for a in held]
        assert len(set(ids)) == len(held) == data["frozen_execution_attempts"]
    comparable = [a for a in held if a["recomputed_comparable"]]
    repeated = [a for a in held if a["trial_id"]=="s1-r1"]
    assert [a["recomputed_comparable"] for a in repeated] == [True,False]
    assert all(a["trial_id"].startswith("s1-") for a in comparable)
    assert all(a["workflow_conclusion"]=="success" for a in held)
    assert not any(a["preflight_human_validated"] for a in held)
    def seconds(rows):
        return sum(a["arms"]["llm"]["resources"]["wall_clock_duration_s"] for a in rows)
    total, valid = seconds(held), seconds(comparable)
    print("planned, attempted IDs, attempts, comparable, first, last, any",
          len(plan),len({a["trial_id"] for a in held}),len(held),len(comparable),first,last,any_ok)
    print("LLM seconds: all, comparable, other, repeated S1 only",
          total, valid, total-valid, seconds(repeated[1:]))
    print("excluded share, comparable-only mean, total per comparable, ratio",
          1-valid/total, valid/len(comparable),total/len(comparable),total/valid)
    print("workflows",sorted({a["workflow_commit"][:8] for a in held}))
    assert (first,last,any_ok)==(3,2,3)
    assert (total,valid)==(Decimal("10420.8"),Decimal("4889.7"))
```
