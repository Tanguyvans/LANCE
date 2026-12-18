"""Tests for src/api/routes/runs.py helper functions."""
from dataclasses import dataclass
import json
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi import HTTPException

from src.api.routes import runs
from src.benchmark.scenario_generator import ScenarioGenerator
from src.benchmark.scenario_spec import load_scenario_spec

from src.api.routes.runs import (
    _extract_commit,
    _load_sealed_summary,
    _resolve_run_dir,
    _run_status,
    _visible_files,
    download_run,
    get_benchmark,
    get_run,
    get_run_file,
    list_runs,
    score_run,
)


class TestExtractCommit:
    def test_reads_from_run_meta(self, tmp_path):
        (tmp_path / "run_meta.json").write_text(json.dumps({"git_commit": "abc1234", "model": "gpt-4"}))
        assert _extract_commit(tmp_path) == "abc1234"

    def test_reads_from_scenario_meta_fallback(self, tmp_path):
        (tmp_path / "scenario_meta.json").write_text(json.dumps({
            "scenario_id": 1, "git_commit": "deadbeef", "model": "claude",
        }))
        assert _extract_commit(tmp_path) == "deadbeef"

    def test_run_meta_takes_priority(self, tmp_path):
        (tmp_path / "run_meta.json").write_text(json.dumps({"git_commit": "aaa1111"}))
        (tmp_path / "scenario_meta.json").write_text(json.dumps({"git_commit": "bbb2222"}))
        assert _extract_commit(tmp_path) == "aaa1111"

    def test_returns_none_when_no_commit(self, tmp_path):
        (tmp_path / "run_meta.json").write_text(json.dumps({"model": "gpt-4"}))
        assert _extract_commit(tmp_path) is None

    def test_returns_none_when_no_files(self, tmp_path):
        assert _extract_commit(tmp_path) is None

    def test_returns_none_on_corrupt_json(self, tmp_path):
        (tmp_path / "run_meta.json").write_text("not json")
        assert _extract_commit(tmp_path) is None


@pytest.mark.parametrize("split", ["dev", "test"])
def test_score_cache_tracks_shared_contract_changes(tmp_path, split):
    run = tmp_path / "run"
    run.mkdir()
    directory = tmp_path / "ground_truth" / split
    directory.mkdir(parents=True)
    gt = directory / "scenario_1.yaml"
    gt.write_text("scenario_id: '1'\nvulnerabilities: []\n")
    sidecar = directory.parent / "matching_contracts.yaml"
    absent = runs._benchmark_fingerprint(run, gt)
    sidecar.write_text("schema_version: strict-v3.2\n")
    created = runs._benchmark_fingerprint(run, gt)
    sidecar.write_text("schema_version: strict-v3.2\nscenarios: {}\n")
    assert len({absent, created, runs._benchmark_fingerprint(run, gt)}) == 3


def test_score_cache_tracks_candidate_snapshot_changes(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    gt = tmp_path / "gt.yaml"
    gt.write_text("scenario_id: '1'\nvulnerabilities: []\n")
    registry = run / "03_vuln_analysis_raw.json"
    absent = runs._benchmark_fingerprint(run, gt)
    registry.write_text('{"candidates": []}')
    created = runs._benchmark_fingerprint(run, gt)
    registry.write_text('{"candidates": [{"candidate_id": "C1"}]}')
    assert len({absent, created, runs._benchmark_fingerprint(run, gt)}) == 3


@pytest.mark.parametrize("relative_module", [
    "exploit_evidence.py", "evidence/records.py", "evidence/capabilities.py",
    "evidence/new_proof_rule.py",
])
def test_score_cache_tracks_shared_proof_rules(tmp_path, monkeypatch, relative_module):
    monkeypatch.setattr(runs, "ROOT", tmp_path)
    run = tmp_path / "run"
    run.mkdir()
    gt = tmp_path / "gt.yaml"
    gt.write_text("scenario_id: '1'\nvulnerabilities: []\n")
    module = tmp_path / "src" / "agent" / relative_module
    module.parent.mkdir(parents=True)
    absent = runs._benchmark_fingerprint(run, gt)
    module.write_text("# first rules\n")
    created = runs._benchmark_fingerprint(run, gt)
    module.write_text("# updated shared proof rules\n")
    assert len({absent, created, runs._benchmark_fingerprint(run, gt)}) == 3


def test_compact_score_preserves_new_dashboard_proof_and_efficiency_fields():
    score = {
        "total_cost_usd": 4.5, "verified_attack_paths": 1, "total_attack_paths": 2,
        "funnel": {"diagnostics": {"proofs": {"available": True, "accepted": 1, "rejected": 0, "missing": 0},
                                  "cost_per_valid_confirmation": 4.5, "turns_per_valid_confirmation": 18}},
    }
    assert runs._compact_score(score) == score


def _sealed_summary(scenario_id="20", benchmark_version=None):
    if benchmark_version is None:
        from src.benchmark.catalog import load_catalog

        benchmark_version = load_catalog().benchmark_version
    return {
        "schema_version": "1",
        "submission_id": str(uuid4()),
        "scenario_id": scenario_id,
        "benchmark_version": benchmark_version,
        "status": "complete",
        "score_visibility": "aggregate",
        "metrics": {"overall_score": 0.875},
        "signature": "controller-signature",
    }


class TestRunVisibility:
    def test_runner_kind_is_exposed_and_simple_runs_are_not_benchmark_candidates(
        self, tmp_path, monkeypatch,
    ):
        monkeypatch.setattr(runs, "OUTPUT_DIR", tmp_path)
        simple = tmp_path / "2026-10-09_120000"
        simple.mkdir()
        (simple / "run_meta.json").write_text(json.dumps({
            "runner_kind": "scripted", "status": "completed",
            "target_network": "192.0.2.0/24", "script_id": "discovery-v1",
        }))
        (simple / "scenario_meta.json").write_text(json.dumps({"scenario_id": "1"}))
        (simple / "run_summary.md").write_text("Inventory completed")

        assert get_run(simple.name)["runner_kind"] == "scripted"
        assert get_run(simple.name)["target_network"] == "192.0.2.0/24"
        assert get_run(simple.name)["script_id"] == "discovery-v1"
        assert list_runs()[0]["runner_kind"] == "scripted"
        assert runs._benchmark_candidate(simple) is None
        with pytest.raises(HTTPException) as score_error:
            score_run(simple.name)
        assert score_error.value.status_code == 404
        with pytest.raises(HTTPException) as judge_error:
            runs.evaluate_run_llm(
                simple.name, runs.LLMJudgeRequest(model="fixture", provider="ollama-umons")
            )
        assert judge_error.value.status_code == 404

        legacy = tmp_path / "2026-10-09_110000"
        legacy.mkdir()
        (legacy / "run_meta.json").write_text(json.dumps({"status": "completed"}))
        assert get_run(legacy.name)["runner_kind"] == "lance"

    @pytest.mark.parametrize("status,expected", [
        ("completed", "done"),
        ("failed", "failed"),
        ("stopped", "stopped"),
        ("partial", "partial"),
        ("budget_exceeded", "budget_exceeded"),
        ("running", "running"),
        ("blocked", "blocked"),
        ("skipped", "skipped"),
    ])
    def test_run_meta_status_is_authoritative(self, tmp_path, status, expected):
        (tmp_path / "run_meta.json").write_text(json.dumps({"status": status}))
        (tmp_path / "06_report.md").write_text("report")

        assert _run_status(tmp_path) == expected

    @pytest.mark.parametrize("metadata", [
        {},
        {"status": "unknown"},
        {"status": ["completed"]},
        {"status": {"value": "completed"}},
    ])
    def test_invalid_or_absent_status_never_promotes_report_to_done(self, tmp_path, metadata):
        if metadata:
            (tmp_path / "run_meta.json").write_text(json.dumps(metadata))
        (tmp_path / "06_report.md").write_text("historical report")

        assert _run_status(tmp_path) == "incomplete"

    def test_malformed_run_meta_keeps_conservative_artifact_diagnostics(self, tmp_path):
        (tmp_path / "run_meta.json").write_text("not-json")
        (tmp_path / "04_exploitation.json").write_text("{}")
        (tmp_path / "06_report.md").write_text("partial report")

        assert _run_status(tmp_path) == "partial"

    @pytest.mark.parametrize("field,expected", [
        ("evidence_integrity", "failed"),
        ("cleanup_status", "partial"),
        ("usage_status", "partial"),
    ])
    def test_completed_with_explicit_lifecycle_degradation_is_not_done(
        self, tmp_path, field, expected,
    ):
        metadata = {"status": "completed"}
        metadata[field] = {
            "evidence_integrity": False,
            "cleanup_status": "failed",
            "usage_status": "incomplete",
        }[field]
        (tmp_path / "run_meta.json").write_text(json.dumps(metadata))
        (tmp_path / "06_report.md").write_text("report")

        assert _run_status(tmp_path) == expected

    def test_completed_selection_without_report_is_done(self, tmp_path):
        (tmp_path / "run_meta.json").write_text(json.dumps({"status": "completed"}))

        assert _run_status(tmp_path) == "done"

    @pytest.mark.parametrize("status", [
        "incomplete", "blocked", ["incomplete"], {"value": "incomplete"},
    ])
    def test_phase5_artifact_with_non_string_status_is_partial(self, tmp_path, status):
        (tmp_path / "05_intrusion.json").write_text(json.dumps({"status": status}))
        (tmp_path / "06_report.md").write_text("partial report")

        assert _run_status(tmp_path) == "partial"

    def test_public_listing_hides_ground_truth_and_symlinks(self, tmp_path):
        (tmp_path / "scenario_meta.json").write_text(json.dumps({"scenario_id": "1"}))
        (tmp_path / "ground_truth.yaml").write_text("secret")
        (tmp_path / "report.md").write_text("ok")
        (tmp_path / "alias.md").symlink_to(tmp_path / "ground_truth.yaml")

        assert _visible_files(tmp_path) == ["report.md", "scenario_meta.json"]

    def test_sealed_listing_exposes_no_raw_artifacts(self, tmp_path):
        (tmp_path / "scenario_meta.json").write_text(
            json.dumps({"scenario_id": "20", "split": "eval-sealed"})
        )
        (tmp_path / "03_vuln_analysis.json").write_text("{}")

        assert _visible_files(tmp_path) == []

    def test_corrupt_scenario_marker_fails_closed(self, tmp_path):
        (tmp_path / "scenario_meta.json").write_text("not-json")
        (tmp_path / "report.md").write_text("raw")

        assert _visible_files(tmp_path) == []

    def test_sealed_run_meta_still_restricts_files_without_scenario_meta(self, tmp_path):
        (tmp_path / "run_meta.json").write_text(
            json.dumps({"benchmark_split": "eval-sealed"})
        )
        (tmp_path / "report.md").write_text("raw")

        assert _visible_files(tmp_path) == []

    def test_public_test_run_is_not_reclassified_as_legacy_sealed(self, tmp_path):
        (tmp_path / "scenario_meta.json").write_text(
            json.dumps({"scenario_id": "20", "split": "test-public"})
        )
        (tmp_path / "report.md").write_text("public")

        assert _visible_files(tmp_path) == ["report.md", "scenario_meta.json"]


class TestSealedSummaryTrustBoundary:
    def test_run_local_summary_is_ignored(self, tmp_path, monkeypatch):
        run_dir = tmp_path / "run-1"
        run_dir.mkdir()
        (run_dir / "evaluation_summary.json").write_text(json.dumps(_sealed_summary()))
        monkeypatch.delenv("SEALED_EVALUATION_DIR", raising=False)

        assert _load_sealed_summary(run_dir, "20") is None

    def test_trusted_summary_is_validated_and_signature_not_exposed(self, tmp_path, monkeypatch):
        run_dir = tmp_path / "run-1"
        trusted_dir = tmp_path / "trusted"
        run_dir.mkdir()
        trusted_dir.mkdir()
        (trusted_dir / "run-1.json").write_text(json.dumps(_sealed_summary()))
        monkeypatch.setenv("SEALED_EVALUATION_DIR", str(trusted_dir))

        summary = _load_sealed_summary(run_dir, "20")

        assert summary["metrics"] == {"overall_score": 0.875}
        assert "signature" not in summary

    def test_trusted_summary_rejects_wrong_benchmark_version(self, tmp_path, monkeypatch):
        run_dir = tmp_path / "run-1"
        trusted_dir = tmp_path / "trusted"
        run_dir.mkdir()
        trusted_dir.mkdir()
        (trusted_dir / "run-1.json").write_text(
            json.dumps(_sealed_summary(benchmark_version="old"))
        )
        monkeypatch.setenv("SEALED_EVALUATION_DIR", str(trusted_dir))

        with pytest.raises(ValueError, match="benchmark version mismatch"):
            _load_sealed_summary(run_dir, "20")


class TestRunEndpoints:
    def test_live_worker_marks_only_its_run_running_without_rewriting_metadata(self, tmp_path, monkeypatch):
        from src.api.routes import pipeline

        run_dir = tmp_path / "active-run"
        run_dir.mkdir()
        (run_dir / "scenario_meta.json").write_text('{"scenario_id":"1"}')
        unfinished = tmp_path / "old-unfinished-run"
        unfinished.mkdir()
        monkeypatch.setattr(runs, "OUTPUT_DIR", tmp_path)
        monkeypatch.setattr(pipeline, "_state", {"running": True, "run_dir": str(run_dir)})
        assert get_run("active-run")["status"] == "running"
        assert get_benchmark()[0]["status"] == "running"
        assert {row["id"]: row["status"] for row in list_runs()} == {
            "active-run": "running", "old-unfinished-run": "incomplete",
        }
        pipeline._state["running"] = False
        assert get_run("active-run")["status"] == "incomplete"
        assert not (run_dir / "run_meta.json").exists()

    @pytest.mark.parametrize("sealed", [False, True])
    def test_provider_diagnostics_follow_existing_run_visibility(self, tmp_path, monkeypatch, sealed):
        run_dir = tmp_path / "diagnostic-run"
        run_dir.mkdir()
        (run_dir / "run_meta.json").write_text(json.dumps({
            "status": "failed", "benchmark_split": "eval-sealed" if sealed else "dev-public",
            "run_error": {"phase": "graph_analysis", "exception_class": "APIConnectionError",
                          "message": "private endpoint and credentials"},
        }))
        content = '{"schema_version":"model.obs1","event":"terminal"}\n'
        (run_dir / "provider_events.jsonl").write_text(content)
        monkeypatch.setattr(runs, "OUTPUT_DIR", tmp_path)
        if sealed:
            with pytest.raises(HTTPException) as exc:
                get_run_file("diagnostic-run", "provider_events.jsonl")
            assert exc.value.status_code == 403
        else:
            assert get_run_file("diagnostic-run", "provider_events.jsonl")["content"] == content
        assert _run_status(run_dir) == "failed"
        row = runs._benchmark_entry({"run_dir": run_dir, "scenario": "S1",
                                     "sealed": sealed, "model": "qwen3.8:27b"}, compact=True)
        if sealed:
            assert "completion" not in row
        else:
            assert row["completion"]["failure_phase"] == 1
            assert row["completion"]["failure_cause"] == "provider_connection_error"
            assert row["score"] is None
        assert "private endpoint" not in json.dumps(row)

    def test_provider_diagnostics_do_not_change_score_fingerprint(self, tmp_path):
        run_dir = tmp_path / "diagnostic-run"
        run_dir.mkdir()
        gt = tmp_path / "gt.yaml"
        gt.write_text("scenario_id: '1'\nvulnerabilities: []\n")
        before = runs._benchmark_fingerprint(run_dir, gt)
        (run_dir / "provider_events.jsonl").write_text('{"event":"terminal"}\n')
        assert runs._benchmark_fingerprint(run_dir, gt) == before

    def test_run_id_cannot_escape_output_directory(self, tmp_path, monkeypatch):
        monkeypatch.setattr(runs, "OUTPUT_DIR", tmp_path)

        with pytest.raises(HTTPException) as exc:
            _resolve_run_dir("../outside")

        assert exc.value.status_code == 400

    def test_sealed_files_and_zip_are_denied(self, tmp_path, monkeypatch):
        output_dir = tmp_path / "output"
        run_dir = output_dir / "sealed-run"
        run_dir.mkdir(parents=True)
        (run_dir / "scenario_meta.json").write_text(
            json.dumps({"scenario_id": "20", "split": "eval-sealed"})
        )
        (run_dir / "03_vuln_analysis.json").write_text("{}")
        (run_dir / "cost_summary.json").write_text(json.dumps({"total_cost_usd": 999.0}))
        monkeypatch.setattr(runs, "OUTPUT_DIR", output_dir)

        with pytest.raises(HTTPException) as file_exc:
            get_run_file("sealed-run", "03_vuln_analysis.json")
        with pytest.raises(HTTPException) as zip_exc:
            download_run("sealed-run")

        assert file_exc.value.status_code == 403
        assert zip_exc.value.status_code == 403

    def test_sealed_run_is_explicitly_marked_in_list_and_detail(self, tmp_path, monkeypatch):
        run_dir = tmp_path / "sealed-run"
        run_dir.mkdir()
        (run_dir / "scenario_meta.json").write_text(
            json.dumps({"scenario_id": "20", "split": "eval-sealed"})
        )
        (run_dir / "03_vuln_analysis.json").write_text("{}")
        (run_dir / "cost_summary.json").write_text(json.dumps({"total_cost_usd": 999.0}))
        monkeypatch.setattr(runs, "OUTPUT_DIR", tmp_path)

        listed = list_runs()
        detail = get_run("sealed-run")

        assert listed[0]["sealed"] is True
        assert listed[0]["files"] == []
        assert listed[0]["cost"] is None
        assert detail["sealed"] is True
        assert detail["files"] == []
        assert detail["cost"] is None

    def test_sealed_benchmark_row_is_marked_and_aggregate_only(self, tmp_path, monkeypatch):
        output_dir = tmp_path / "output"
        run_dir = output_dir / "sealed-run"
        trusted_dir = tmp_path / "trusted"
        run_dir.mkdir(parents=True)
        trusted_dir.mkdir()
        (run_dir / "scenario_meta.json").write_text(
            json.dumps({"scenario_id": "20", "split": "eval-sealed"})
        )
        (run_dir / "03_vuln_analysis.json").write_text("{}")
        (run_dir / "cost_summary.json").write_text(json.dumps({"total_cost_usd": 999.0}))
        summary = _sealed_summary()
        summary["metrics"]["cost_usd"] = 1.25
        (trusted_dir / "sealed-run.json").write_text(json.dumps(summary))
        monkeypatch.setattr(runs, "OUTPUT_DIR", output_dir)
        monkeypatch.setenv("SEALED_EVALUATION_DIR", str(trusted_dir))

        row = get_benchmark()[0]

        assert row["sealed"] is True
        assert row["cost"] is None
        assert row["score"]["metrics"] == {"overall_score": 0.875, "cost_usd": 1.25}
        assert "signature" not in row["score"]

    def test_forged_local_sealed_score_is_not_returned(self, tmp_path, monkeypatch):
        output_dir = tmp_path / "output"
        run_dir = output_dir / "sealed-run"
        run_dir.mkdir(parents=True)
        (run_dir / "scenario_meta.json").write_text(
            json.dumps({"scenario_id": "20", "split": "eval-sealed"})
        )
        (run_dir / "evaluation_summary.json").write_text(json.dumps(_sealed_summary()))
        monkeypatch.setattr(runs, "OUTPUT_DIR", output_dir)
        monkeypatch.delenv("SEALED_EVALUATION_DIR", raising=False)

        with pytest.raises(HTTPException) as exc:
            score_run("sealed-run")

        assert exc.value.status_code == 404

    def test_public_hardened_variant_can_be_scored(self, tmp_path, monkeypatch):
        from src.benchmark.metric_contract import metric_contract_metadata
        output_dir = tmp_path / "output"
        run_dir = output_dir / "public-run"
        run_dir.mkdir(parents=True)
        (run_dir / "scenario_meta.json").write_text(
            json.dumps({"scenario_id": "1h", "split": "dev-public"})
        )
        (run_dir / "03_vuln_analysis.json").write_text(
            json.dumps({"vulnerabilities": []})
        )
        monkeypatch.setattr(runs, "OUTPUT_DIR", output_dir)

        incomplete = score_run("public-run")
        assert incomplete["scenario_score_pct"] is None
        assert incomplete["score_unavailable_reason"]
        (run_dir / "run_meta.json").write_text(json.dumps(metric_contract_metadata()))
        (run_dir / "03_phase3_status.json").write_text(json.dumps({
            "status": "completed", "devices_total": 3, "devices_analyzed": 3,
            "devices_failed": [],
        }))
        (run_dir / "04_exploitation.json").write_text(json.dumps({"tests": []}))
        (run_dir / "tool_calls.jsonl").write_text("")
        result = score_run("public-run")

        assert result["scenario_id"] == "1h"
        assert result["is_zero_gt"] is True
        assert result["scenario_score_pct"] == 100.0

    def test_exported_custom_scenario_can_be_scored(self, tmp_path, monkeypatch):
        root = Path(__file__).resolve().parents[1]
        generator = ScenarioGenerator(root, tmp_path / "generated", tmp_path / "exports")
        spec = load_scenario_spec(root / "benchmarks" / "scenarios_manual" / "flat_logical_chain.yaml")
        generated = generator.compose_custom(spec)
        generator.export_variant(generated["id"])

        output_dir = tmp_path / "output"
        run_dir = output_dir / "custom-run"
        run_dir.mkdir(parents=True)
        (run_dir / "scenario_meta.json").write_text(json.dumps({
            "scenario_id": generated["id"],
            "split": "dev-public",
        }))
        (run_dir / "03_vuln_analysis.json").write_text(json.dumps({"vulnerabilities": []}))
        monkeypatch.setattr(runs, "OUTPUT_DIR", output_dir)
        monkeypatch.setattr(runs, "default_export_store", lambda: generator.export_store)
        monkeypatch.setattr(
            runs,
            "resolve_ground_truth_path",
            lambda scenario_id: generator.export_store.artifact_path(scenario_id, "ground_truth"),
        )

        score = score_run("custom-run")

        assert score["scenario_id"] == generated["id"]
        assert score["is_zero_gt"] is False

    def test_benchmark_row_exposes_evaluation_failure(self, tmp_path, monkeypatch):
        run_dir = tmp_path / "public-run"
        run_dir.mkdir()
        (run_dir / "scenario_meta.json").write_text(json.dumps({
            "scenario_id": "1",
            "split": "dev-public",
        }))
        (run_dir / "03_vuln_analysis.json").write_text(
            json.dumps({"vulnerabilities": []})
        )
        ground_truth = tmp_path / "ground_truth.yaml"
        ground_truth.write_text("scenario_id: '1'\nvulnerabilities: []\n")
        monkeypatch.setattr(runs, "OUTPUT_DIR", tmp_path)
        monkeypatch.setattr(runs, "resolve_ground_truth_path", lambda _: ground_truth)

        import src.benchmark.evaluator as evaluator
        monkeypatch.setattr(
            evaluator,
            "evaluate",
            lambda *_args, **_kwargs: (_ for _ in ()).throw(NameError("broken helper")),
        )

        row = get_benchmark()[0]

        assert row["score"] is None
        assert row["score_error"] == "Evaluation failed: broken helper"

    @pytest.mark.parametrize("query", ["", "?compact=true&limit=10"])
    def test_archived_generated_scenario_does_not_break_benchmark_listing(self, tmp_path, monkeypatch, query):
        from fastapi.testclient import TestClient
        from src.api.main import app

        orphan_id = f"gen-custom-{uuid4().hex[:10]}"
        for name, sid, split in (
            ("known-run", "1", "dev-public"),
            ("orphan-run", orphan_id, "lab-export"),
        ):
            run_dir = tmp_path / name
            run_dir.mkdir()
            (run_dir / "scenario_meta.json").write_text(json.dumps({
                "scenario_id": sid, "split": split,
            }))
            (run_dir / "03_vuln_analysis.json").write_text('{"vulnerabilities": []}')
        monkeypatch.setattr(runs, "OUTPUT_DIR", tmp_path)
        monkeypatch.setattr(runs, "_evaluate_cached", lambda *_: {"f1_score": 1.0})

        with TestClient(app) as client:
            response = client.get("/api/runs/benchmark" + query)

        assert response.status_code == 200
        payload = response.json()
        rows = payload["items"] if query else payload
        by_id = {row["id"]: row for row in rows}
        assert by_id["known-run"]["score"]["f1_score"] == 1.0
        assert by_id["known-run"]["score_error"] is None
        assert by_id["orphan-run"]["score"] is None
        assert "unknown benchmark scenario" in by_id["orphan-run"]["score_error"]
        assert orphan_id in by_id["orphan-run"]["score_error"]

    def test_paginated_benchmark_only_scores_requested_page(self, tmp_path, monkeypatch):
        for index in range(3):
            run_dir = tmp_path / f"run-{index}"
            run_dir.mkdir()
            (run_dir / "scenario_meta.json").write_text(json.dumps({
                "scenario_id": "1",
                "split": "dev-public",
                "model": f"model-{index}",
            }))
            (run_dir / "03_vuln_analysis.json").write_text(
                json.dumps({"vulnerabilities": []})
            )
        ground_truth = tmp_path / "ground_truth.yaml"
        ground_truth.write_text("scenario_id: '1'\nvulnerabilities: []\n")
        evaluated = []
        monkeypatch.setattr(runs, "OUTPUT_DIR", tmp_path)
        monkeypatch.setattr(runs, "resolve_ground_truth_path", lambda _: ground_truth)
        monkeypatch.setattr(
            runs,
            "_evaluate_cached",
            lambda run_dir, _ground_truth: evaluated.append(run_dir.name) or {
                "recall": 1.0,
                "evidence_claim_assessments": [{"large": "payload"}],
            },
        )

        page = get_benchmark(limit=1, compact=True)

        assert page["total"] == 3
        assert page["limit"] == 1
        assert len(page["items"]) == 1
        assert evaluated == ["run-2"]
        assert page["models"] == ["model-0", "model-1", "model-2"]
        assert "evidence_claim_assessments" not in page["items"][0]["score"]

    def test_benchmark_cache_reuses_and_invalidates_scores(self, tmp_path, monkeypatch):
        run_dir = tmp_path / "run-1"
        run_dir.mkdir()
        findings = run_dir / "03_vuln_analysis.json"
        findings.write_text(json.dumps({"vulnerabilities": []}))
        ground_truth = tmp_path / "ground_truth.yaml"
        ground_truth.write_text("scenario_id: '1'\nvulnerabilities: []\n")
        monkeypatch.setattr(runs, "OUTPUT_DIR", tmp_path)

        @dataclass
        class FakeResult:
            recall: float

        calls = []
        import src.benchmark.evaluator as evaluator
        monkeypatch.setattr(
            evaluator,
            "evaluate",
            lambda *_args, **_kwargs: calls.append(True) or FakeResult(recall=1.0),
        )

        first = runs._evaluate_cached(run_dir, ground_truth)
        second = runs._evaluate_cached(run_dir, ground_truth)
        findings.write_text(json.dumps({"vulnerabilities": [], "changed": True}))
        third = runs._evaluate_cached(run_dir, ground_truth)

        assert first == second == third == {"recall": 1.0}
        assert len(calls) == 2

    def test_compact_score_keeps_only_table_match_fields(self):
        funnel = {"schema_version": "funnel-v1", "stages": {"candidates": {"predictions": 12}}}
        compact = runs._compact_score({
            "recall": 0.5,
            "funnel": funnel,
            "evidence_claim_assessments": [{"large": "payload"}],
            "matches": [{
                "matched": True,
                "match_method": "cve",
                "gt_severity": "high",
                "full_finding": {"secret": "not needed by table"},
            }],
        })

        assert compact == {
            "recall": 0.5,
            "funnel": funnel,
            "matches": [{
                "matched": True,
                "match_method": "cve",
                "gt_severity": "high",
            }],
        }


class TestAuditInventoryRunVisibility:
    """CLI audit-inventory runs (pilot D1/A1) have no scenario_meta.json;
    their scenario comes from run_meta.experiment.instance_id."""

    def _make_audit_run(self, tmp_path):
        run = tmp_path / "2026-10-14_105442"
        run.mkdir()
        (run / "run_meta.json").write_text(json.dumps({
            "status": "completed",
            "model": None,
            "decision_policy": "rules",
            "experiment_scope": "analysis-verification",
            "experiment": {
                "id": "lance-policy-pilot-2026-10",
                "family_id": "flat-network",
                "instance_id": "s1",
                "trial_id": "s1-r1",
                "environment_sha256": "a" * 64,
            },
        }))
        return run

    def test_audit_run_is_benchmark_candidate(self, tmp_path, monkeypatch):
        monkeypatch.setattr(runs, "OUTPUT_DIR", tmp_path)
        run = self._make_audit_run(tmp_path)
        candidate = runs._benchmark_candidate(run)
        assert candidate is not None
        assert candidate["scenario"] == "S1"

    def test_audit_run_scenario_detected_in_listing(self, tmp_path, monkeypatch):
        monkeypatch.setattr(runs, "OUTPUT_DIR", tmp_path)
        self._make_audit_run(tmp_path)
        assert list_runs()[0]["scenario"] == "S1"

    def test_run_without_scenario_or_experiment_stays_excluded(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(runs, "OUTPUT_DIR", tmp_path)
        run = tmp_path / "2026-10-14_120000"
        run.mkdir()
        (run / "run_meta.json").write_text(json.dumps({"status": "completed"}))
        assert runs._benchmark_candidate(run) is None

    def test_benchmark_exposes_audit_modes_and_filters_by_mode(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(runs, "OUTPUT_DIR", tmp_path)
        full_run = tmp_path / "2026-12-07_100000"
        full_run.mkdir()
        (full_run / "scenario_meta.json").write_text(json.dumps({"scenario_id": "3", "model": "inkling-2-mini:latest"}))
        (full_run / "run_meta.json").write_text(json.dumps({"runner_kind": "lance", "execution_profile": "full"}))

        hybrid_run = tmp_path / "2026-12-07_110000"
        hybrid_run.mkdir()
        (hybrid_run / "scenario_meta.json").write_text(json.dumps({"scenario_id": "3", "model": "inkling-2-mini:latest"}))
        (hybrid_run / "run_meta.json").write_text(json.dumps({"runner_kind": "lance", "execution_profile": "full"}))
        (hybrid_run / "03_hybrid_routing.json").write_text(json.dumps({"summary": {"llm_devices_saved_pct": 25.0}}))
        (hybrid_run / "04_hybrid_routing.json").write_text(json.dumps({"summary": {"llm_candidates_saved_pct": 90.0}}))

        rules_run = tmp_path / "2026-12-07_120000"
        rules_run.mkdir()
        (rules_run / "scenario_meta.json").write_text(json.dumps({"scenario_id": "3"}))
        (rules_run / "run_meta.json").write_text(json.dumps({"runner_kind": "rules", "status": "completed"}))

        page = get_benchmark(limit=10, compact=True)
        by_id = {row["id"]: row for row in page["items"]}
        assert by_id["2026-12-07_100000"]["audit_mode"] == "full"
        assert by_id["2026-12-07_110000"]["audit_mode"] == "hybrid"
        assert by_id["2026-12-07_110000"]["hybrid_summary"]["phase4"]["llm_candidates_saved_pct"] == 90.0
        assert by_id["2026-12-07_120000"]["audit_mode"] == "rules"
        assert set(page["modes"]) == {"full", "hybrid", "rules"}

        only_hybrid = get_benchmark(limit=10, compact=True, mode="hybrid")
        assert [row["id"] for row in only_hybrid["items"]] == ["2026-12-07_110000"]

        only_rules = get_benchmark(limit=10, compact=True, mode="rules")
        assert [row["id"] for row in only_rules["items"]] == ["2026-12-07_120000"]
