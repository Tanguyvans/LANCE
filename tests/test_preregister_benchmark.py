"""Unit tests for scripts/preregister_benchmark.py (schema v3 + v2 compat)."""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from scripts.preregister_benchmark import (
    build_preregistration_manifest,
    main,
    verify_preregistration_manifest,
)


def _seed_mini_repo(root: Path) -> None:
    (root / "benchmarks/scenarios/test").mkdir(parents=True)
    (root / "benchmarks/ground_truth/test").mkdir(parents=True)
    (root / "src/benchmark").mkdir(parents=True)
    (root / "benchmarks/scenarios/test/S34.yaml").write_text("id: S34\n", encoding="utf-8")
    (root / "benchmarks/ground_truth/test/S34.yaml").write_text("gt: []\n", encoding="utf-8")
    (root / "benchmarks/ground_truth/matching_contracts.yaml").write_text("v: 1\n", encoding="utf-8")
    (root / "benchmarks/known_incidental_manifest.yaml").write_text("v: 1\n", encoding="utf-8")
    (root / "benchmarks/catalog.yaml").write_text("scenarios: [S34]\n", encoding="utf-8")
    (root / "src/benchmark/evaluator.py").write_text("# eval\n", encoding="utf-8")
    (root / "src/benchmark/metric_contract.py").write_text("# contract\n", encoding="utf-8")


def test_preregister_v3_scoped_verify_and_tamper_detection(tmp_path: Path):
    _seed_mini_repo(tmp_path)
    manifest = build_preregistration_manifest(root=tmp_path, scenarios="34")
    assert manifest["schema_version"] == 3
    assert manifest["frozen_files"]["evaluator"]["present"] is True
    assert manifest["frozen_files"]["catalog"]["present"] is True
    assert manifest["scoped_scenarios"]["scenario_ids"] == ["S34"]
    assert manifest["scoped_scenarios"]["missing"] == []

    mpath = tmp_path / "manifest.json"
    mpath.write_text(json.dumps(manifest), encoding="utf-8")

    ok, mismatches = verify_preregistration_manifest(mpath, root=tmp_path)
    assert ok is True and mismatches == []

    # Tampering with evaluator.py must fail verification.
    (tmp_path / "src/benchmark/evaluator.py").write_text("# tampered\n", encoding="utf-8")
    ok2, mismatches2 = verify_preregistration_manifest(mpath, root=tmp_path)
    assert ok2 is False
    assert any("evaluator" in m for m in mismatches2)


def test_preregister_require_clean_blocks_dirty_tree(tmp_path: Path):
    with patch("scripts.preregister_benchmark._git_info", return_value={"commit": "abc", "branch": "dev/1", "dirty": True}):
        rc = main(["--require-clean", "--output", str(tmp_path / "m.json")])
    assert rc == 2
    assert not (tmp_path / "m.json").exists()
