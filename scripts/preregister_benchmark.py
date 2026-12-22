#!/usr/bin/env python3
"""Generate or verify a SHA-256 pre-registration manifest for IoTChainBench T2/T3.

Schema v3 additions (backward-compatible with v2 manifests during ``--verify``):
- ``--require-clean``: refuse to freeze a manifest when the git working tree is dirty.
- ``--scenarios 34,35,36,37``: hash an explicit blind-split scenario subset
  (scenario YAMLs, ground-truth YAMLs, and ``benchmarks/catalog.yaml``).
- Freeze ``src/benchmark/evaluator.py`` and ``src/benchmark/metric_contract.py``
  alongside matching contracts and incidental manifests so scoring cannot drift.

Usage:
    python3 scripts/preregister_benchmark.py --require-clean --scenarios 34,35,36,37 --output preregistration_manifest.json
    python3 scripts/preregister_benchmark.py --verify preregistration_manifest.json
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.benchmark.metric_contract import metric_contract_metadata


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _hash_directory(root: Path, rel_dir: str) -> dict[str, Any]:
    target = root / rel_dir
    files: dict[str, str] = {}
    combined = hashlib.sha256()
    if target.is_dir():
        for path in sorted(target.rglob("*")):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(root).parts
            if "__pycache__" in rel_parts or path.suffix in {".pyc", ".pyo"}:
                continue
            rel = path.relative_to(root).as_posix()
            digest = _sha256_file(path)
            files[rel] = digest
            combined.update(rel.encode("utf-8"))
            combined.update(b"\0")
            combined.update(digest.encode("utf-8"))
            combined.update(b"\0")
    return {
        "directory": rel_dir,
        "file_count": len(files),
        "tree_sha256": combined.hexdigest(),
        "files": files,
    }


def _hash_optional_file(root: Path, rel_path: str) -> dict[str, Any]:
    path = root / rel_path
    if not path.is_file():
        return {"path": rel_path, "present": False, "sha256": None}
    return {"path": rel_path, "present": True, "sha256": _sha256_file(path)}


def _parse_scenario_ids(raw: str | list[str] | None) -> list[str]:
    if not raw:
        return []
    items = raw.split(",") if isinstance(raw, str) else list(raw)
    cleaned: list[str] = []
    for item in items:
        tok = str(item).strip().upper()
        if not tok:
            continue
        if not tok.startswith("S"):
            tok = f"S{tok}"
        if tok not in cleaned:
            cleaned.append(tok)
    return cleaned


def _hash_scoped_scenarios(root: Path, scenario_ids: list[str]) -> dict[str, Any]:
    """Hash scenario and ground-truth YAML files for a specific blind-split scenario list."""
    files: dict[str, str] = {}
    missing: list[str] = []
    combined = hashlib.sha256()

    for sid in scenario_ids:
        num = sid.removeprefix("S")
        for base in ("benchmarks/scenarios", "benchmarks/ground_truth"):
            found: Path | None = None
            filenames = (f"scenario_{num}.yaml", f"{sid}.yaml") if base == "benchmarks/ground_truth" else (f"{sid}.yaml",)
            for split in ("test", "dev", ""):
                for fname in filenames:
                    candidate = (root / base / split / fname) if split else (root / base / fname)
                    if candidate.is_file():
                        found = candidate
                        break
                if found is not None:
                    break
            if found is None:
                missing.append(f"{base}/{sid}.yaml")
                continue
            rel = found.relative_to(root).as_posix()
            digest = _sha256_file(found)
            files[rel] = digest
            combined.update(rel.encode("utf-8"))
            combined.update(b"\0")
            combined.update(digest.encode("utf-8"))
            combined.update(b"\0")

    return {
        "scenario_ids": list(scenario_ids),
        "file_count": len(files),
        "missing": missing,
        "scope_sha256": combined.hexdigest(),
        "files": files,
    }


def _git_info(root: Path) -> dict[str, Any]:
    def _run(args: list[str]) -> str:
        try:
            proc = subprocess.run(args, cwd=root, capture_output=True, text=True, timeout=5)
            return proc.stdout.strip() if proc.returncode == 0 else "unknown"
        except (OSError, subprocess.SubprocessError):
            return "unknown"

    commit = _run(["git", "rev-parse", "HEAD"])
    branch = _run(["git", "rev-parse", "--abbrev-ref", "HEAD"])
    if commit == "unknown":
        return {
            "commit": "unknown",
            "branch": "unknown",
            "dirty": False,
        }
    return {
        "commit": commit,
        "branch": branch,
        "dirty": bool(_run(["git", "status", "--porcelain"])),
    }


def build_preregistration_manifest(
    root: Path | None = None,
    *,
    scenarios: str | list[str] | None = None,
) -> dict[str, Any]:
    """Build a deterministic SHA-256 pre-registration manifest covering test splits and contracts."""
    repo = Path(root) if root is not None else REPO_ROOT
    scenario_ids = _parse_scenario_ids(scenarios)
    manifest: dict[str, Any] = {
        "schema_version": 3,
        "created_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git": _git_info(repo),
        "metric_contract": metric_contract_metadata(repo),
        "frozen_trees": {
            "scenarios_test": _hash_directory(repo, "benchmarks/scenarios/test"),
            "ground_truth_test": _hash_directory(repo, "benchmarks/ground_truth/test"),
            "netmon": _hash_directory(repo, "src/netmon"),
        },
        "frozen_files": {
            "matching_contracts": _hash_optional_file(repo, "benchmarks/ground_truth/matching_contracts.yaml"),
            "known_incidental_manifest": _hash_optional_file(repo, "benchmarks/known_incidental_manifest.yaml"),
            "catalog": _hash_optional_file(repo, "benchmarks/catalog.yaml"),
            "evaluator": _hash_optional_file(repo, "src/benchmark/evaluator.py"),
            "metric_contract_module": _hash_optional_file(repo, "src/benchmark/metric_contract.py"),
            "funnel_module": _hash_optional_file(repo, "src/benchmark/funnel.py"),
            "strict_v3_module": _hash_optional_file(repo, "src/benchmark/strict_v3.py"),
            "research_metrics_module": _hash_optional_file(repo, "src/benchmark/metrics/research_metrics.py"),
            "oob_watchdog_module": _hash_optional_file(repo, "src/benchmark/metrics/oob_watchdog.py"),
            "target_health_module": _hash_optional_file(repo, "src/benchmark/metrics/target_health.py"),
            "tool_firewall_module": _hash_optional_file(repo, "src/agent/core/tool_firewall.py"),
            "executor_module": _hash_optional_file(repo, "src/agent/core/executor.py"),
            "pipeline_module": _hash_optional_file(repo, "src/agent/pipeline.py"),
            "report_evidence_module": _hash_optional_file(repo, "src/agent/report_evidence.py"),
            "exploit_evidence_module": _hash_optional_file(repo, "src/agent/exploit_evidence.py"),
            "proof_gate_module": _hash_optional_file(repo, "src/agent/phases/verification/proof_gate.py"),
            "compliance_bundle_module": _hash_optional_file(repo, "src/agent/reporting/compliance_bundle.py"),
            "verify_compliance_bundle_script": _hash_optional_file(repo, "scripts/verify_compliance_bundle.py"),
            "scanner_module": _hash_optional_file(repo, "src/agent/scanner.py"),
            "react_baseline_module": _hash_optional_file(repo, "src/benchmark/baselines/react_agent.py"),
            "baselines_common_module": _hash_optional_file(repo, "src/benchmark/baselines/_common.py"),
            "nmap_nuclei_baseline_module": _hash_optional_file(repo, "src/benchmark/baselines/nmap_nuclei.py"),
            "run_nmap_nuclei_module": _hash_optional_file(repo, "src/benchmark/baselines/run_nmap_nuclei.py"),
            "external_harness_module": _hash_optional_file(repo, "src/benchmark/baselines/external_harness.py"),
            "external_report_adapter_module": _hash_optional_file(repo, "src/benchmark/baselines/external_report_adapter.py"),
            "inject_vulns_playbook": _hash_optional_file(repo, "benchmarks/ansible/playbooks/04_inject_vulns.yml"),
            "verify_playbook": _hash_optional_file(repo, "benchmarks/ansible/playbooks/06_verify.yml"),
        },
    }
    if scenario_ids:
        manifest["scoped_scenarios"] = _hash_scoped_scenarios(repo, scenario_ids)
    return manifest


def verify_preregistration_manifest(
    manifest_path: Path,
    root: Path | None = None,
    *,
    allow_dirty: bool = False,
    allow_commit_mismatch: bool = False,
) -> tuple[bool, list[str]]:
    """Verify current repository state against a previously frozen manifest (v2 or v3)."""
    expected = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    exp_scoped = expected.get("scoped_scenarios")
    scoped_ids = exp_scoped.get("scenario_ids") if isinstance(exp_scoped, dict) else None
    current = build_preregistration_manifest(root=root, scenarios=scoped_ids)
    mismatches: list[str] = []

    exp_git = expected.get("git")
    cur_git = current.get("git") if isinstance(current.get("git"), dict) else {}
    if not isinstance(exp_git, dict) or not str(exp_git.get("commit") or "").strip():
        mismatches.append("git: missing required git metadata block or commit in manifest")
    else:
        if not allow_dirty:
            if exp_git.get("dirty") is True:
                mismatches.append("git.dirty: manifest was generated on a dirty git working tree (dirty=True)")
            if cur_git.get("dirty") is True:
                mismatches.append("git.dirty: current git working tree is dirty (dirty=True)")
        if not allow_commit_mismatch:
            exp_commit = str(exp_git.get("commit") or "").strip()
            cur_commit = str(cur_git.get("commit") or "").strip()
            if exp_commit != "unknown" and cur_commit != exp_commit:
                mismatches.append(f"git.commit: expected {exp_commit!r}, got {cur_commit!r}")

    contract_keys = (
        "pipeline_version",
        "metric_contract_version",
        "evidence_contract_version",
        "prompt_manifest_sha256",
        "tool_manifest_sha256",
    )
    for key in contract_keys:
        exp_val = expected.get("metric_contract", {}).get(key)
        cur_val = current.get("metric_contract", {}).get(key)
        if exp_val is None or cur_val is None or exp_val != cur_val:
            mismatches.append(f"metric_contract.{key}: expected {exp_val!r}, got {cur_val!r}")

    required_trees = {"scenarios_test", "ground_truth_test"}
    expected_trees = expected.get("frozen_trees") if isinstance(expected.get("frozen_trees"), dict) else {}
    current_trees = current.get("frozen_trees") if isinstance(current.get("frozen_trees"), dict) else {}
    tree_names = list(dict.fromkeys(["scenarios_test", "ground_truth_test", *expected_trees.keys(), *current_trees.keys()]))
    for tree_name in tree_names:
        exp_tree = expected_trees.get(tree_name)
        cur_tree = current_trees.get(tree_name) or {}
        cur_count = cur_tree.get("file_count", 0)
        if not isinstance(exp_tree, dict):
            if tree_name in required_trees or cur_count > 0:
                mismatches.append(f"frozen_trees.{tree_name}: missing from manifest")
            continue
        exp_count = exp_tree.get("file_count", 0)
        if tree_name in required_trees and (exp_count == 0 or cur_count == 0):
            mismatches.append(
                f"frozen_trees.{tree_name}.file_count: expected >0, got expected={exp_count}, current={cur_count}"
            )
        elif exp_count != cur_count or exp_tree.get("tree_sha256") != cur_tree.get("tree_sha256"):
            mismatches.append(
                f"frozen_trees.{tree_name}.tree_sha256: expected {exp_tree.get('tree_sha256')!r}, got {cur_tree.get('tree_sha256')!r}"
            )

    expected_files = expected.get("frozen_files") if isinstance(expected.get("frozen_files"), dict) else {}
    current_files = current.get("frozen_files") if isinstance(current.get("frozen_files"), dict) else {}
    all_file_keys = list(dict.fromkeys([*expected_files.keys(), *current_files.keys()]))
    for file_key in all_file_keys:
        exp_file = expected_files.get(file_key)
        cur_file = current_files.get(file_key) or {}
        if not isinstance(exp_file, dict):
            if cur_file.get("present") is True:
                mismatches.append(f"frozen_files.{file_key}: missing from manifest")
            continue
        if exp_file.get("sha256") != cur_file.get("sha256"):
            mismatches.append(
                f"frozen_files.{file_key}.sha256: expected {exp_file.get('sha256')!r}, got {cur_file.get('sha256')!r}"
            )

    if isinstance(exp_scoped, dict):
        cur_scoped = current.get("scoped_scenarios") or {}
        if exp_scoped.get("missing"):
            mismatches.append(f"scoped_scenarios.missing (in manifest): {exp_scoped.get('missing')}")
        if cur_scoped.get("missing"):
            mismatches.append(f"scoped_scenarios.missing (current): {cur_scoped.get('missing')}")
        if exp_scoped.get("scope_sha256") != cur_scoped.get("scope_sha256"):
            mismatches.append(
                f"scoped_scenarios.scope_sha256: expected {exp_scoped.get('scope_sha256')!r}, got {cur_scoped.get('scope_sha256')!r}"
            )

    return len(mismatches) == 0, mismatches


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate or verify IoTChainBench pre-registration SHA-256 manifest.")
    parser.add_argument("--output", type=Path, default=None, help="Write manifest JSON to this path")
    parser.add_argument("--verify", type=Path, default=None, help="Verify current repo against an existing manifest")
    parser.add_argument("--require-clean", action="store_true", help="(Default) Refuse to freeze if git working tree is dirty")
    parser.add_argument("--allow-dirty", action="store_true", help="Allow freezing/verifying on a dirty git working tree (dev only, forbidden for publication)")
    parser.add_argument("--scenarios", type=str, default=None, help="Comma-separated scenario IDs to scope-hash (e.g. 34,35,36,37)")
    args = parser.parse_args(argv)

    if args.verify:
        ok, mismatches = verify_preregistration_manifest(args.verify, allow_dirty=args.allow_dirty)
        if ok:
            print("PREREGISTRATION VERIFIED: all frozen test splits and contracts match.")
            return 0
        print("PREREGISTRATION MISMATCH:")
        for item in mismatches:
            print(f"  - {item}")
        return 1

    manifest = build_preregistration_manifest(scenarios=args.scenarios)
    if (not args.allow_dirty) and manifest.get("git", {}).get("dirty"):
        print("ERROR: git working tree is dirty; commit or stash changes before freezing (or pass --allow-dirty for dev).", file=sys.stderr)
        return 2
    scoped = manifest.get("scoped_scenarios")
    if isinstance(scoped, dict) and scoped.get("missing"):
        print(f"ERROR: missing scoped scenario files: {scoped['missing']}", file=sys.stderr)
        return 2

    rendered = json.dumps(manifest, indent=2, ensure_ascii=False)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
        print(f"Wrote pre-registration manifest (schema v3) to {args.output}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
