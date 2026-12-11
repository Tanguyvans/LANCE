#!/usr/bin/env python3
"""Generate or verify a SHA-256 pre-registration manifest for IoTChainBench T2/T3.

Usage:
    python3 scripts/preregister_benchmark.py --output preregistration_manifest.json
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


def _git_info(root: Path) -> dict[str, Any]:
    def _run(args: list[str]) -> str:
        try:
            proc = subprocess.run(args, cwd=root, capture_output=True, text=True, timeout=5)
            return proc.stdout.strip() if proc.returncode == 0 else "unknown"
        except (OSError, subprocess.SubprocessError):
            return "unknown"

    return {
        "commit": _run(["git", "rev-parse", "HEAD"]),
        "branch": _run(["git", "rev-parse", "--abbrev-ref", "HEAD"]),
        "dirty": bool(_run(["git", "status", "--porcelain"])),
    }


def build_preregistration_manifest(root: Path | None = None) -> dict[str, Any]:
    """Build a deterministic SHA-256 pre-registration manifest covering test splits and contracts."""
    repo = Path(root) if root is not None else REPO_ROOT
    return {
        "schema_version": 2,
        "created_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git": _git_info(repo),
        "metric_contract": metric_contract_metadata(repo),
        "frozen_trees": {
            "scenarios_test": _hash_directory(repo, "benchmarks/scenarios/test"),
            "ground_truth_test": _hash_directory(repo, "benchmarks/ground_truth/test"),
        },
        "frozen_files": {
            "matching_contracts": _hash_optional_file(repo, "benchmarks/ground_truth/matching_contracts.yaml"),
            "known_incidental_manifest": _hash_optional_file(repo, "benchmarks/known_incidental_manifest.yaml"),
        },
    }


def verify_preregistration_manifest(manifest_path: Path, root: Path | None = None) -> tuple[bool, list[str]]:
    """Verify current repository state against a previously frozen manifest."""
    expected = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    current = build_preregistration_manifest(root=root)
    mismatches: list[str] = []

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

    for tree_name in ("scenarios_test", "ground_truth_test"):
        exp_tree = expected.get("frozen_trees", {}).get(tree_name, {})
        cur_tree = current.get("frozen_trees", {}).get(tree_name, {})
        if exp_tree.get("file_count", 0) == 0 or cur_tree.get("file_count", 0) == 0:
            mismatches.append(
                f"frozen_trees.{tree_name}.file_count: expected >0, got expected={exp_tree.get('file_count')}, current={cur_tree.get('file_count')}"
            )
        elif exp_tree.get("tree_sha256") != cur_tree.get("tree_sha256"):
            mismatches.append(
                f"frozen_trees.{tree_name}.tree_sha256: expected {exp_tree.get('tree_sha256')!r}, got {cur_tree.get('tree_sha256')!r}"
            )

    for file_key, exp_file in (expected.get("frozen_files") or {}).items():
        cur_file = (current.get("frozen_files") or {}).get(file_key, {})
        if exp_file.get("sha256") != cur_file.get("sha256"):
            mismatches.append(
                f"frozen_files.{file_key}.sha256: expected {exp_file.get('sha256')!r}, got {cur_file.get('sha256')!r}"
            )

    return len(mismatches) == 0, mismatches


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate or verify IoTChainBench pre-registration SHA-256 manifest.")
    parser.add_argument("--output", type=Path, default=None, help="Write manifest JSON to this path")
    parser.add_argument("--verify", type=Path, default=None, help="Verify current repo against an existing manifest")
    args = parser.parse_args(argv)

    if args.verify:
        ok, mismatches = verify_preregistration_manifest(args.verify)
        if ok:
            print("PREREGISTRATION VERIFIED: all frozen test splits and contracts match.")
            return 0
        print("PREREGISTRATION MISMATCH:")
        for item in mismatches:
            print(f"  - {item}")
        return 1

    manifest = build_preregistration_manifest()
    rendered = json.dumps(manifest, indent=2, ensure_ascii=False)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
        print(f"Wrote pre-registration manifest to {args.output}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
