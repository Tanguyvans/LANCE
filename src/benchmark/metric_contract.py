"""Versioned metadata for benchmark metrics that depend on run artifacts."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re


LANCE_VERSION = "4.16"
PIPELINE_VERSION = f"lance-{LANCE_VERSION}"
METRIC_CONTRACT_VERSION = PIPELINE_VERSION
EVIDENCE_CONTRACT_VERSION = PIPELINE_VERSION

_COMPATIBLE_LANCE4_EVIDENCE_RE = re.compile(r"^lance-4\.(\d+)$")
_MIN_COMPATIBLE_LANCE4_MINOR = 10


def is_compatible_evidence_contract(version: object) -> bool:
    """Return True if *version* shares the frozen runner-provenance ledger schema.

    All ``lance-4.x`` releases from ``lance-4.10`` onward use the identical
    ``tool_calls.jsonl`` runner-provenance + ``evidence_ref`` schema, so newer
    evaluator/UI bugfixes can score and project them without invalidating prior runs.
    """
    if not isinstance(version, str):
        return False
    cleaned = version.strip()
    if not cleaned:
        return False
    if cleaned == EVIDENCE_CONTRACT_VERSION:
        return True
    match = _COMPATIBLE_LANCE4_EVIDENCE_RE.fullmatch(cleaned)
    return bool(match and int(match.group(1)) >= _MIN_COMPATIBLE_LANCE4_MINOR)


def _tree_sha256(root: Path, pattern: str) -> str:
    digest = hashlib.sha256()
    for path in sorted(root.glob(pattern)):
        if not path.is_file():
            continue
        digest.update(path.relative_to(root).as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def metric_contract_metadata(root: Path | None = None) -> dict[str, str]:
    """Return reproducibility metadata for prompts and exposed tool schemas."""
    repository_root = root or Path(__file__).resolve().parents[2]
    return {
        "lance_version": LANCE_VERSION,
        "pipeline_version": PIPELINE_VERSION,
        "metric_contract_version": METRIC_CONTRACT_VERSION,
        "evidence_contract_version": EVIDENCE_CONTRACT_VERSION,
        "prompt_manifest_sha256": _tree_sha256(
            repository_root, "src/agent/prompts/**/*.txt"
        ),
        "tool_manifest_sha256": _tree_sha256(
            repository_root, "src/agent/tools/definitions/*.yaml"
        ),
    }
