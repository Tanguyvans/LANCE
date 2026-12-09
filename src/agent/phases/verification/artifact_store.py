"""Runner-owned Phase 4 artifact store for cross-candidate Wave 0 -> Wave 1 propagation.

Extracts structured, bounded verification artifacts (Bearer/JWT tokens, signed OTA
manifests, PEM cert/key pairs, SSRF responses) strictly from archived runner tool
outputs in ``tool_calls.jsonl`` — never from LLM prose — so Wave 1 workers can
execute fresh, primary-target Phase 4 proofs without violating strict-v3 provenance.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Iterable, Mapping

# Types that typically produce credentials, tokens, signed bundles, or SSRF outputs.
WAVE0_ARTIFACT_PRODUCER_TYPES = frozenset({
    "data_exposure",
    "code_injection",
    "misconfiguration",
    "default_credentials",
    "no_auth",
    "info_disclosure",
})

# Types that often depend on an upstream token, signed bundle, or enrolled certificate.
WAVE1_DEPENDENT_TYPES = frozenset({
    "broken_access_control",
    "insecure_update",
    "privilege_escalation",
})


def is_wave1_dependent_task(task: Mapping) -> bool:
    """Return True if a Phase 4 task should run in Wave 1 after Wave 0 artifacts are collected."""
    vuln = task.get("vuln") if isinstance(task, Mapping) else None
    if not isinstance(vuln, Mapping):
        return False
    vtype = str(vuln.get("type") or "").strip().lower()
    svc = str(vuln.get("service") or "").strip().lower()
    text = " ".join(
        str(vuln.get(k) or "") for k in ("details", "evidence", "endpoint")
    ).casefold()
    # SSRF / URL-fetch endpoints are always Wave 0 producers (even if mis-tagged).
    if svc in {"http", "https", "web"} and (
        re.search(r"\bssrf\b|server[- ]side\s+request\s+forgery", text)
        or (re.search(r"/(?:fetch|proxy)\b", text) and re.search(r"url=|target=|metadata", text))
    ):
        return False
    if vtype in WAVE1_DEPENDENT_TYPES:
        return True
    if vtype == "weak_cipher" and svc in {"http", "https"}:
        return True
    # Authenticated HTTP data exposure (e.g. private object-store/bucket requiring a Bearer token)
    # depends on credentials/tokens harvested in Wave 0.
    if vtype == "data_exposure" and svc in {"http", "https", "web"}:
        if re.search(
            r"\b(?:401|403|bearer|authorization|requires?\s+auth|bucket|object[- ]?store|private\s+object|storage)\b",
            text,
        ):
            return True
    return False


def split_verification_waves(tasks: list[dict]) -> tuple[list[dict], list[dict]]:
    """Partition Phase 4 tasks into Wave 0 (producers/independent) and Wave 1 (dependent)."""
    wave0: list[dict] = []
    wave1: list[dict] = []
    for task in tasks:
        if is_wave1_dependent_task(task):
            wave1.append(task)
        else:
            wave0.append(task)
    return wave0, wave1


def _extract_artifacts_from_record(record: Mapping) -> list[dict]:
    """Extract bounded structured artifacts from one archived tool_calls.jsonl record."""
    if record.get("phase") not in {3, 4}:
        return []
    tool = str(record.get("tool") or "")
    if tool not in {"http_get", "http_request", "mtls_request", "curl_headers"}:
        return []
    raw_output = record.get("result") or record.get("output") or ""
    if isinstance(raw_output, Mapping):
        text = str(raw_output.get("stdout") or json.dumps(raw_output, ensure_ascii=False))
    else:
        text = str(raw_output)
        try:
            parsed_outer = json.loads(text)
            if isinstance(parsed_outer, Mapping) and "stdout" in parsed_outer:
                text = str(parsed_outer.get("stdout") or "")
        except ValueError:
            pass
    if not text.strip():
        return []

    ev_ref = str(record.get("evidence_ref") or record.get("call_id") or "")
    url = str((record.get("args") or {}).get("url") or "")
    found: list[dict] = []

    # 1. Bearer / JWT / API access tokens
    for match in re.finditer(
        r'''(?i)"(?:access_token|token|jwt|bearer_token|api_key)"\s*:\s*"([^"\s]{12,512})"''',
        text,
    ):
        found.append({
            "kind": "bearer_token",
            "source_url": url,
            "evidence_ref": ev_ref,
            "value": match.group(1),
        })

    # 2. Signed OTA firmware manifests / versions
    if "signature" in text.lower() and any(k in text.lower() for k in ("firmware", "version", "artifacts")):
        found.append({
            "kind": "ota_manifest",
            "source_url": url,
            "evidence_ref": ev_ref,
            "excerpt": text.strip()[:600],
        })

    # 3. PEM certificate / private key material (mTLS enrollment / CA exposure)
    if "-----BEGIN " in text and ("CERTIFICATE-----" in text or "PRIVATE KEY-----" in text):
        found.append({
            "kind": "pem_material",
            "source_url": url,
            "evidence_ref": ev_ref,
            "excerpt": text.strip()[:600],
        })

    return found


def collect_wave0_artifacts(run_dir: Path, *, max_items: int = 12) -> list[dict]:
    """Read archived Phase 3/4 runner outputs from tool_calls.jsonl and return deduped artifacts."""
    ledger = Path(run_dir) / "tool_calls.jsonl"
    if not ledger.is_file():
        return []
    artifacts: list[dict] = []
    seen: set[tuple[str, str]] = set()
    try:
        lines: Iterable[str] = ledger.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for line in lines:
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if not isinstance(record, Mapping):
            continue
        for item in _extract_artifacts_from_record(record):
            key = (item["kind"], str(item.get("value") or item.get("excerpt") or "")[:120])
            if key in seen:
                continue
            seen.add(key)
            artifacts.append(item)
            if len(artifacts) >= max_items:
                return artifacts
    return artifacts


def format_shared_artifacts_note(artifacts: list[dict], *, max_chars: int = 1800) -> str:
    """Format Wave 0 runner-verified artifacts into a compact prompt appendix for Wave 1 workers."""
    if not artifacts:
        return ""
    lines = [
        "\n\n[RUNNER-VERIFIED UPSTREAM ARTIFACTS FROM WAVE 0 — use these directly in your fresh primary-target probe]:"
    ]
    for item in artifacts:
        kind = item.get("kind", "artifact")
        src = item.get("source_url") or "unknown"
        ref = item.get("evidence_ref") or ""
        body = item.get("value") or item.get("excerpt") or ""
        lines.append(f"- ({kind} from {src} ref={ref}): {body}")
    rendered = "\n".join(lines)
    return rendered[:max_chars]
