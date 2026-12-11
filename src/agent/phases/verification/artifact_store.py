"""Runner-owned Phase 4/5 artifact store with symbolic ``artifact_ref`` handles.

Extracts structured verification artifacts (Bearer/JWT tokens, signed OTA
manifests, full PEM certificate/private-key blocks, credential pairs) strictly
from archived runner tool outputs in ``tool_calls.jsonl`` — never from LLM
prose — and persists full untruncated payloads to ``04_artifact_store.json``.

Wave workers and Phase 5 receive compact prompt notes containing symbolic
handles (``artifact://<kind>/<id>``), while the tool executor transparently
resolves those handles back to the full payload at call time. This prevents
truncation of multi-KB PEM keys/certificates and eliminates copy errors by
local LLMs.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any, Iterable, Mapping

ARTIFACT_STORE_FILENAME = "04_artifact_store.json"
ARTIFACT_REF_RE = re.compile(r"artifact://[a-z0-9_]+/[a-f0-9]{8,16}")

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

_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]+-----[\r\n]+[\s\S]+?-----END [A-Z0-9 ]+-----"
)
_ARTIFACT_TOOLS = frozenset({
    "http_get",
    "http_request",
    "mtls_request",
    "curl_headers",
    "ssh_exec",
    "ftp_get",
    "mqtt_listen",
    "redis_cmd",
    "tcp_send",
})


def _make_artifact_ref(kind: str, payload: str) -> str:
    digest = hashlib.sha256(f"{kind}:{payload}".encode("utf-8", errors="replace")).hexdigest()[:12]
    return f"artifact://{kind}/{digest}"


def is_wave1_dependent_task(task: Mapping) -> bool:
    """Return True if a Phase 4 task should run in Wave 1+ after upstream artifacts are collected."""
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
    """Partition Phase 4 tasks into Wave 0 (producers/independent) and Wave 1+ (dependent)."""
    wave0: list[dict] = []
    wave1: list[dict] = []
    for task in tasks:
        if is_wave1_dependent_task(task):
            wave1.append(task)
        else:
            wave0.append(task)
    return wave0, wave1


def _extract_artifacts_from_record(record: Mapping) -> list[dict]:
    """Extract structured, untruncated artifacts from one archived tool_calls.jsonl record."""
    if record.get("phase") not in {3, 4, 5}:
        return []
    tool = str(record.get("tool") or "")
    if tool not in _ARTIFACT_TOOLS:
        return []
    raw_output = record.get("result") or record.get("output") or ""
    if isinstance(raw_output, Mapping):
        text = str(raw_output.get("body") or raw_output.get("stdout") or json.dumps(raw_output, ensure_ascii=False))
    else:
        text = str(raw_output)
        try:
            parsed_outer = json.loads(text)
            if isinstance(parsed_outer, Mapping):
                if isinstance(parsed_outer.get("body"), str) and parsed_outer["body"].strip():
                    text = parsed_outer["body"]
                elif "stdout" in parsed_outer:
                    text = str(parsed_outer.get("stdout") or "")
        except ValueError:
            pass
    # Unwrap nested JSON body if the inner body itself is a JSON object with a PEM/cert field
    if text.strip().startswith("{"):
        try:
            inner = json.loads(text)
            if isinstance(inner, Mapping):
                for key in ("private_key", "key", "certificate", "cert", "pem", "body"):
                    val = inner.get(key)
                    if isinstance(val, str) and "-----BEGIN " in val:
                        text = val
                        break
        except ValueError:
            pass
    if not text.strip():
        return []

    ev_ref = str(record.get("evidence_ref") or record.get("call_id") or "")
    args = record.get("args") if isinstance(record.get("args"), Mapping) else {}
    url = str(args.get("url") or args.get("ip") or args.get("host") or args.get("target") or "")
    found: list[dict] = []

    # 1. Bearer / JWT / API access tokens (full value, no truncation)
    for match in re.finditer(
        r'''(?i)"(?:access_token|token|jwt|bearer_token|api_key)"\s*:\s*"([^"\s]{12,2048})"''',
        text,
    ):
        val = match.group(1)
        found.append({
            "artifact_ref": _make_artifact_ref("bearer_token", val),
            "kind": "bearer_token",
            "source_url": url,
            "evidence_ref": ev_ref,
            "value": val,
            "excerpt": val[:120],
        })

    # 2. Signed OTA firmware manifests / versions (full payload stored, compact excerpt for prompt)
    if "signature" in text.lower() and any(k in text.lower() for k in ("firmware", "version", "artifacts")):
        full_manifest = text.strip()
        found.append({
            "artifact_ref": _make_artifact_ref("ota_manifest", full_manifest),
            "kind": "ota_manifest",
            "source_url": url,
            "evidence_ref": ev_ref,
            "value": full_manifest,
            "excerpt": full_manifest[:240],
        })

    # 3. Full PEM certificate / private key blocks (NO [:600] truncation!)
    pem_blocks = _PEM_BLOCK_RE.findall(text)
    if pem_blocks:
        full_pem = "\n".join(block.strip() for block in pem_blocks)
        found.append({
            "artifact_ref": _make_artifact_ref("pem_material", full_pem),
            "kind": "pem_material",
            "source_url": url,
            "evidence_ref": ev_ref,
            "value": full_pem,
            "excerpt": f"{pem_blocks[0].splitlines()[0]} ... ({len(full_pem)} bytes)",
        })
    elif "-----BEGIN " in text and ("CERTIFICATE-----" in text or "PRIVATE KEY-----" in text):
        full_pem = text.strip()
        found.append({
            "artifact_ref": _make_artifact_ref("pem_material", full_pem),
            "kind": "pem_material",
            "source_url": url,
            "evidence_ref": ev_ref,
            "value": full_pem,
            "excerpt": full_pem[:240],
        })

    # 4. Credential pairs discovered in JSON/config outputs
    for match in re.finditer(
        r'''(?i)"(?:username|user)"\s*:\s*"([^"\s]{2,64})"\s*,\s*"(?:password|pass|passwd|secret)"\s*:\s*"([^"\s]{2,128})"''',
        text,
    ):
        pair = f"{match.group(1)}:{match.group(2)}"
        found.append({
            "artifact_ref": _make_artifact_ref("credential_pair", pair),
            "kind": "credential_pair",
            "source_url": url,
            "evidence_ref": ev_ref,
            "value": pair,
            "username": match.group(1),
            "password": match.group(2),
            "excerpt": f"{match.group(1)}:<redacted>",
        })

    return found


def persist_artifact_store(run_dir: Path, artifacts: list[dict]) -> Path:
    """Persist untruncated artifacts indexed by ``artifact_ref`` to ``04_artifact_store.json`` atomically."""
    store_path = Path(run_dir) / ARTIFACT_STORE_FILENAME
    index = {
        item["artifact_ref"]: item
        for item in artifacts
        if isinstance(item, Mapping) and item.get("artifact_ref")
    }
    payload = {
        "schema_version": 2,
        "count": len(index),
        "artifacts": index,
    }
    tmp_path = store_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp_path.replace(store_path)
    return store_path


def load_artifact_store(run_dir: Path | None) -> dict[str, dict]:
    """Load the ``artifact_ref -> item`` mapping from ``04_artifact_store.json``."""
    if run_dir is None:
        return {}
    store_path = Path(run_dir) / ARTIFACT_STORE_FILENAME
    if not store_path.is_file():
        return {}
    try:
        data = json.loads(store_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    artifacts = data.get("artifacts") if isinstance(data, Mapping) else None
    return dict(artifacts) if isinstance(artifacts, Mapping) else {}


def _resolve_value(value: Any, store: Mapping[str, Mapping]) -> Any:
    if isinstance(value, str):
        if "artifact://" not in value:
            return value
        # Exact handle match -> return full payload directly
        if value in store and isinstance(store[value].get("value"), str):
            return store[value]["value"]
        # Embedded handle(s) inside a header/body/command string
        def _repl(match: re.Match) -> str:
            ref = match.group(0)
            entry = store.get(ref)
            if entry and isinstance(entry.get("value"), str):
                return entry["value"]
            return ref

        return ARTIFACT_REF_RE.sub(_repl, value)
    if isinstance(value, dict):
        return {k: _resolve_value(v, store) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve_value(v, store) for v in value]
    return value


def resolve_artifact_refs(run_dir: Path | None, kwargs: Mapping[str, Any]) -> dict[str, Any]:
    """Resolve any symbolic ``artifact://<kind>/<id>`` handles in tool kwargs.

    Returns a new kwargs dict with handles expanded to their full untruncated
    values from ``04_artifact_store.json``. Original kwargs (with symbolic refs)
    should remain in the tool ledger so secrets are not duplicated in logs.
    """
    if not kwargs:
        return {}
    raw_blob = json.dumps(kwargs, default=str)
    if "artifact://" not in raw_blob:
        return dict(kwargs)
    store = load_artifact_store(run_dir)
    if not store:
        return dict(kwargs)
    return {k: _resolve_value(v, store) for k, v in kwargs.items()}


def collect_wave0_artifacts(run_dir: Path, *, max_items: int = 24, persist: bool = True) -> list[dict]:
    """Read archived Phase 3/4/5 runner outputs from tool_calls.jsonl and return deduped artifacts.

    Retains the most recent ``max_items`` unique artifacts so later waves are never starved
    by noisy Phase 3 responses.
    """
    ledger = Path(run_dir) / "tool_calls.jsonl"
    if not ledger.is_file():
        return []
    artifacts: list[dict] = []
    seen: set[str] = set()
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
            ref = item["artifact_ref"]
            if ref in seen:
                continue
            seen.add(ref)
            artifacts.append(item)
    if len(artifacts) > max_items:
        artifacts = artifacts[-max_items:]
    if persist and artifacts:
        persist_artifact_store(Path(run_dir), artifacts)
    return artifacts


def format_shared_artifacts_note(artifacts: list[dict], *, max_chars: int = 2200) -> str:
    """Format runner-verified artifacts into a compact prompt appendix with symbolic handles.

    Truncates strictly on line boundaries so symbolic ``artifact://...`` handles are never cut.
    """
    if not artifacts:
        return ""
    header = (
        "\n\n[RUNNER-VERIFIED UPSTREAM ARTIFACTS — pass the symbolic artifact_ref handle (or token) "
        "directly in tool arguments; the runner resolves full untruncated payloads]:"
    )
    lines = [header]
    total_len = len(header)
    for item in artifacts:
        kind = item.get("kind", "artifact")
        src = item.get("source_url") or "unknown"
        ref = item.get("evidence_ref") or ""
        handle = item.get("artifact_ref") or ""
        val = str(item.get("value") or "")
        body = val if (kind == "bearer_token" and len(val) <= 180) else str(item.get("excerpt") or val[:240])
        handle_tag = f" handle={handle}" if handle else ""
        line = f"- ({kind} from {src} ref={ref}{handle_tag}): {body}"
        if total_len + 1 + len(line) > max_chars and len(lines) > 1:
            break
        lines.append(line)
        total_len += 1 + len(line)
    return "\n".join(lines)
