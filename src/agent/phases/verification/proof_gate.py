"""Proof-Carrying Verification Gate (Differential PoC Replay & Anti-FP).

Prevents ungrounded or catch-all HTTP 200 / hardened-endpoint false positives
from being promoted to ``CONFIRMED`` during Phase 4 verification aggregation.

Design principles:
- Deterministic, zero LLM tokens, strictly grounded in recorded evidence.
- Supports differential PoC verification (benign control vs active PoC probe):
  if both responses are recorded and show no observable semantic delta (same
  status, near-identical body length, no injection/exfiltration marker), the
  claim is downgraded to ``INCONCLUSIVE``.
- Blocks semantic contradictions via ``finding_semantic_issue()`` and rejects
  ungrounded CVE claims when product/version evidence is absent.
"""
from __future__ import annotations

import json
import re
from typing import Any, Mapping

from src.agent.finding_policy import finding_semantic_issue
from src.agent.vuln_taxonomy import canonicalize

DIFFERENTIAL_REQUIRED_TYPES = frozenset({
    "sql_injection",
    "sqli",
    "cmd_injection",
    "command_injection",
    "code_injection",
    "path_traversal",
    "xss",
    "ssrf",
    "broken_access_control",
})

_EXPLOIT_PROOF_MARKERS = re.compile(
    r"(?i)(?:uid=\d+|gid=\d+|root:x:0:0:|syntax error.*sql|sqlite3|mysql_fetch|"
    r"pg_query|ora-\d{5}|-----begin\s+(?:rsa\s+|ec\s+|openssh\s+)?private\s+key|"
    r"-----begin\s+certificate|169\.254\.169\.254|meta-data/iam|"
    r"alert\([^)]+\)|/etc/passwd|flag\{|"
    r"(?:access_token|diagnostic_token|api[_-]?key|secret[_-]?key|password)[\"']?\s*[:=]\s*[\"']?(?!(?:null|none|true|false|string|boolean|required|optional|bearer|\{))[^\s\"'<>,;{}\[\]]{6,})"
)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_DENIAL_ONLY_RE = re.compile(
    r"(?i)\b(?:401\s+unauthorized|403\s+forbidden|404\s+not\s+found|"
    r"access\s+denied|permission\s+denied|authentication\s+required|"
    r"invalid\s+credentials|login\s+failed|not\s+authorized)\b"
)


def _extract_response_signature(resp: Mapping | str | None) -> dict[str, Any]:
    if isinstance(resp, str):
        stripped = resp.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, Mapping):
                    resp = parsed
            except ValueError:
                pass
    if isinstance(resp, Mapping):
        body = str(resp.get("body") or resp.get("stdout") or resp.get("text") or "")
        status = resp.get("status_code") if resp.get("status_code") is not None else resp.get("status")
        if isinstance(status, bool):
            status_int = None
        else:
            try:
                parsed_status = int(status) if status is not None else None
                status_int = parsed_status if (parsed_status is not None and 100 <= parsed_status <= 599) else None
            except (TypeError, ValueError):
                status_int = None
        if status_int is None and body:
            m = re.search(r"\bHTTP/\d(?:\.\d)?\s+(\d{3})\b", body[:200], re.IGNORECASE)
            if m:
                parsed_hdr = int(m.group(1))
                status_int = parsed_hdr if 100 <= parsed_hdr <= 599 else None
        return {
            "status_code": status_int,
            "length": len(body),
            "body": body,
            "has_marker": bool(_EXPLOIT_PROOF_MARKERS.search(body)),
        }
    text = str(resp or "")
    status_match = re.search(r"\bHTTP/\d(?:\.\d)?\s+(\d{3})\b|\bstatus(?:_code)?[\"']?\s*[:=]\s*(\d{3})\b", text, re.IGNORECASE)
    raw_txt_status = int(status_match.group(1) or status_match.group(2)) if status_match else None
    status_int = raw_txt_status if (raw_txt_status is not None and 100 <= raw_txt_status <= 599) else None
    return {
        "status_code": status_int,
        "length": len(text),
        "body": text,
        "has_marker": bool(_EXPLOIT_PROOF_MARKERS.search(text)),
    }


def check_differential_poc(
    control_response: Mapping | str | None,
    poc_response: Mapping | str | None,
) -> dict[str, Any]:
    """Compare a benign control probe against an active PoC probe.

    Returns ``{"distinguishable": bool, "reason": str, "delta": dict}``.
    """
    ctrl = _extract_response_signature(control_response)
    poc = _extract_response_signature(poc_response)

    both_statuses_known = ctrl["status_code"] is not None and poc["status_code"] is not None
    status_diff = both_statuses_known and ctrl["status_code"] != poc["status_code"]
    same_body = ctrl["body"].strip() == poc["body"].strip()
    len_delta = abs(poc["length"] - ctrl["length"])
    max_len = max(1, ctrl["length"], poc["length"])
    rel_delta = len_delta / max_len
    new_marker = poc["has_marker"] and not ctrl["has_marker"]

    delta = {
        "control_status": ctrl["status_code"],
        "poc_status": poc["status_code"],
        "length_delta": len_delta,
        "relative_delta": round(rel_delta, 3),
        "new_exploit_marker": new_marker,
    }

    if not both_statuses_known:
        return {
            "distinguishable": False,
            "reason": "missing_http_status_in_differential_pair",
            "delta": delta,
        }
    poc_is_2xx = 200 <= poc["status_code"] < 300
    if new_marker and poc_is_2xx:
        return {"distinguishable": True, "reason": "exploit_marker_absent_in_control", "delta": delta}
    if status_diff and poc_is_2xx and (ctrl["status_code"] >= 400 or ctrl["status_code"] in {301, 302, 303, 307, 308}):
        return {"distinguishable": True, "reason": "status_code_transition", "delta": delta}
    if not same_body and len_delta >= 48 and rel_delta >= 0.15 and poc_is_2xx:
        return {"distinguishable": True, "reason": "significant_response_body_delta", "delta": delta}
    return {
        "distinguishable": False,
        "reason": "poc_indistinguishable_from_benign_control",
        "delta": delta,
    }


def _has_product_version(text: str) -> bool:
    """Return True if text contains a software version (ignoring IPv4 addresses and HTTP/x.y)."""
    cleaned = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", " ", text)
    cleaned = re.sub(r"\bHTTP/\d(?:\.\d)?\b", " ", cleaned, flags=re.IGNORECASE)
    return bool(re.search(r"(?<![.\d])\d+\.\d+(?:\.\d+)?(?![.\d])", cleaned))


def _http_origin_from_args(args: Mapping[str, Any]) -> tuple[str, int] | None:
    """Extract normalized (host, port) from HTTP tool call arguments."""
    from urllib.parse import urlsplit

    raw_url = str(args.get("url") or "").strip()
    if not raw_url:
        host = str(args.get("host") or args.get("target") or "").strip().lower()
        if not host:
            return None
        try:
            port = int(args.get("port") or 80)
        except (TypeError, ValueError):
            port = 80
        return host, port
    try:
        parts = urlsplit(raw_url)
        host = (parts.hostname or "").strip().lower()
        if not host:
            return None
        port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    except ValueError:
        return None
    return host, port


def _http_origin_and_path_from_args(args: Mapping[str, Any]) -> tuple[tuple[str, int] | None, str | None]:
    """Extract normalized ((host, port), norm_path) from HTTP tool call arguments."""
    import posixpath
    from urllib.parse import unquote, urlsplit

    if not isinstance(args, Mapping):
        return None, None
    raw_url = str(args.get("url") or "").strip()
    if not raw_url:
        host = str(args.get("host") or args.get("target") or "").strip().lower()
        if not host:
            return None, None
        try:
            port = int(args.get("port") or 80)
        except (TypeError, ValueError):
            port = 80
        return (host, port), None
    try:
        parts = urlsplit(raw_url)
        host = (parts.hostname or "").strip().lower()
        if not host:
            return None, None
        port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    except ValueError:
        return None, None
    raw_path = unquote(parts.path or "/").replace("/..;", "/..").replace("//", "/")
    norm_path = posixpath.normpath(raw_path) or "/"
    return (host, port), norm_path


def _extract_differential_pair_from_records(
    tool_records: list[Mapping[str, Any]] | None,
) -> tuple[Any, Any] | tuple[None, None]:
    """Extract a comparable (baseline, poc) HTTP response pair on the SAME host:port and endpoint path.

    Requires identical non-None (host, port) and normalized path so unrelated endpoints
    (e.g. /admin 403 vs /health 200) never fabricate a differential transition, and anchors
    on a 2xx probe so PoC-before-control execution order does not falsely reject valid proofs.
    """
    if not tool_records:
        return None, None
    http_entries: list[tuple[Mapping[str, Any], tuple[str, int] | None, str | None, Any, dict[str, Any]]] = []
    for rec in tool_records:
        if str(rec.get("tool") or "") in {"http_get", "http_request", "mtls_request"}:
            out = rec.get("output") if rec.get("output") is not None else rec.get("result")
            if out is not None:
                args = rec.get("args") or {}
                origin, norm_path = _http_origin_and_path_from_args(args)
                http_entries.append((args, origin, norm_path, out, _extract_response_signature(out)))
    if len(http_entries) < 2:
        return None, None

    # Prefer the latest 2xx HTTP probe as PoC anchor; fall back to the last probe.
    anchor_idx = len(http_entries) - 1
    for i in range(len(http_entries) - 1, -1, -1):
        sc = http_entries[i][4]["status_code"]
        if sc is not None and 200 <= sc < 300:
            anchor_idx = i
            break

    poc_args, poc_origin, poc_path, poc_out, poc_sig = http_entries[anchor_idx]
    if poc_origin is None:
        return None, None

    def _paths_comparable(p1: str | None, p2: str | None) -> bool:
        if p1 is None or p2 is None or p1 == p2:
            return True
        s1 = [seg for seg in p1.split("/") if seg]
        s2 = [seg for seg in p2.split("/") if seg]
        # Allow IDOR/REST sibling pairing sharing the same non-root namespace (e.g. /api/...)
        return bool(s1 and s2 and s1[0] == s2[0])

    exact_path_comp = [
        (a, o, sig)
        for idx, (a, origin, npath, o, sig) in enumerate(http_entries)
        if idx != anchor_idx and a != poc_args and origin == poc_origin and (poc_path is None or npath is None or npath == poc_path)
    ]
    comparable = exact_path_comp or [
        (a, o, sig)
        for idx, (a, origin, npath, o, sig) in enumerate(http_entries)
        if idx != anchor_idx and a != poc_args and origin == poc_origin and _paths_comparable(npath, poc_path)
    ]
    if not comparable:
        return None, None
    # Prefer a benign (non-marker) control if available
    non_marker = [(a, o) for a, o, sig in comparable if not sig["has_marker"]]
    if non_marker:
        return non_marker[0][1], poc_out
    # Both contain hard exploit proof markers -> repeated PoC, not a control pair
    if poc_sig["has_marker"]:
        return None, None
    return comparable[0][1], poc_out


def evaluate_proof_gate(
    finding: Mapping[str, Any],
    test_record: Mapping[str, Any],
    *,
    tool_records: list[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Evaluate whether a Phase 4 ``CONFIRMED`` verdict passes the Proof-Carrying gate.

    Returns a structured verdict dict:
    ``{"passed": bool, "verdict": "CONFIRMED" | "INCONCLUSIVE", "reason": str, "differential": dict | None}``.
    """
    status = str(test_record.get("status") or "").strip().upper()
    verified = bool(test_record.get("verified"))
    if not verified and status != "CONFIRMED":
        return {"passed": True, "verdict": status or "INCONCLUSIVE", "reason": "not_claiming_confirmed", "differential": None}
    import os
    if os.environ.get("LANCE_DISABLE_PROOF_GATE") == "1":
        return {"passed": True, "verdict": "CONFIRMED", "reason": "ablation_proof_gate_disabled", "differential": None}

    # 1. Require at least one concrete evidence reference or structured proof
    evidence_refs = test_record.get("evidence_refs") or []
    proof_text = str(test_record.get("proof") or test_record.get("evidence") or test_record.get("output") or "").strip()
    if not evidence_refs and len(proof_text) < 12:
        return {
            "passed": False,
            "verdict": "INCONCLUSIVE",
            "reason": "missing_evidence_ref_and_proof",
            "differential": None,
        }

    # 2. Semantic contradiction guard via finding_policy
    merged_finding = dict(finding)
    if proof_text and not merged_finding.get("evidence"):
        merged_finding["evidence"] = proof_text
    semantic_err = finding_semantic_issue(merged_finding)
    if semantic_err:
        return {
            "passed": False,
            "verdict": "INCONCLUSIVE",
            "reason": f"semantic_contradiction:{semantic_err}",
            "differential": None,
        }

    # 3. Differential PoC replay check (explicit control/poc OR >=2 recorded HTTP probes)
    vtype = canonicalize(str(finding.get("type") or "").casefold())
    ctrl_resp = test_record.get("control_response") or test_record.get("baseline_response")
    poc_resp = test_record.get("poc_response")
    if (ctrl_resp is None or poc_resp is None) and tool_records:
        ctrl_resp, poc_resp = _extract_differential_pair_from_records(tool_records)
    diff_result = None
    diff_status = "not_required"
    if vtype in DIFFERENTIAL_REQUIRED_TYPES:
        if ctrl_resp is not None and poc_resp is not None:
            diff_result = check_differential_poc(ctrl_resp, poc_resp)
            if not diff_result["distinguishable"]:
                return {
                    "passed": False,
                    "verdict": "INCONCLUSIVE",
                    "reason": diff_result["reason"],
                    "differential": diff_result,
                    "differential_status": "paired_indistinguishable",
                }
            diff_status = "paired_verified"
        else:
            diff_status = "abstained_no_comparable_pair"

    # 4. Catch denial-only proof text for access-control / data-exposure claims
    if vtype in {"no_auth", "broken_access_control", "data_exposure", "default_credentials"}:
        if proof_text and _DENIAL_ONLY_RE.search(proof_text) and not _EXPLOIT_PROOF_MARKERS.search(proof_text):
            if not re.search(r"(?i)\b(?:200\s+ok|logged\s+in|authenticated|session\s+created|dumped|retrieved)\b", proof_text):
                return {
                    "passed": False,
                    "verdict": "INCONCLUSIVE",
                    "reason": "denial_only_response_cannot_confirm_access_flaw",
                    "differential": diff_result,
                }

    # 5. CVE grounding guard: a CVE claim without observed product/version or exploit marker is rejected.
    #    Under anti-memorization version spoofing (AM-1), a banner/version-only CVE without an active
    #    exploit proof marker or typed active proof_class (e.g. ACTIVE_SCANNER_MATCH / DIRECT_EXTRACTED_IMPACT)
    #    must be rejected to prevent banner-trap false positives while never rejecting real active proofs.
    from src.agent.proof_types import ProofClass, is_active_proof_class

    raw_proof_class = test_record.get("proof_class")
    typed_active_proof = is_active_proof_class(raw_proof_class)
    typed_version_only = str(raw_proof_class or "").strip().lower() == ProofClass.VERSION_IDENTITY.value

    claim_blob = " ".join(
        str(finding.get(k) or "") for k in ("cve", "details", "evidence", "title")
    )
    if _CVE_RE.search(claim_blob):
        version_spoofed = bool(finding.get("version_spoofed") or test_record.get("version_spoofed"))
        has_version = bool(str(finding.get("version") or "").strip()) or _has_product_version(
            str(finding.get("details") or "") + " " + proof_text
        )
        has_active_marker = typed_active_proof or bool(_EXPLOIT_PROOF_MARKERS.search(proof_text))
        if not has_version and not has_active_marker:
            return {
                "passed": False,
                "verdict": "INCONCLUSIVE",
                "reason": "ungrounded_cve_missing_version_and_active_proof",
                "differential": diff_result,
            }
        if version_spoofed and (typed_version_only or not has_active_marker):
            return {
                "passed": False,
                "verdict": "INCONCLUSIVE",
                "reason": "banner_only_cve_rejected_under_spoofing",
                "differential": diff_result,
            }

    # 5b. Semantic proof-to-claim compatibility guard (O2):
    #     An MQTT topic ACL/listen probe cannot confirm a specific CVE exploit claim
    #     (e.g. memory leak, DoS, RCE), and an evidence line that explicitly disclaims
    #     write capability cannot confirm an explicit write vulnerability claim.
    tool_used_norm = str(test_record.get("tool_used") or "").strip().lower()
    has_cve_claim = vtype == "known_cve" or bool(_CVE_RE.search(claim_blob)) or bool(finding.get("cve_ids")) or bool(test_record.get("cve_ids"))
    if has_cve_claim and tool_used_norm in {"mqtt_acl_probe", "mqtt_listen"}:
        return {
            "passed": False,
            "verdict": "INCONCLUSIVE",
            "reason": "proof_claim_mismatch:authz_or_config_probe_cannot_confirm_cve",
            "differential": diff_result,
        }
    write_claim_blob = " ".join(
        str(finding.get(k) or "") for k in ("type", "title", "id", "description", "details")
    )
    claims_write_capability = bool(
        "write" in vtype
        or re.search(
            r"(?i)\b(?:unauthorized[_\s-]*write|unauthenticated[_\s-]*write|modbus[_\s-]*write|register[_\s-]*write|coil[_\s-]*write|write\s+protection|allow(?:s|ing)?\s+(?:arbitrary\s+)?writes?)\b",
            write_claim_blob,
        )
    )
    if claims_write_capability and proof_text and re.search(
        r"(?i)\bnot\s+(?:register\s+)?(?:read/)?write\b|\bidentification\s+only\b|\bread[- ]only\b",
        proof_text,
    ):
        return {
            "passed": False,
            "verdict": "INCONCLUSIVE",
            "reason": "proof_claim_mismatch:read_or_id_cannot_confirm_write",
            "differential": diff_result,
        }

    # 6. Fail-closed for differential-required types when neither a comparable pair
    #    NOR a concrete exploit/secret proof marker / direct or active-scanner proof exists.
    _diff_exempt_proof = str(raw_proof_class or "").strip().lower() in {
        ProofClass.ACTIVE_SCANNER_MATCH.value,
        ProofClass.DIRECT_EXTRACTED_IMPACT.value,
    }
    if diff_status == "abstained_no_comparable_pair" and not _diff_exempt_proof:
        combined_evidence = [proof_text]
        for rec in (tool_records or []):
            out = rec.get("output") if rec.get("output") is not None else rec.get("result")
            if out is not None:
                combined_evidence.append(str(out))
        if not any(_EXPLOIT_PROOF_MARKERS.search(txt) for txt in combined_evidence if txt):
            return {
                "passed": False,
                "verdict": "INCONCLUSIVE",
                "reason": "no_differential_pair_or_exploit_marker",
                "differential": None,
                "differential_status": "rejected_unpaired_no_marker",
            }

    return {
        "passed": True,
        "verdict": "CONFIRMED",
        "reason": "proof_gate_passed",
        "differential": diff_result,
        "differential_status": diff_status,
    }
