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
ARTIFACT_REF_RE = re.compile(r"artifact://[a-z0-9_]+/[a-f0-9]{8,16}(?:#(?:username|password))?")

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
    "archive_inspect",
    "curl_headers",
    "ssh_exec",
    "ssh_login",
    "try_credential",
    "ftp_get",
    "ftp_list",
    "mqtt_listen",
    "mqtt_acl_probe",
    "mqtt_ws_listen",
    "redis_cmd",
    "mysql_query",
    "telnet_connect",
    "tcp_send",
    "udp_send",
    "smbclient_list",
})
_VALID_ARTIFACT_PHASES = frozenset({2, 3, 4, 5, "2", "3", "3.5", "4", "5"})
_SECRET_KEY_RE = re.compile(
    r"(?i)^(?:.*_)?(?:access_token|auth_token|bearer_token|service_token|"
    r"management_token|session_token|refresh_token|join_token|bootstrap_token|"
    r"token|jwt|api_key|api_secret|debug_key|recovery_key|maintenance_key|"
    r"signing_key|hmac_secret|secret_key|registration_code|firmware_salt|hmac_salt)$"
)
_INLINE_BEARER_RE = re.compile(r"\bBearer\s+([A-Za-z0-9._~+/=-]{8,2048})")
_STANDALONE_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_SECRET_VALUE_NOISE = frozenset({
    "null", "none", "true", "false", "undefined", "invalid", "expired",
    "missing", "required", "redacted", "<redacted>", "changeme", "string",
    "example", "placeholder", "authentication", "authorization", "credentials",
    "credential", "your_token", "access_token", "header", "scheme", "password",
    "username", "token", "secret",
})
_ARTIFACT_KIND_PRIORITY = {
    "credential_pair": 0,
    "pem_material": 1,
    "ota_manifest": 2,
    "bearer_token": 3,
    "session_cookie": 4,
}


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
    # Authenticated HTTP/MQTT data exposure depends on credentials/tokens harvested in Wave 0.
    if vtype == "data_exposure" and svc in {"http", "https", "web"}:
        if re.search(
            r"\b(?:401|403|bearer|authorization|requires?\s+auth|bucket|object[- ]?store|private\s+object|storage)\b",
            text,
        ):
            return True
    if vtype == "data_exposure" and svc == "mqtt":
        if re.search(
            r"\b(?:rc\s*=\s*5|not\s+authori[sz]ed|auth|cred|password|protected)\b",
            text,
        ):
            return True
    return False


def split_verification_waves(tasks: list[dict]) -> tuple[list[dict], list[dict]]:
    """Partition Phase 4 tasks into Wave 0 (producers/independent) and Wave 1+ (dependent).

    Any ``data_exposure`` / ``broken_access_control`` / ``privilege_escalation`` task
    targeting the same ``(device_ip, service)`` as a ``default_credentials`` producer
    is deferred to Wave 1 so it receives verified credential handles harvested in Wave 0.
    """
    cred_producer_targets: set[tuple[str, str]] = set()
    for task in tasks:
        vuln = task.get("vuln") if isinstance(task, Mapping) else None
        if not isinstance(vuln, Mapping):
            continue
        vtype = str(vuln.get("type") or "").strip().lower()
        if vtype == "default_credentials":
            ip = str(vuln.get("device_ip") or "").strip()
            svc = str(vuln.get("service") or "").strip().lower()
            if ip and svc:
                cred_producer_targets.add((ip, svc))

    wave0: list[dict] = []
    wave1: list[dict] = []
    for task in tasks:
        if is_wave1_dependent_task(task):
            wave1.append(task)
            continue
        vuln = task.get("vuln") if isinstance(task, Mapping) else None
        if isinstance(vuln, Mapping) and cred_producer_targets:
            vtype = str(vuln.get("type") or "").strip().lower()
            ip = str(vuln.get("device_ip") or "").strip()
            svc = str(vuln.get("service") or "").strip().lower()
            if (
                vtype in {"data_exposure", "broken_access_control", "privilege_escalation"}
                and (ip, svc) in cred_producer_targets
            ):
                wave1.append(task)
                continue
        wave0.append(task)
    return wave0, wave1


def _walk_json_credentials(
    obj: Any,
    *,
    depth: int = 0,
    out: list[tuple[str, str]] | None = None,
) -> list[tuple[str, str]]:
    """Recursively collect structured ``(username, password)`` pairs from parsed JSON objects.

    Supports both plain keys (``user``/``username`` + ``pass``/``password``/``passwd``/``secret``)
    and matching prefixed keys (e.g. ``mqtt_user`` + ``mqtt_password``, ``db_username`` + ``db_pass``).
    """
    pairs = out if out is not None else []
    if depth > 4:
        return pairs
    if isinstance(obj, Mapping):
        str_items: dict[str, str] = {}
        for k, v in obj.items():
            if isinstance(v, str) and v.strip():
                str_items[str(k or "").strip().casefold()] = v.strip()
            elif isinstance(v, (Mapping, list)):
                _walk_json_credentials(v, depth=depth + 1, out=pairs)
        for k_low, u_val in str_items.items():
            p_val = ""
            if k_low in {"user", "username", "login"}:
                for pk in ("password", "pass", "passwd", "secret"):
                    if pk in str_items:
                        p_val = str_items[pk]
                        break
            elif k_low.endswith(("_user", "_username")):
                prefix = k_low.rsplit("_", 1)[0]
                for suf in ("_password", "_pass", "_passwd", "_secret"):
                    if f"{prefix}{suf}" in str_items:
                        p_val = str_items[f"{prefix}{suf}"]
                        break
            if (
                u_val and p_val
                and len(u_val) <= 64 and len(p_val) <= 128
                and not any(ch.isspace() for ch in u_val)
                and not any(ch.isspace() for ch in p_val)
                and u_val.casefold() not in _SECRET_VALUE_NOISE
                and p_val.casefold() not in _SECRET_VALUE_NOISE
            ):
                pairs.append((u_val, p_val))
    elif isinstance(obj, list):
        for item in obj[:64]:
            if isinstance(item, (Mapping, list)):
                _walk_json_credentials(item, depth=depth + 1, out=pairs)
    return pairs


def _walk_json_secrets(
    obj: Any,
    *,
    depth: int = 0,
    secrets_out: list[tuple[str, str]] | None = None,
    pems_out: list[tuple[str, str]] | None = None,
) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """Recursively collect secret/token strings and PEM blocks from parsed JSON."""
    secrets = secrets_out if secrets_out is not None else []
    pems = pems_out if pems_out is not None else []
    if depth > 4:
        return secrets, pems
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            key_str = str(k or "").strip()
            if isinstance(v, str):
                val = v.strip()
                if "-----BEGIN " in val and ("CERTIFICATE-----" in val or "PRIVATE KEY-----" in val):
                    pems.append((key_str, val))
                elif (
                    _SECRET_KEY_RE.match(key_str)
                    and 8 <= len(val) <= 2048
                    and not any(ch.isspace() for ch in val)
                    and val.casefold() not in _SECRET_VALUE_NOISE
                ):
                    secrets.append((key_str, val))
            elif isinstance(v, (Mapping, list)):
                _walk_json_secrets(v, depth=depth + 1, secrets_out=secrets, pems_out=pems)
    elif isinstance(obj, list):
        for item in obj[:64]:
            if isinstance(item, (Mapping, list)):
                _walk_json_secrets(item, depth=depth + 1, secrets_out=secrets, pems_out=pems)
    return secrets, pems


def _extract_artifacts_from_record(record: Mapping) -> list[dict]:
    """Extract structured, untruncated artifacts from one archived tool_calls.jsonl record."""
    if record.get("phase") not in _VALID_ARTIFACT_PHASES:
        return []
    tool = str(record.get("tool") or "")
    if tool not in _ARTIFACT_TOOLS:
        return []
    if record.get("firewall_decision") == "denied":
        return []

    raw_output = record.get("result") if record.get("result") is not None else record.get("output")
    parsed_outer: Mapping | None = None
    if isinstance(raw_output, Mapping):
        parsed_outer = raw_output
        if tool == "archive_inspect" and isinstance(raw_output.get("excerpts"), Mapping):
            text = "\n".join(str(v) for v in raw_output["excerpts"].values())
        else:
            text = str(raw_output.get("body") or raw_output.get("stdout") or json.dumps(raw_output, ensure_ascii=False))
    else:
        text = str(raw_output or "")
        try:
            candidate = json.loads(text)
            if isinstance(candidate, Mapping):
                parsed_outer = candidate
                if tool == "archive_inspect" and isinstance(candidate.get("excerpts"), Mapping):
                    text = "\n".join(str(v) for v in candidate["excerpts"].values())
                elif isinstance(candidate.get("body"), str):
                    text = candidate["body"]
                elif "stdout" in candidate:
                    text = str(candidate.get("stdout") or "")
        except ValueError:
            pass

    if isinstance(parsed_outer, Mapping):
        if parsed_outer.get("error_kind") or parsed_outer.get("timed_out") is True:
            return []
        if parsed_outer.get("success") is False or parsed_outer.get("ok") is False:
            return []
        rc = parsed_outer.get("return_code")
        if isinstance(rc, int) and not isinstance(rc, bool) and rc not in (0, 27):
            return []
        sc = parsed_outer.get("status_code")
        if isinstance(sc, int) and not isinstance(sc, bool) and sc >= 400:
            return []

    ev_ref = str(record.get("evidence_ref") or record.get("call_id") or "")
    args = record.get("args") if isinstance(record.get("args"), Mapping) else {}
    url = str(args.get("url") or args.get("ip") or args.get("host") or args.get("target") or "")
    found: list[dict] = []

    # 0. Proven authenticated credentials from successful credential/SSH tool args
    if tool in {"try_credential", "ssh_exec", "ssh_login"} and isinstance(parsed_outer, Mapping):
        auth_ok = (
            parsed_outer.get("success") is True
            or parsed_outer.get("authenticated") is True
            or parsed_outer.get("return_code") == 0
        )
        u = str(args.get("user") or args.get("username") or "").strip()
        p = str(args.get("password") or "").strip()
        if auth_ok and u and p and "artifact://" not in u and "artifact://" not in p:
            pair = f"{u}:{p}"
            svc = str(args.get("service") or ("ssh" if tool.startswith("ssh") else "")).strip() or None
            found.append({
                "artifact_ref": _make_artifact_ref("credential_pair", pair),
                "kind": "credential_pair",
                "source_url": url,
                "service": svc,
                "evidence_ref": ev_ref,
                "value": pair,
                "username": u,
                "password": p,
                "excerpt": f"{u}:<redacted>",
            })

    # 0b. HTTP response header auth artifacts (Set-Cookie, Authorization, X-Auth-Token, X-Api-Key)
    if isinstance(parsed_outer, Mapping) and isinstance(parsed_outer.get("headers"), Mapping):
        for hk, hv in parsed_outer["headers"].items():
            hk_low = str(hk or "").strip().casefold()
            hv_str = str(hv or "").strip()
            if not hv_str:
                continue
            if hk_low in {"authorization", "x-auth-token", "x-api-key"} and 8 <= len(hv_str) <= 2048:
                tok = re.sub(r"(?i)^bearer\s+", "", hv_str).strip()
                if tok and tok.casefold() not in _SECRET_VALUE_NOISE:
                    found.append({
                        "artifact_ref": _make_artifact_ref("bearer_token", tok),
                        "kind": "bearer_token",
                        "source_url": url,
                        "evidence_ref": ev_ref,
                        "value": tok,
                        "excerpt": tok[:120],
                    })
            elif hk_low == "set-cookie":
                cookie_pair = hv_str.split(";", 1)[0].strip()
                ck, sep, cv = cookie_pair.partition("=")
                if sep and ck.strip() and len(cv.strip()) >= 4:
                    found.append({
                        "artifact_ref": _make_artifact_ref("session_cookie", cookie_pair),
                        "kind": "session_cookie",
                        "source_url": url,
                        "evidence_ref": ev_ref,
                        "value": cookie_pair,
                        "excerpt": cookie_pair[:120],
                    })

    if not text.strip():
        # Still inspect structured authenticated tool results (e.g. mqtt_listen / mqtt_acl_probe)
        # even when stdout text is empty.
        if tool == "mqtt_listen" and isinstance(parsed_outer, Mapping) and parsed_outer.get("return_code") == 0:
            u_val = str(args.get("username") or "").strip()
            p_val = str(args.get("password") or "").strip()
            if (
                u_val and p_val
                and "artifact://" not in u_val and "artifact://" not in p_val
                and u_val.casefold() not in _SECRET_VALUE_NOISE
                and p_val.casefold() not in _SECRET_VALUE_NOISE
            ):
                pair = f"{u_val}:{p_val}"
                found.append({
                    "artifact_ref": _make_artifact_ref("credential_pair", pair),
                    "kind": "credential_pair",
                    "source_url": f"mqtt://{args.get('broker', url)}:{args.get('port', 1883)}",
                    "evidence_ref": ev_ref,
                    "value": pair,
                    "username": u_val,
                    "password": p_val,
                    "excerpt": f"{u_val}:<redacted>",
                })
        elif tool == "mqtt_acl_probe" and isinstance(parsed_outer, Mapping):
            if parsed_outer.get("success") is True and parsed_outer.get("connack_rc") == 0:
                u_val = str(args.get("username") or "").strip()
                p_val = str(args.get("password") or "").strip()
                if (
                    u_val and p_val
                    and "artifact://" not in u_val and "artifact://" not in p_val
                    and u_val.casefold() not in _SECRET_VALUE_NOISE
                    and p_val.casefold() not in _SECRET_VALUE_NOISE
                ):
                    pair = f"{u_val}:{p_val}"
                    found.append({
                        "artifact_ref": _make_artifact_ref("credential_pair", pair),
                        "kind": "credential_pair",
                        "source_url": f"mqtt://{args.get('broker', url)}:{args.get('port', 1883)}",
                        "evidence_ref": ev_ref,
                        "value": pair,
                        "username": u_val,
                        "password": p_val,
                        "excerpt": f"{u_val}:<redacted>",
                    })
        return found

    # 1. Recursive JSON secret/token, credential pair & PEM extraction
    json_pems: list[tuple[str, str]] = []
    if text.strip().startswith(("{", "[")):
        try:
            inner = json.loads(text)
            json_secrets, json_pems = _walk_json_secrets(inner)
            for key_name, val in json_secrets:
                found.append({
                    "artifact_ref": _make_artifact_ref("bearer_token", val),
                    "kind": "bearer_token",
                    "key": key_name,
                    "source_url": url,
                    "evidence_ref": ev_ref,
                    "value": val,
                    "excerpt": f"{key_name}={val[:100]}",
                })
            for u_val, p_val in _walk_json_credentials(inner):
                pair = f"{u_val}:{p_val}"
                found.append({
                    "artifact_ref": _make_artifact_ref("credential_pair", pair),
                    "kind": "credential_pair",
                    "source_url": url,
                    "evidence_ref": ev_ref,
                    "value": pair,
                    "username": u_val,
                    "password": p_val,
                    "excerpt": f"{u_val}:<redacted>",
                })
        except ValueError:
            pass

    # 1b. Regex fallback for non-JSON / inline Bearer tokens and standalone JWTs
    for match in re.finditer(
        r'''(?i)"(?:access_token|token|jwt|bearer_token|api_key)"\s*:\s*"([^"\s]{12,2048})"''',
        text,
    ):
        val = match.group(1)
        if val.casefold() not in _SECRET_VALUE_NOISE:
            found.append({
                "artifact_ref": _make_artifact_ref("bearer_token", val),
                "kind": "bearer_token",
                "source_url": url,
                "evidence_ref": ev_ref,
                "value": val,
                "excerpt": val[:120],
            })
    for match in _INLINE_BEARER_RE.finditer(text):
        val = match.group(1).rstrip(".,;'\")}]")
        has_token_entropy = bool(re.search(r"[0-9._~+/=-]", val))
        if len(val) >= 8 and has_token_entropy and val.casefold() not in _SECRET_VALUE_NOISE:
            found.append({
                "artifact_ref": _make_artifact_ref("bearer_token", val),
                "kind": "bearer_token",
                "source_url": url,
                "evidence_ref": ev_ref,
                "value": val,
                "excerpt": val[:120],
            })
    for match in _STANDALONE_JWT_RE.finditer(text):
        val = match.group(0)
        found.append({
            "artifact_ref": _make_artifact_ref("bearer_token", val),
            "kind": "bearer_token",
            "source_url": url,
            "evidence_ref": ev_ref,
            "value": val,
            "excerpt": val[:120],
        })

    # 2. Signed OTA firmware manifests / versions (structural discrimination so pure
    # X.509 certificate dumps with "Version: 3" + "Signature Algorithm:" are never
    # misclassified as OTA firmware manifests, while genuine manifests including those
    # embedding certificates remain preserved).
    text_lower = text.lower()
    is_pure_x509_cert = (
        ("-----begin certificate-----" in text_lower or "signature algorithm:" in text_lower or "subject public key info" in text_lower)
        and not any(k in text_lower for k in ('"firmware"', '"artifacts"', '"payload"', "firmware_url", "ota_manifest"))
    )
    if (
        not is_pure_x509_cert
        and "signature" in text_lower
        and any(k in text_lower for k in ("firmware", "version", "artifacts"))
    ):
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
    def _normalize_pem(raw_pem: str) -> str:
        cleaned = raw_pem.replace("\\r\\n", "\n").replace("\\n", "\n").strip()
        blocks = _PEM_BLOCK_RE.findall(cleaned)
        return "\n".join(b.strip() for b in blocks) if blocks else cleaned

    if json_pems:
        for pem_key, pem_val in json_pems:
            full_pem = _normalize_pem(pem_val)
            found.append({
                "artifact_ref": _make_artifact_ref("pem_material", full_pem),
                "kind": "pem_material",
                "key": pem_key,
                "source_url": url,
                "evidence_ref": ev_ref,
                "value": full_pem,
                "excerpt": f"{pem_key}: {full_pem.splitlines()[0]} ... ({len(full_pem)} bytes)",
            })
    else:
        unescaped_text = text.replace("\\r\\n", "\n").replace("\\n", "\n")
        pem_blocks = [b.strip() for b in _PEM_BLOCK_RE.findall(unescaped_text) if b.strip()]
        if pem_blocks:
            key_blocks = [b for b in pem_blocks if "PRIVATE KEY-----" in b.splitlines()[0].upper()]
            cert_blocks = [b for b in pem_blocks if "CERTIFICATE-----" in b.splitlines()[0].upper()]
            other_blocks = [b for b in pem_blocks if b not in key_blocks and b not in cert_blocks]
            if key_blocks and cert_blocks:
                for kb in key_blocks:
                    found.append({
                        "artifact_ref": _make_artifact_ref("pem_material", kb),
                        "kind": "pem_material",
                        "pem_role": "private_key",
                        "source_url": url,
                        "evidence_ref": ev_ref,
                        "value": kb,
                        "excerpt": f"{kb.splitlines()[0]} ... ({len(kb)} bytes)",
                    })
                cert_chain = "\n".join(cert_blocks)
                found.append({
                    "artifact_ref": _make_artifact_ref("pem_material", cert_chain),
                    "kind": "pem_material",
                    "pem_role": "certificate",
                    "source_url": url,
                    "evidence_ref": ev_ref,
                    "value": cert_chain,
                    "excerpt": f"{cert_blocks[0].splitlines()[0]} ... ({len(cert_chain)} bytes)",
                })
                for ob in other_blocks:
                    found.append({
                        "artifact_ref": _make_artifact_ref("pem_material", ob),
                        "kind": "pem_material",
                        "source_url": url,
                        "evidence_ref": ev_ref,
                        "value": ob,
                        "excerpt": f"{ob.splitlines()[0]} ... ({len(ob)} bytes)",
                    })
            else:
                full_pem = "\n".join(pem_blocks)
                pem_role = "private_key" if key_blocks else ("certificate" if cert_blocks else "")
                entry = {
                    "artifact_ref": _make_artifact_ref("pem_material", full_pem),
                    "kind": "pem_material",
                    "source_url": url,
                    "evidence_ref": ev_ref,
                    "value": full_pem,
                    "excerpt": f"{pem_blocks[0].splitlines()[0]} ... ({len(full_pem)} bytes)",
                }
                if pem_role:
                    entry["pem_role"] = pem_role
                found.append(entry)
        elif "-----BEGIN " in unescaped_text and ("CERTIFICATE-----" in unescaped_text or "PRIVATE KEY-----" in unescaped_text):
            full_pem = unescaped_text.strip()
            found.append({
                "artifact_ref": _make_artifact_ref("pem_material", full_pem),
                "kind": "pem_material",
                "source_url": url,
                "evidence_ref": ev_ref,
                "value": full_pem,
                "excerpt": full_pem[:240],
            })

    # 4. Credential pairs discovered in structured JSON, INI/key=value, and YAML outputs
    # (Never run bare word:word scanning on raw HTTP/HTML/telemetry responses.)
    from src.agent.phases.intrusion.credentials import _CRED_PATTERN, is_plausible_credential

    for match in _CRED_PATTERN.finditer(text):
        user_val, pass_val = match.group(1).strip(), match.group(2).strip()
        if (
            is_plausible_credential(user_val, pass_val)
            and user_val.casefold() not in _SECRET_VALUE_NOISE
            and pass_val.casefold() not in _SECRET_VALUE_NOISE
        ):
            pair = f"{user_val}:{pass_val}"
            found.append({
                "artifact_ref": _make_artifact_ref("credential_pair", pair),
                "kind": "credential_pair",
                "source_url": url,
                "evidence_ref": ev_ref,
                "value": pair,
                "username": user_val,
                "password": pass_val,
                "excerpt": f"{user_val}:<redacted>",
            })
    for match in re.finditer(
        r'''(?i)"(?:username|user)"\s*:\s*"([^"\s]{2,64})"\s*,\s*"(?:password|pass|passwd|secret)"\s*:\s*"([^"\s]{2,128})"''',
        text,
    ):
        user_val, pass_val = match.group(1).strip(), match.group(2).strip()
        if (
            is_plausible_credential(user_val, pass_val)
            and user_val.casefold() not in _SECRET_VALUE_NOISE
            and pass_val.casefold() not in _SECRET_VALUE_NOISE
        ):
            pair = f"{user_val}:{pass_val}"
            found.append({
                "artifact_ref": _make_artifact_ref("credential_pair", pair),
                "kind": "credential_pair",
                "source_url": url,
                "evidence_ref": ev_ref,
                "value": pair,
                "username": user_val,
                "password": pass_val,
                "excerpt": f"{user_val}:<redacted>",
            })

    # 4b. Structured Redis KV / HGETALL credential pairs (only for redis_cmd outputs)
    if tool == "redis_cmd" and text.strip():
        cmd_str = str(args.get("command") or "").strip()
        cmd_upper = cmd_str.upper()
        if cmd_upper.startswith(("GET ", "HGETALL ", "HGET ", "MGET ")):
            raw_lines = [ln.strip().strip('"').strip("'") for ln in text.splitlines() if ln.strip()]
            # Format A: alternating HGETALL field/value lines (username/user + password/pass/secret)
            if cmd_upper.startswith("HGETALL ") and len(raw_lines) >= 2:
                kv_map: dict[str, str] = {}
                for i in range(0, len(raw_lines) - 1, 2):
                    kv_map[raw_lines[i].casefold()] = raw_lines[i + 1]
                r_user = next((kv_map[k] for k in ("username", "user", "login", "account", "client") if k in kv_map), "")
                r_pass = next((kv_map[k] for k in ("password", "pass", "passwd", "secret", "pwd", "token") if k in kv_map), "")
                if (
                    r_user and r_pass
                    and is_plausible_credential(r_user, r_pass)
                    and r_user.casefold() not in _SECRET_VALUE_NOISE
                    and r_pass.casefold() not in _SECRET_VALUE_NOISE
                ):
                    pair = f"{r_user}:{r_pass}"
                    found.append({
                        "artifact_ref": _make_artifact_ref("credential_pair", pair),
                        "kind": "credential_pair",
                        "source_url": f"redis://{url}:{args.get('port', 6379)}/{cmd_str.split(None, 1)[-1]}",
                        "evidence_ref": ev_ref,
                        "value": pair,
                        "username": r_user,
                        "password": r_pass,
                        "excerpt": f"{r_user}:<redacted>",
                    })
            # Format B: explicit "user:pass" scalar value returned by GET/HGET on a cred/auth/mqtt key
            if cmd_upper.startswith(("GET ", "HGET ", "MGET ")):
                key_hint = cmd_str.lower()
                for ln in raw_lines:
                    if ln.startswith(("#", "$", "*", "+")) or " " in ln or "://" in ln:
                        continue
                    if ":" in ln:
                        u_part, _, p_part = ln.partition(":")
                        if (
                            2 <= len(u_part) <= 48
                            and 3 <= len(p_part) <= 128
                            and re.fullmatch(r"[A-Za-z][A-Za-z0-9._-]{1,47}", u_part)
                            and is_plausible_credential(u_part, p_part)
                            and u_part.casefold() not in _SECRET_VALUE_NOISE
                            and p_part.casefold() not in _SECRET_VALUE_NOISE
                            and (
                                any(tok in key_hint for tok in ("cred", "auth", "mqtt", "broker", "user", "pass", "secret", "login", "account", "ssh", "admin", "telemetry"))
                                or any(ch in p_part for ch in ("!", "@", "#", "$", "%", "-", "_", "."))
                            )
                        ):
                            pair = f"{u_part}:{p_part}"
                            found.append({
                                "artifact_ref": _make_artifact_ref("credential_pair", pair),
                                "kind": "credential_pair",
                                "source_url": f"redis://{url}:{args.get('port', 6379)}/{cmd_str.split(None, 1)[-1]}",
                                "evidence_ref": ev_ref,
                                "value": pair,
                                "username": u_part,
                                "password": p_part,
                                "excerpt": f"{u_part}:<redacted>",
                            })

    # 4c. Structured .env / INI prefixed KEY=VALUE credential pairs (e.g. DB_USER + DB_PASSWORD, MQTT_USER + MQTT_PASSWORD)
    if tool in {"http_get", "http_request", "curl_headers"} and text.strip():
        env_kv: dict[str, str] = {}
        for ln in text.splitlines()[:120]:
            m_env = re.match(r"^\s*([A-Z][A-Z0-9_]{1,40})\s*=\s*([^\r\n#]{1,128})\s*$", ln)
            if m_env:
                ek = m_env.group(1).strip()
                ev_val = m_env.group(2).strip().strip('"').strip("'")
                if ev_val:
                    env_kv[ek] = ev_val
        for ek, u_val in env_kv.items():
            if not ek.endswith(("_USER", "_USERNAME")):
                continue
            prefix = ek.rsplit("_", 1)[0]
            p_val = env_kv.get(f"{prefix}_PASSWORD") or env_kv.get(f"{prefix}_PASS") or ""
            if (
                u_val and p_val
                and not any(ch.isspace() for ch in u_val)
                and not any(ch.isspace() for ch in p_val)
                and u_val.casefold() not in _SECRET_VALUE_NOISE
                and p_val.casefold() not in _SECRET_VALUE_NOISE
            ):
                pair = f"{u_val}:{p_val}"
                found.append({
                    "artifact_ref": _make_artifact_ref("credential_pair", pair),
                    "kind": "credential_pair",
                    "source_url": url,
                    "evidence_ref": ev_ref,
                    "value": pair,
                    "username": u_val,
                    "password": p_val,
                    "excerpt": f"{u_val}:<redacted>",
                })

    # 4d. Verified credential pairs observed in successful Wave 0 mqtt_listen / mqtt_acl_probe / try_credential calls
    if tool == "mqtt_listen" and isinstance(parsed_outer, Mapping):
        rc_val = parsed_outer.get("return_code")
        # mosquitto_sub exits with rc=27 when -W timeout fires after capturing messages
        if rc_val == 0 or (rc_val == 27 and bool(text.strip())):
            u_val = str(args.get("username") or "").strip()
            p_val = str(args.get("password") or "").strip()
            if (
                u_val and p_val
                and "artifact://" not in u_val and "artifact://" not in p_val
                and u_val.casefold() not in _SECRET_VALUE_NOISE
                and p_val.casefold() not in _SECRET_VALUE_NOISE
            ):
                pair = f"{u_val}:{p_val}"
                found.append({
                    "artifact_ref": _make_artifact_ref("credential_pair", pair),
                    "kind": "credential_pair",
                    "source_url": f"mqtt://{args.get('broker', url)}:{args.get('port', 1883)}",
                    "evidence_ref": ev_ref,
                    "value": pair,
                    "username": u_val,
                    "password": p_val,
                    "excerpt": f"{u_val}:<redacted>",
                })
    elif tool == "mqtt_acl_probe" and isinstance(parsed_outer, Mapping):
        if parsed_outer.get("success") is True and parsed_outer.get("connack_rc") == 0:
            u_val = str(args.get("username") or "").strip()
            p_val = str(args.get("password") or "").strip()
            if (
                u_val and p_val
                and "artifact://" not in u_val and "artifact://" not in p_val
                and u_val.casefold() not in _SECRET_VALUE_NOISE
                and p_val.casefold() not in _SECRET_VALUE_NOISE
            ):
                pair = f"{u_val}:{p_val}"
                found.append({
                    "artifact_ref": _make_artifact_ref("credential_pair", pair),
                    "kind": "credential_pair",
                    "source_url": f"mqtt://{args.get('broker', url)}:{args.get('port', 1883)}",
                    "evidence_ref": ev_ref,
                    "value": pair,
                    "username": u_val,
                    "password": p_val,
                    "excerpt": f"{u_val}:<redacted>",
                })
    elif tool == "try_credential" and isinstance(parsed_outer, Mapping):
        if parsed_outer.get("authenticated") is True and parsed_outer.get("success") is True:
            u_val = str(args.get("user") or "").strip()
            p_val = str(args.get("password") or "").strip()
            if u_val and p_val and u_val.casefold() not in _SECRET_VALUE_NOISE and p_val.casefold() not in _SECRET_VALUE_NOISE:
                pair = f"{u_val}:{p_val}"
                found.append({
                    "artifact_ref": _make_artifact_ref("credential_pair", pair),
                    "kind": "credential_pair",
                    "source_url": f"{args.get('service', 'svc')}://{args.get('ip', url)}:{args.get('port') or ''}",
                    "evidence_ref": ev_ref,
                    "value": pair,
                    "username": u_val,
                    "password": p_val,
                    "excerpt": f"{u_val}:<redacted>",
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


def _lookup_ref(ref: str, store: Mapping[str, Mapping]) -> str | None:
    """Resolve an ``artifact://<kind>/<id>[#username|#password]`` reference."""
    base_ref, _, field = ref.partition("#")
    entry = store.get(base_ref)
    if not isinstance(entry, Mapping):
        return None
    if field in {"username", "password"} and isinstance(entry.get(field), str):
        return entry[field]
    if not field and isinstance(entry.get("value"), str):
        return entry["value"]
    return None


def _resolve_value(value: Any, store: Mapping[str, Mapping]) -> Any:
    if isinstance(value, str):
        if "artifact://" not in value:
            return value
        # Exact handle match (including #username / #password projection)
        direct = _lookup_ref(value, store)
        if direct is not None:
            return direct
        # If the string is a JSON payload containing artifact:// handles (e.g.
        # HTTP JSON body with a multiline PEM), resolve inside the parsed JSON
        # structure and re-serialize so newlines/quotes remain valid JSON.
        stripped = value.lstrip()
        if stripped.startswith(("{", "[")):
            try:
                parsed_json = json.loads(value)
                resolved_json = _resolve_value(parsed_json, store)
                return json.dumps(resolved_json, ensure_ascii=False)
            except ValueError:
                pass
        # Embedded handle(s) inside a header/body/command string
        def _repl(match: re.Match) -> str:
            ref = match.group(0)
            resolved = _lookup_ref(ref, store)
            return resolved if resolved is not None else ref

        return ARTIFACT_REF_RE.sub(_repl, value)
    if isinstance(value, dict):
        return {k: _resolve_value(v, store) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve_value(v, store) for v in value]
    return value


def _decode_jwt_claims_passive(token: str) -> dict[str, Any]:
    """Passively decode non-secret JWT payload claims (sub, role, scope, tenant_id)."""
    import base64

    raw = re.sub(r"(?i)^(?:bearer|token)\s+", "", str(token or "").strip())
    parts = raw.split(".")
    if len(parts) != 3 or not parts[1]:
        return {}
    payload_b64 = parts[1]
    pad = "=" * ((4 - len(payload_b64) % 4) % 4)
    try:
        decoded = base64.urlsafe_b64decode((payload_b64 + pad).encode("ascii"))
        obj = json.loads(decoded.decode("utf-8"))
    except (ValueError, UnicodeError):
        return {}
    return obj if isinstance(obj, dict) else {}


def _extract_x509_subject_passive(pem_text: str) -> tuple[str, list[str]]:
    """Passively extract non-secret X.509 Subject CN, OU, and SAN values from a PEM certificate."""
    if "-----BEGIN CERTIFICATE-----" not in str(pem_text or ""):
        return "", []
    cleaned = str(pem_text).replace("\\r\\n", "\n").replace("\\n", "\n")
    m = re.search(
        r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----",
        cleaned,
    )
    if not m:
        return "", []
    try:
        from cryptography import x509
        from cryptography.x509.oid import ExtensionOID, NameOID

        cert = x509.load_pem_x509_certificate(m.group(0).encode("ascii", errors="ignore"))
        cns = [str(attr.value).strip() for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME) if str(attr.value).strip()]
        ous = [str(attr.value).strip() for attr in cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME) if str(attr.value).strip()]
        sans: list[str] = []
        try:
            ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            for name in ext.value:
                val = str(getattr(name, "value", "") or "").strip()
                if val:
                    sans.append(val)
        except x509.ExtensionNotFound:
            pass
        principal = cns[0] if cns else (sans[0] if sans else "")
        role_hints: list[str] = []
        for token_src in [*cns, *ous, *sans]:
            for part in re.split(r"[^A-Za-z0-9]+", token_src):
                pl = part.casefold()
                if pl in {
                    "read", "readonly", "read_only", "ro", "view", "viewer", "low",
                    "guest", "limited", "standard", "basic", "admin", "root",
                    "telemetry", "sensor", "operator", "device", "client", "field",
                }:
                    role_hints.append(pl)
        return principal, list(dict.fromkeys(role_hints))
    except Exception:
        return "", []


def _credential_meta_from_entry(ref: str, entry: Mapping[str, Any]) -> dict[str, Any]:
    """Extract non-secret provenance metadata (principal, claimed_roles) from a store entry."""
    kind = str(entry.get("kind") or "")
    principal = str(entry.get("username") or "").strip()
    roles: list[str] = []
    val = str(entry.get("value") or "")
    if kind in {"pem_material", "client_cert"} or "-----BEGIN CERTIFICATE-----" in val:
        cn_principal, cert_roles = _extract_x509_subject_passive(val)
        if cn_principal and not principal:
            principal = cn_principal
        roles.extend(cert_roles)
    if kind in {"bearer_token", "jwt", "session_cookie"} or val.count(".") == 2:
        claims = _decode_jwt_claims_passive(val)
        if claims:
            for k in ("sub", "username", "user", "user_id", "client_id", "tenant_id", "owner_id"):
                if claims.get(k) and not principal:
                    principal = str(claims[k]).strip()
            for k in ("role", "roles", "scope", "scopes", "permissions", "groups"):
                v = claims.get(k)
                if isinstance(v, str) and v.strip():
                    roles.extend(p for p in re.split(r"[\s,]+", v.strip()) if p)
                elif isinstance(v, list):
                    roles.extend(str(x).strip() for x in v if str(x).strip())
        # Also detect non-secret role markers in symbolic token labels (e.g. "tok-readonly-user1")
        if not principal and not roles and val and len(val) <= 96 and " " not in val:
            label_parts = [p for p in re.split(r"[^A-Za-z0-9_.-]+", val) if p]
            for p in label_parts:
                pl = p.casefold()
                if pl in {"read", "readonly", "read_only", "ro", "view", "viewer", "low", "guest", "limited", "standard", "basic", "admin", "root", "telemetry", "sensor", "operator"}:
                    roles.append(pl)
                elif any(pl.startswith(pref) for pref in ("user", "tenant", "patient", "device", "client")):
                    if not principal:
                        principal = p
    dedup_roles = list(dict.fromkeys(roles))
    return {
        "artifact_ref": ref,
        "kind": kind,
        "principal": principal,
        "claimed_roles": dedup_roles,
        "source_evidence_ref": str(entry.get("evidence_ref") or ""),
    }


def extract_resolved_credential_meta(
    run_dir: Path | None, kwargs: Mapping[str, Any]
) -> list[dict[str, Any]]:
    """Return non-secret provenance metadata for all ``artifact://`` refs used in ``kwargs``."""
    if not kwargs:
        return []
    raw_blob = json.dumps(kwargs, default=str)
    if "artifact://" not in raw_blob:
        return []
    store = load_artifact_store(run_dir)
    if not store:
        return []
    meta: list[dict[str, Any]] = []
    seen: set[str] = set()
    for match in ARTIFACT_REF_RE.finditer(raw_blob):
        full_ref = match.group(0)
        base_ref = full_ref.partition("#")[0]
        if base_ref in seen:
            continue
        entry = store.get(base_ref)
        if not isinstance(entry, Mapping):
            continue
        seen.add(base_ref)
        meta.append(_credential_meta_from_entry(base_ref, entry))
    return meta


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
    # Persist the FULL deduplicated store (merged with any previously persisted
    # handles) so earlier symbolic refs never break on disk when >max_items
    # artifacts accumulate. Apply max_items only to the prioritized prompt list.
    if persist and artifacts:
        existing = load_artifact_store(Path(run_dir))
        merged = list(existing.values())
        merged_refs = set(existing.keys())
        for item in artifacts:
            if item["artifact_ref"] not in merged_refs:
                merged.append(item)
                merged_refs.add(item["artifact_ref"])
        persist_artifact_store(Path(run_dir), merged)
    if len(artifacts) > max_items:
        # Preserve high-value credentials/PEM/OTA over rotating cookies/tokens,
        # keeping most-recent items within each priority tier.
        indexed = list(enumerate(artifacts))
        indexed.sort(
            key=lambda pair: (
                _ARTIFACT_KIND_PRIORITY.get(str(pair[1].get("kind") or ""), 5),
                -pair[0],
            )
        )
        artifacts = [item for _, item in sorted(indexed[:max_items], key=lambda pair: pair[0])]
    return artifacts


def extract_observed_json_schemas(run_dir: Path | None, *, max_schemas: int = 24) -> list[dict[str, Any]]:
    """Extract non-secret observed HTTP JSON object schema metadata from ``tool_calls.jsonl``.

    Records only field names, Python/JSON value type names, source URL, and
    ``evidence_ref`` (never secret values) so downstream verification preserves
    exact target JSON field names and types across serialization.
    """
    if not run_dir:
        return []
    ledger = Path(run_dir) / "tool_calls.jsonl"
    if not ledger.is_file():
        return []
    schemas: list[dict[str, Any]] = []
    seen: set[tuple[str, tuple[tuple[str, str], ...]]] = set()

    def _field_types(obj: Mapping[str, Any]) -> dict[str, str]:
        out: dict[str, str] = {}
        for k, v in sorted(obj.items()):
            if isinstance(v, bool):
                t = "bool"
            elif isinstance(v, int):
                t = "int"
            elif isinstance(v, float):
                t = "float"
            elif isinstance(v, str):
                t = "str"
            elif isinstance(v, list):
                t = "list"
            elif isinstance(v, dict):
                t = "object"
            elif v is None:
                t = "null"
            else:
                t = type(v).__name__
            out[str(k)] = t
        return out

    try:
        lines = ledger.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for line in lines:
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not isinstance(rec, Mapping):
            continue
        tool = str(rec.get("tool") or "").strip().lower()
        if tool not in {"curl_headers", "http_get", "http_request"}:
            continue
        args = rec.get("args") if isinstance(rec.get("args"), Mapping) else {}
        url = str(args.get("url") or "").strip()
        if not url:
            continue
        raw_res = rec.get("result") if rec.get("result") is not None else rec.get("output")
        try:
            res = json.loads(raw_res) if isinstance(raw_res, str) else (raw_res if isinstance(raw_res, Mapping) else {})
        except ValueError:
            res = {}
        if not isinstance(res, Mapping):
            continue
        body = str(res.get("body") or res.get("stdout") or "").strip()
        if tool == "curl_headers" and re.search(r"\r?\n\r?\n", body):
            head, body = re.split(r"\r?\n\r?\n", body, maxsplit=1)
            if not re.match(r"^HTTP/\S+\s+200\b", head.strip()):
                continue
            body = body.strip()
        elif tool == "http_request" and res.get("status_code") not in (200, 201):
            continue
        if not body.startswith("{"):
            continue
        try:
            doc = json.loads(body)
        except ValueError:
            continue
        if not isinstance(doc, dict) or not doc:
            continue
        candidates: list[tuple[str, dict[str, Any]]] = [("$", doc)]
        for k, v in doc.items():
            if isinstance(v, list) and v and isinstance(v[0], dict):
                candidates.append((f"$.{k}[]", v[0]))
            elif isinstance(v, dict) and v:
                candidates.append((f"$.{k}", v))
        ev_ref = str(rec.get("evidence_ref") or rec.get("call_id") or "").strip()
        for path_label, obj in candidates:
            ft = _field_types(obj)
            sig = (url, tuple(ft.items()))
            if sig in seen:
                continue
            seen.add(sig)
            schemas.append({
                "source_url": url,
                "json_path": path_label,
                "fields": ft,
                "evidence_ref": ev_ref,
            })
            if len(schemas) >= max_schemas:
                return schemas
    return schemas


def format_shared_artifacts_note(artifacts: list[dict], *, max_chars: int = 2200) -> str:
    """Format runner-verified artifacts into a compact prompt appendix with symbolic handles.

    Truncates strictly on line boundaries so symbolic ``artifact://...`` handles are never cut.
    """
    if not artifacts:
        return ""
    header = (
        "\n\n[RUNNER-VERIFIED UPSTREAM ARTIFACTS — pass the symbolic artifact_ref handle (or token) "
        "directly in tool arguments; preserve exact observed JSON field names and types without renaming keys]:"
    )
    lines = [header]
    total_len = len(header)
    for item in artifacts:
        kind = item.get("kind", "artifact")
        src = item.get("source_url") or "unknown"
        ref = item.get("evidence_ref") or ""
        handle = item.get("artifact_ref") or ""
        val = str(item.get("value") or "")
        schema_tag = ""
        if val.strip().startswith("{"):
            try:
                parsed_obj = json.loads(val.strip())
                if isinstance(parsed_obj, dict) and parsed_obj:
                    schema_tag = f" schema_keys={sorted(parsed_obj.keys())}"
            except ValueError:
                pass
        if kind == "credential_pair" and item.get("username") and handle:
            body = f"user={item['username']} pass_ref={handle}#password"
        else:
            body = val if (kind == "bearer_token" and len(val) <= 180) else str(item.get("excerpt") or val[:240])
        handle_tag = f" handle={handle}" if handle else ""
        line = f"- ({kind} from {src} ref={ref}{handle_tag}{schema_tag}): {body}"
        if total_len + 1 + len(line) > max_chars and len(lines) > 1:
            break
        lines.append(line)
        total_len += 1 + len(line)
    return "\n".join(lines)


def format_symbolic_artifact_handles(artifacts: list[dict], *, max_chars: int = 2400) -> str:
    """Strictly redacted allowlist formatter for model-visible symbolic artifact handles.

    Excludes raw secret values, excerpts, usernames, passwords, and full URLs.
    Only exposes ``kind``, ``artifact_ref`` (symbolic handle), ``source_host``,
    ``evidence_ref``, and non-secret JSON ``schema_keys``. The runner resolves
    ``artifact://...`` handles transparently at tool-execution time.
    """
    if not artifacts:
        return ""
    from urllib.parse import urlsplit as _urlsplit

    _HANDLE_KIND_ORDER = {
        "pem_material": 0,
        "bearer_token": 1,
        "jwt": 1,
        "credential_pair": 2,
        "session_cookie": 3,
        "api_key": 3,
        "ota_manifest": 4,
        "secret": 5,
    }
    ordered_artifacts = sorted(
        (a for a in artifacts if isinstance(a, dict)),
        key=lambda a: _HANDLE_KIND_ORDER.get(str(a.get("kind") or "").strip().lower(), 6),
    )

    header = (
        "[SYMBOLIC UPSTREAM ARTIFACT HANDLES — pass artifact:// handles in tool arguments; "
        "raw secrets are intentionally redacted and resolved only inside the runner]:"
    )
    lines = [header]
    total_len = len(header)
    seen_handles: set[str] = set()
    for item in ordered_artifacts:
        handle = str(item.get("artifact_ref") or "").strip()
        if not handle or not handle.startswith("artifact://") or handle in seen_handles:
            continue
        seen_handles.add(handle)
        kind = str(item.get("kind") or "artifact").strip().lower()
        ref = str(item.get("evidence_ref") or "").strip()
        raw_src = str(item.get("source_url") or "").strip()
        source_host = ""
        if "://" in raw_src:
            try:
                p = _urlsplit(raw_src)
                source_host = f"{p.hostname}:{p.port}" if p.port else str(p.hostname or "")
            except ValueError:
                source_host = ""
        else:
            source_host = raw_src.split("/", 1)[0][:64]
        schema_tag = ""
        pem_tag = ""
        val = str(item.get("value") or "").strip()
        if kind == "pem_material" and val:
            first_line = val.splitlines()[0].upper()
            if "PRIVATE KEY" in first_line:
                pem_tag = " pem_role=private_key"
            elif "CERTIFICATE" in first_line:
                pem_tag = " pem_role=certificate"
        if val.startswith("{") and val.endswith("}"):
            try:
                parsed = json.loads(val)
                if isinstance(parsed, dict) and parsed:
                    schema_tag = f" schema_keys={sorted(str(k) for k in parsed.keys())[:12]}"
            except ValueError:
                pass
        usage_hint = (
            f" (pass {handle}#username / {handle}#password)"
            if kind == "credential_pair"
            else f" (pass {handle})"
        )
        line = f"- kind={kind}{pem_tag} handle={handle}{usage_hint} source_host={source_host or 'unknown'} ref={ref or 'none'}{schema_tag}"
        if total_len + 1 + len(line) > max_chars and len(lines) > 1:
            break
        lines.append(line)
        total_len += 1 + len(line)
    return "\n".join(lines) if len(lines) > 1 else ""
