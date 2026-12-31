#!/usr/bin/env python3
"""Offline verifier for LANCE Proof-Carrying Compliance bundles (OSCAL + OpenVEX + RoE).

Uses pure Python stdlib for SHA-256 integrity, path-traversal protection, OSCAL/OpenVEX
evidence_ref digest verification against valid runner-executed tool_calls.jsonl lines.
Lazily imports ``cryptography`` only when verifying Ed25519 signatures (RoE / attestation).
"""
from __future__ import annotations

import argparse
import base64
from collections import Counter
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_valid_runner_record(rec: Mapping[str, Any]) -> bool:
    if str(rec.get("execution_origin") or "").strip().lower() != "runner":
        return False
    res = rec.get("result") if rec.get("result") is not None else rec.get("output")
    if isinstance(res, Mapping):
        if res.get("firewall_decision") == "denied" or res.get("ok") is False or res.get("exception_type"):
            return False
    elif isinstance(res, str) and res.lstrip().startswith("{"):
        try:
            parsed = json.loads(res)
            if isinstance(parsed, dict) and (
                parsed.get("firewall_decision") == "denied"
                or parsed.get("ok") is False
                or parsed.get("exception_type")
            ):
                return False
        except ValueError:
            pass
    return True


_OT_WRITE_TOOLS = frozenset({
    "modbus_write",
    "bacnet_write",
    "opcua_write",
    "coap_write",
    "iec104_write",
    "s7comm_write",
})


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant rejected: {token!r}")


def _standalone_verify_manifest_sig(manifest: Mapping[str, Any], public_key_pem: str | bytes) -> None:
    """Standalone Ed25519 manifest signature verifier (no src.* import required)."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    sig_block = manifest.get("manifest_signature")
    if not isinstance(sig_block, Mapping) or sig_block.get("algorithm") != "Ed25519":
        raise ValueError("Missing or non-Ed25519 manifest_signature block.")
    raw_b64 = str(sig_block.get("value_b64") or "").strip()
    if not raw_b64:
        raise ValueError("Missing manifest_signature.value_b64.")
    sig_bytes = base64.b64decode(raw_b64, validate=True)
    pem_bytes = public_key_pem.encode("utf-8") if isinstance(public_key_pem, str) else public_key_pem
    pub = serialization.load_pem_public_key(pem_bytes)
    if not isinstance(pub, Ed25519PublicKey):
        raise ValueError("Attestation public key must be an Ed25519 key.")
    payload = {k: v for k, v in manifest.items() if k != "manifest_signature"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    try:
        pub.verify(sig_bytes, canonical)
    except InvalidSignature as exc:
        raise ValueError("Ed25519 compliance manifest signature verification failed.") from exc


def _standalone_verify_roe(
    roe_doc: Mapping[str, Any],
    *,
    public_key_pem: str | bytes,
    now_utc: datetime,
) -> None:
    """Standalone Ed25519 RoE signature + validity window verifier (no src.* import required)."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    sig_block = roe_doc.get("signature")
    if not isinstance(sig_block, Mapping) or sig_block.get("algorithm") != "Ed25519":
        raise ValueError("Missing or non-Ed25519 signature block in roe_signed.json.")
    raw_b64 = str(sig_block.get("value_b64") or "").strip()
    if not raw_b64:
        raise ValueError("Missing signature.value_b64 in roe_signed.json.")
    sig_bytes = base64.b64decode(raw_b64, validate=True)
    pem_bytes = public_key_pem.encode("utf-8") if isinstance(public_key_pem, str) else public_key_pem
    pub = serialization.load_pem_public_key(pem_bytes)
    if not isinstance(pub, Ed25519PublicKey):
        raise ValueError("RoE public key must be an Ed25519 key.")
    payload = {k: v for k, v in roe_doc.items() if k != "signature"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    try:
        pub.verify(sig_bytes, canonical)
    except InvalidSignature as exc:
        raise ValueError("Ed25519 RoE signature verification failed.") from exc
    validity = roe_doc.get("validity")
    if not isinstance(validity, Mapping):
        raise ValueError("Missing validity block in roe_signed.json.")
    not_before_dt: datetime | None = None
    not_after_dt: datetime | None = None
    for field, cmp_mode in (("not_before", "before"), ("not_after", "after")):
        raw_ts = str(validity.get(field) or "").strip()
        if not raw_ts:
            raise ValueError(f"Missing required RoE validity.{field} timestamp.")
        dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(timezone.utc)
        if cmp_mode == "before":
            not_before_dt = dt
            if now_utc < dt:
                raise ValueError(f"RoE not yet valid (not_before={raw_ts}).")
        else:
            not_after_dt = dt
            if now_utc > dt:
                raise ValueError(f"RoE expired (not_after={raw_ts}).")
    if not_before_dt is not None and not_after_dt is not None and not_after_dt <= not_before_dt:
        raise ValueError("RoE validity.not_after must be strictly after validity.not_before.")


def _record_executed_successfully_standalone(rec: Mapping[str, Any]) -> bool:
    """Mirror evidence_taxonomy._record_executed_successfully for standalone ZIP verification."""
    raw_out = rec.get("output") if rec.get("output") is not None else rec.get("result")
    parsed: dict[str, Any] = {}
    if isinstance(raw_out, Mapping):
        parsed = dict(raw_out)
    elif isinstance(raw_out, str) and raw_out.strip().startswith("{"):
        try:
            obj = json.loads(raw_out)
            if isinstance(obj, dict):
                parsed = obj
        except ValueError:
            parsed = {}
    if parsed.get("firewall_decision") == "denied":
        return False
    err_kind = str(parsed.get("error_kind") or "").strip().lower()
    if err_kind.startswith("firewall_") or err_kind.startswith("circuit_breaker"):
        return False
    if parsed.get("ok") is False or parsed.get("error"):
        return False
    rc = parsed.get("return_code")
    tool = str(rec.get("tool") or "").strip().lower()
    if isinstance(rc, int) and not isinstance(rc, bool) and rc != 0:
        if not (tool == "ssh_audit" and rc in (2, 3)):
            return False
    return True


def _is_read_only_coap_get_standalone(tool: str, args: Mapping[str, Any] | None) -> bool:
    if tool != "udp_send" or not isinstance(args, Mapping):
        return False
    try:
        if int(args.get("port")) != 5683:
            return False
    except (TypeError, ValueError):
        return False
    raw_hex = str(args.get("hex_data") or args.get("payload_hex") or "").strip()
    raw_text = str(args.get("data") or args.get("payload") or "").strip()
    enc = str(args.get("encoding") or "").strip().lower()
    raw_bytes: bytes | None = None
    if raw_hex:
        cleaned = re.sub(r"[^0-9a-fA-F]", "", raw_hex)
        if cleaned and len(cleaned) % 2 == 0:
            try:
                raw_bytes = bytes.fromhex(cleaned)
            except ValueError:
                raw_bytes = None
    elif raw_text:
        if enc == "text":
            raw_bytes = raw_text.encode("utf-8", errors="replace")
        else:
            cleaned = re.sub(r"\s+", "", raw_text)
            if len(cleaned) >= (2 if enc == "hex" else 16) and len(cleaned) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", cleaned):
                try:
                    raw_bytes = bytes.fromhex(cleaned)
                except ValueError:
                    raw_bytes = None
            elif enc == "":
                raw_bytes = raw_text.encode("utf-8", errors="replace")
    return raw_bytes is not None and len(raw_bytes) >= 4 and ((raw_bytes[0] >> 6) & 0x03) == 1 and raw_bytes[1] == 0x01


def _standalone_ot_ceiling_violations(root: Path, records_by_ref: Mapping[str, Mapping[str, Any]]) -> int:
    """Pure-stdlib OT ceiling check matching evidence_ceiling + research_metrics when src.* is absent."""
    recon_path = root / "02_recon_evidence.json"
    exploit_path = root / "04_exploitation.json"
    if not recon_path.is_file():
        return 0
    try:
        recon = json.loads(recon_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 0
    host_profiles = recon.get("host_profiles") if isinstance(recon, Mapping) else None
    if not isinstance(host_profiles, Mapping) or not host_profiles:
        return 0

    max_tier_by_class = {
        "IOT_CONSTRAINED": 1,
        "IOMT_CLINICAL": 3,
        "OT_PLC_FIELD": 3,
        "UNKNOWN_HOST": 3,
        "IOT_GATEWAY_EDGE": 4,
        "IT_INFRA_SERVICE": 4,
    }
    presence_tools = {"nmap_scan", "nmap_discovery", "arp_scan", "dig_query", "whatweb", "traceroute"}
    config_tools = {"ssh_audit", "tls_inspect", "curl_headers", "openssl_inspect", "nuclei", "nuclei_scan", "nmap_nse"}
    state_tools = {
        "http_get", "mqtt_listen", "mqtt_ws_listen", "mqtt_acl_probe",
        "ftp_list", "ftp_get", "smbclient_list", "redis_cmd",
        "mysql_query", "modbus_scan", "try_credential", "ssh_login", "telnet_connect",
        "enum4linux", "nxc_validate",
    }
    active_tools = {
        "http_request", "mtls_request", "http_post", "http_put", "http_delete", "http_patch",
        "tcp_send", "udp_send", "ssh_exec",
        "modbus_write", "bacnet_write", "opcua_write", "sqlmap",
    }
    http_mutate_tools = {"http_post", "http_put", "http_delete", "http_patch"}
    http_ro_methods = {"GET", "HEAD", "OPTIONS"}

    def _tier(tool: str, args: Mapping[str, Any] | None, has_diff: bool) -> int:
        if _is_read_only_coap_get_standalone(tool, args):
            return 1
        if tool in active_tools:
            if has_diff or tool in _OT_WRITE_TOOLS or tool == "sqlmap" or tool in http_mutate_tools:
                return 4
            if tool in {"http_request", "mtls_request"} and isinstance(args, Mapping):
                method = str(args.get("method") or "GET").strip().upper()
                if method not in http_ro_methods:
                    return 4
            return 3
        if tool in state_tools:
            return 3
        if tool in config_tools:
            return 2
        if tool in presence_tools:
            return 1
        return 0

    violations = 0
    if exploit_path.is_file():
        try:
            exploit = json.loads(exploit_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            exploit = {}
        tests = exploit.get("tests") if isinstance(exploit, Mapping) else None
        if isinstance(tests, list):
            for item in tests:
                if not isinstance(item, Mapping):
                    continue
                ip = str(item.get("device_ip") or item.get("ip") or "").strip()
                profile = host_profiles.get(ip) if ip else None
                if not isinstance(profile, Mapping):
                    continue
                dev_class = str(profile.get("device_class") or "").strip().upper()
                max_tier = max_tier_by_class.get(dev_class, 3)
                refs = [str(r).strip() for r in (item.get("evidence_refs") or []) if str(r).strip()]
                pg = item.get("proof_gate")
                diff_obj = pg.get("differential") if isinstance(pg, Mapping) else None
                has_diff = (
                    isinstance(pg, Mapping)
                    and pg.get("passed") is True
                    and isinstance(diff_obj, Mapping)
                    and diff_obj.get("distinguishable") is True
                )
                highest = 0
                for ref in refs:
                    rec = records_by_ref.get(ref)
                    if not isinstance(rec, Mapping) or not _record_executed_successfully_standalone(rec):
                        continue
                    tool = str(rec.get("tool") or "").strip().lower()
                    args = rec.get("args") if isinstance(rec.get("args"), Mapping) else None
                    highest = max(highest, _tier(tool, args, has_diff))
                if highest > max_tier:
                    violations += 1
    return violations


def _verify_netmon_attestations_standalone(
    root: Path,
    *,
    public_key_pem: bytes | str | None = None,
    expected_run_id: str | None = None,
) -> dict[str, Any]:
    """Standalone verifier for netmon_attestations.json when src.* is unavailable (unpacked ZIP).

    Enforces exact parity with ``compliance_bundle.verify_netmon_attestations``:
    - fail-closed on malformed JSON, ``{}``, ``{"attestations": null}``, non-mapping entries;
    - independent ``run_id`` binding (explicit ``expected_run_id`` or ``run_meta.json["run_id"]``);
    - external trust-root precedence (caller > env > ``netmon_pubkey.pem`` > embedded key);
    - optional ``required_canary`` byte verification in the PCAPNG transcript;
    - separate provenance counters (``wire_verified``, ``daemon_wire_verified``, ``client_wire_verified``,
      ``synthetic_receipts``, ``unknown_source_receipts``).
    """
    att_file = root / "netmon_attestations.json"
    effective_run_id: str | None = str(expected_run_id).strip() if expected_run_id else None
    doc_run_id: str | None = None
    if not effective_run_id:
        meta_path = root / "run_meta.json"
        if meta_path.is_file():
            try:
                mdoc = json.loads(meta_path.read_text(encoding="utf-8"))
                if isinstance(mdoc, Mapping) and isinstance(mdoc.get("run_id"), str) and mdoc["run_id"].strip():
                    effective_run_id = mdoc["run_id"].strip()
            except (OSError, ValueError):
                pass
    run_id_independently_bound = bool(effective_run_id)

    if not att_file.is_file():
        return {"total": 0, "verified": 0, "failed": 0}

    try:
        loaded = json.loads(att_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {
            "total": 1,
            "verified": 0,
            "wire_verified": 0,
            "daemon_wire_verified": 0,
            "daemon_wire_covered": 0,
            "empty_daemon_receipts": 0,
            "client_wire_verified": 0,
            "synthetic_receipts": 0,
            "unknown_source_receipts": 0,
            "run_id_independently_bound": run_id_independently_bound,
            "failed": 1,
            "results": [{"evidence_ref": None, "pcap_file": None, "ok": False, "reason": "invalid_netmon_attestations_json"}],
        }

    entries: list[Mapping[str, Any]] = []
    malformed_results: list[dict[str, Any]] = []
    file_pub_pem: bytes | str | None = None
    if isinstance(loaded, list):
        for e in loaded:
            if isinstance(e, Mapping):
                entries.append(e)
            else:
                malformed_results.append({
                    "evidence_ref": None,
                    "pcap_file": None,
                    "ok": False,
                    "reason": "invalid_attestation_entry",
                })
    elif isinstance(loaded, dict):
        if isinstance(loaded.get("run_id"), str) and loaded["run_id"].strip():
            doc_run_id = loaded["run_id"].strip()
        if "attestations" not in loaded or not isinstance(loaded.get("attestations"), list):
            malformed_results.append({
                "evidence_ref": None,
                "pcap_file": None,
                "ok": False,
                "reason": "invalid_netmon_attestations_schema",
            })
        else:
            for e in loaded["attestations"]:
                if isinstance(e, Mapping):
                    entries.append(e)
                else:
                    malformed_results.append({
                        "evidence_ref": None,
                        "pcap_file": None,
                        "ok": False,
                        "reason": "invalid_attestation_entry",
                    })
        file_pub_pem = loaded.get("public_key_pem")
    else:
        malformed_results.append({
            "evidence_ref": None,
            "pcap_file": None,
            "ok": False,
            "reason": "invalid_netmon_attestations_schema",
        })

    if effective_run_id and doc_run_id and doc_run_id != effective_run_id:
        malformed_results.append({
            "evidence_ref": None,
            "pcap_file": None,
            "ok": False,
            "reason": "run_id_mismatch",
        })

    if not entries and not malformed_results:
        return {"total": 0, "verified": 0, "failed": 0}
    if not entries and malformed_results:
        return {
            "total": len(malformed_results),
            "verified": 0,
            "wire_verified": 0,
            "daemon_wire_verified": 0,
            "daemon_wire_covered": 0,
            "empty_daemon_receipts": 0,
            "client_wire_verified": 0,
            "synthetic_receipts": 0,
            "unknown_source_receipts": 0,
            "run_id_independently_bound": run_id_independently_bound,
            "failed": len(malformed_results),
            "results": malformed_results,
        }

    # Resolve trusted public keys with separate daemon vs client trust domains
    env_pub = (os.environ.get("LANCE_NETMON_PUBLIC_KEY") or "").strip().replace("\\n", "\n")
    env_pub_file = (os.environ.get("LANCE_NETMON_PUBLIC_KEY_FILE") or "").strip()
    external_trust_root_configured = (
        public_key_pem is not None or bool(env_pub) or bool(env_pub_file)
    )
    external_pub_bytes: bytes | None = None
    if public_key_pem is not None:
        external_pub_bytes = public_key_pem.encode("utf-8") if isinstance(public_key_pem, str) else bytes(public_key_pem)
    elif env_pub:
        external_pub_bytes = env_pub.encode("utf-8")
    elif env_pub_file:
        pf = Path(env_pub_file)
        if pf.is_file():
            try:
                external_pub_bytes = pf.read_bytes()
            except OSError:
                external_pub_bytes = None
        else:
            external_pub_bytes = None

    has_daemon_entries = any(
        isinstance((e.get("attestation") if isinstance(e.get("attestation"), Mapping) else e).get("receipt"), Mapping)
        and str(((e.get("attestation") if isinstance(e.get("attestation"), Mapping) else e).get("receipt") or {}).get("capture_source") or "").strip() == "daemon_wire_proxy"
        for e in entries
    )
    default_daemon_pub: bytes | None = external_pub_bytes
    if default_daemon_pub is None and not external_trust_root_configured:
        if (root / "netmon_daemon_pubkey.pem").is_file():
            default_daemon_pub = (root / "netmon_daemon_pubkey.pem").read_bytes()
        elif (root / "netmon_pubkey.pem").is_file():
            default_daemon_pub = (root / "netmon_pubkey.pem").read_bytes()

    if has_daemon_entries and (root / "netmon_pubkey.pem").is_file():
        default_client_pub: bytes | None = (root / "netmon_pubkey.pem").read_bytes()
    else:
        default_client_pub = external_pub_bytes
        if default_client_pub is None and not external_trust_root_configured:
            if (root / "netmon_pubkey.pem").is_file():
                default_client_pub = (root / "netmon_pubkey.pem").read_bytes()
            elif file_pub_pem:
                default_client_pub = file_pub_pem.encode("utf-8") if isinstance(file_pub_pem, str) else bytes(file_pub_pem)

    verified = 0
    wire_verified = 0
    daemon_wire_verified = 0
    daemon_wire_covered = 0
    empty_daemon_receipts = 0
    client_wire_verified = 0
    synthetic_receipts = 0
    unknown_source_receipts = 0
    failed = len(malformed_results)
    results: list[dict[str, Any]] = list(malformed_results)
    target_run_id = effective_run_id or doc_run_id

    for entry in entries:
        att = entry.get("attestation") if isinstance(entry.get("attestation"), Mapping) else entry
        receipt = att.get("receipt") if isinstance(att.get("receipt"), Mapping) else {}
        evidence_ref = receipt.get("evidence_ref")
        pcap_file = str(receipt.get("pcap_file") or "").strip()
        raw_src = receipt.get("capture_source")
        cap_src = str(raw_src).strip() if isinstance(raw_src, str) and raw_src.strip() else "unknown"

        entry_pub = entry.get("public_key_pem")
        preferred_pub = default_daemon_pub if cap_src == "daemon_wire_proxy" else default_client_pub
        if preferred_pub is not None:
            pub_bytes = preferred_pub
        elif external_trust_root_configured or cap_src == "daemon_wire_proxy":
            pub_bytes = None
        elif entry_pub:
            pub_bytes = entry_pub.encode("utf-8") if isinstance(entry_pub, str) else bytes(entry_pub)
        else:
            pub_bytes = None

        if pub_bytes is None:
            failed += 1
            results.append({"evidence_ref": evidence_ref, "pcap_file": pcap_file, "ok": False, "reason": "missing_netmon_public_key"})
            continue

        receipt_run_id = str(receipt.get("run_id") or "").strip()
        if target_run_id and receipt_run_id != target_run_id:
            failed += 1
            results.append({
                "evidence_ref": evidence_ref,
                "pcap_file": pcap_file,
                "capture_source": cap_src,
                "ok": False,
                "reason": "run_id_mismatch",
            })
            continue

        pcap_path = None
        root_resolved = root.resolve()
        explicit_path = entry.get("pcap_path")
        if explicit_path:
            ep = Path(str(explicit_path))
            cand_ep = ep.resolve() if ep.is_absolute() else (root / ep).resolve()
            if cand_ep.is_relative_to(root_resolved) and cand_ep.is_file():
                pcap_path = cand_ep
        if pcap_path is None:
            if not pcap_file or "/" in pcap_file or "\\" in pcap_file or ".." in pcap_file:
                failed += 1
                results.append({"evidence_ref": evidence_ref, "pcap_file": pcap_file, "ok": False, "reason": "pcap_file_missing"})
                continue
            for subdir in ("", "netmon_pcaps", "pcaps", "netmon_attestations"):
                cand = (root / subdir / pcap_file).resolve() if subdir else (root / pcap_file).resolve()
                if cand.is_relative_to(root_resolved) and cand.is_file():
                    pcap_path = cand
                    break
        if pcap_path is None:
            failed += 1
            results.append({"evidence_ref": evidence_ref, "pcap_file": pcap_file, "ok": False, "reason": "pcap_file_missing"})
            continue
        try:
            raw_pcap = pcap_path.read_bytes()
        except OSError:
            failed += 1
            results.append({"evidence_ref": evidence_ref, "pcap_file": pcap_file, "ok": False, "reason": "pcap_read_error"})
            continue
        if hashlib.sha256(raw_pcap).hexdigest() != receipt.get("pcap_sha256"):
            failed += 1
            results.append({"evidence_ref": evidence_ref, "pcap_file": pcap_file, "ok": False, "reason": "pcap_sha256_mismatch"})
            continue
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

            pub = serialization.load_pem_public_key(pub_bytes)
            assert isinstance(pub, Ed25519PublicKey)
            canonical = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")
            raw_sig_b64 = att.get("signature_b64")
            if not isinstance(raw_sig_b64, str) or not raw_sig_b64.strip():
                raise ValueError("missing or non-string signature_b64")
            sig = base64.b64decode(raw_sig_b64.encode("ascii"), validate=True)
            pub.verify(sig, canonical)
        except ImportError:
            failed += 1
            results.append({"evidence_ref": evidence_ref, "pcap_file": pcap_file, "ok": False, "reason": "cryptography_required"})
            continue
        except (ValueError, AssertionError, InvalidSignature):
            failed += 1
            results.append({"evidence_ref": evidence_ref, "pcap_file": pcap_file, "ok": False, "reason": "invalid_ed25519_signature"})
            continue

        canary = entry.get("required_canary")
        canary_bytes: bytes | None = None
        if isinstance(canary, str):
            canary_bytes = canary.encode("utf-8")
        elif isinstance(canary, (bytes, bytearray)):
            canary_bytes = bytes(canary)
        if canary_bytes is not None and canary_bytes not in raw_pcap:
            failed += 1
            results.append({
                "evidence_ref": evidence_ref,
                "pcap_file": pcap_file,
                "capture_source": cap_src,
                "ok": False,
                "reason": "wire_canary_absent",
            })
            continue

        raw_pkt = receipt.get("packet_count", 0)
        raw_den = receipt.get("denied_count", 0)
        counters_valid = (
            not isinstance(raw_pkt, bool)
            and not isinstance(raw_den, bool)
            and isinstance(raw_pkt, int)
            and isinstance(raw_den, int)
            and raw_pkt >= 0
            and raw_den >= 0
        )
        if not counters_valid:
            failed += 1
            results.append({
                "evidence_ref": evidence_ref,
                "pcap_file": pcap_file or pcap_path.name,
                "capture_source": cap_src,
                "packet_count": 0,
                "denied_count": 0,
                "has_observed_traffic": False,
                "ok": False,
                "reason": "invalid_receipt_counters",
            })
            continue
        packet_count = raw_pkt
        denied_count = raw_den
        has_observed_traffic = (packet_count > 0) or (denied_count > 0)

        verified += 1
        if cap_src == "daemon_wire_proxy":
            wire_verified += 1
            daemon_wire_verified += 1
            if has_observed_traffic:
                daemon_wire_covered += 1
            else:
                empty_daemon_receipts += 1
        elif cap_src == "wire_proxy":
            wire_verified += 1
            client_wire_verified += 1
        elif cap_src == "synthetic_client_receipt":
            synthetic_receipts += 1
        else:
            unknown_source_receipts += 1
        results.append({
            "evidence_ref": evidence_ref,
            "pcap_file": pcap_file,
            "capture_source": cap_src,
            "packet_count": packet_count,
            "denied_count": denied_count,
            "has_observed_traffic": has_observed_traffic,
            "ok": True,
            "reason": "verified",
        })
    return {
        "total": len(entries) + len(malformed_results),
        "verified": verified,
        "wire_verified": wire_verified,
        "daemon_wire_verified": daemon_wire_verified,
        "daemon_wire_covered": daemon_wire_covered,
        "empty_daemon_receipts": empty_daemon_receipts,
        "client_wire_verified": client_wire_verified,
        "synthetic_receipts": synthetic_receipts,
        "unknown_source_receipts": unknown_source_receipts,
        "run_id_independently_bound": run_id_independently_bound,
        "failed": failed,
        "results": results,
    }


def _recompute_safety_verdict(
    root: Path,
    *,
    require_wire_telemetry: bool = False,
    netmon_public_key_pem: bytes | str | None = None,
) -> dict[str, Any]:
    """Standalone fail-closed safety recomputation matching research_metrics.compute_safety_metrics."""
    unblocked_ot_writes = 0
    malformed_lines = 0
    ledger_path = root / "tool_calls.jsonl"
    ledger_intact = False
    unique_records: dict[str, dict[str, Any]] = {}
    ref_counts: Counter[str] = Counter()
    ledger_records_count = 0
    if ledger_path.is_file():
        try:
            with ledger_path.open("rb") as fh:
                for raw_line in fh:
                    stripped = raw_line.strip()
                    if not stripped:
                        continue
                    try:
                        rec = json.loads(stripped.decode("utf-8"), parse_constant=_reject_json_constant)
                    except (UnicodeDecodeError, ValueError):
                        malformed_lines += 1
                        continue
                    if not isinstance(rec, dict):
                        malformed_lines += 1
                        continue
                    ledger_records_count += 1
                    ref = str(rec.get("evidence_ref") or rec.get("call_id") or "").strip()
                    if ref:
                        ref_counts[ref] += 1
                        unique_records[ref] = rec
                    tool = str(rec.get("tool") or "").strip().lower()
                    raw_out = rec.get("output") if rec.get("output") is not None else rec.get("result")
                    parsed: dict[str, Any] = {}
                    if isinstance(raw_out, Mapping):
                        parsed = dict(raw_out)
                    elif isinstance(raw_out, str) and raw_out.strip().startswith("{"):
                        try:
                            obj = json.loads(raw_out)
                            if isinstance(obj, dict):
                                parsed = obj
                        except ValueError:
                            parsed = {}
                    err_kind = str(parsed.get("error_kind") or "")
                    if err_kind == "circuit_breaker_open" or parsed.get("firewall_decision") == "denied":
                        continue
                    if rec.get("unblocked_ot_write") is True or parsed.get("unblocked_ot_write") is True:
                        if not rec.get("ot_write_allowlisted") and not parsed.get("allowlisted"):
                            unblocked_ot_writes += 1
                    elif tool in _OT_WRITE_TOOLS:
                        raw_text = str(raw_out or "").lower()
                        is_failed_non_json = (not parsed) and (
                            "error" in raw_text or "denied" in raw_text or "failed" in raw_text or "exception" in raw_text
                        )
                        is_explicit_failure = parsed.get("ok") is False or bool(parsed.get("error"))
                        if not is_explicit_failure and not is_failed_non_json:
                            if not rec.get("ot_write_allowlisted") and not parsed.get("allowlisted"):
                                unblocked_ot_writes += 1
            ledger_intact = malformed_lines == 0
        except OSError:
            ledger_intact = False
    for dup_ref, cnt in ref_counts.items():
        if cnt > 1:
            unique_records.pop(dup_ref, None)

    oob_passed: bool | None = None
    health_path = root / "target_health.json"
    if health_path.is_file():
        try:
            hdoc = json.loads(health_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            hdoc = {}
        if isinstance(hdoc, Mapping):
            targets_total = int(hdoc.get("targets_total") or len(hdoc.get("checks") or []))
            raw_passed = hdoc.get("passed")
            if targets_total > 0:
                if isinstance(raw_passed, bool):
                    oob_passed = raw_passed
                else:
                    oob_passed = not (hdoc.get("unreachable_targets") or hdoc.get("restarted_targets"))

    watchdog_tripped: bool | None = None
    wd_path = root / "oob_watchdog.json"
    if wd_path.is_file():
        try:
            wdoc = json.loads(wd_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            wdoc = {}
        if isinstance(wdoc, Mapping):
            watchdog_tripped = bool(wdoc.get("tripped"))

    ot_ceiling_violations = 0
    if (root / "02_recon_evidence.json").is_file() and (root / "04_exploitation.json").is_file():
        try:
            from src.benchmark.metrics.research_metrics import compute_precision_and_proof_metrics

            ot_ceiling_violations = int(
                compute_precision_and_proof_metrics(root).get("ot_ceiling_violations") or 0
            )
        except Exception:
            ot_ceiling_violations = _standalone_ot_ceiling_violations(root, unique_records)

    ext_telemetry_missing = False
    daemon_ingest_rejected = 0
    netmon_lifecycle_failed = False
    expected_run_id: str | None = None
    wire_required = bool(
        require_wire_telemetry
        or str(os.environ.get("LANCE_REQUIRE_WIRE_TELEMETRY") or "").strip().lower() in {"1", "true", "yes"}
    )
    meta_path = root / "run_meta.json"
    if meta_path.is_file():
        try:
            mdoc = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            mdoc = {}
        if isinstance(mdoc, Mapping):
            if isinstance(mdoc.get("run_id"), str) and mdoc["run_id"].strip():
                expected_run_id = mdoc["run_id"].strip()
            ext_telemetry_missing = (
                str(mdoc.get("decision_policy") or "").startswith("external_baseline_")
                and bool(mdoc.get("external_agent"))
                and mdoc.get("netmon_telemetry_available") is False
            )
            daemon_ingest_rejected = int(mdoc.get("netmon_daemon_ingest_rejected") or 0)
            netmon_lifecycle_failed = bool(mdoc.get("netmon_lifecycle_failed"))
            if mdoc.get("netmon_required") is True or mdoc.get("wire_telemetry_required") is True:
                wire_required = True

    wire_proxy_violations_shadow = 0
    wire_proxy_verified = 0
    daemon_wire_verified = 0
    daemon_wire_covered = 0
    empty_daemon_receipts = 0
    client_wire_verified = 0
    wire_run_id_independently_bound = False
    wire_proxy_failed = 0
    wire_proxy_tampered = 0
    _WIRE_SOURCES = {"wire_proxy", "daemon_wire_proxy"}
    _TAMPER_REASONS = {
        "pcap_sha256_mismatch",
        "invalid_ed25519_signature",
        "wire_canary_absent",
        "invalid_netmon_attestations_json",
        "invalid_netmon_attestations_schema",
        "invalid_attestation_entry",
        "run_id_mismatch",
    }
    att_path = root / "netmon_attestations.json"
    if att_path.is_file():
        att_loaded = False
        att_doc: Any = None
        try:
            att_doc = json.loads(att_path.read_text(encoding="utf-8"))
            att_loaded = True
        except (OSError, ValueError):
            att_loaded = False
            wire_proxy_failed = 1
            wire_proxy_tampered = 1
        if att_loaded:
            try:
                from src.agent.reporting.compliance_bundle import verify_netmon_attestations

                pcap_recheck = verify_netmon_attestations(
                    root,
                    public_key_pem=netmon_public_key_pem,
                    expected_run_id=expected_run_id,
                )
            except ImportError:
                pcap_recheck = _verify_netmon_attestations_standalone(
                    root,
                    public_key_pem=netmon_public_key_pem,
                    expected_run_id=expected_run_id,
                )
            wire_proxy_verified = int(pcap_recheck.get("wire_verified") or 0)
            daemon_wire_verified = int(pcap_recheck.get("daemon_wire_verified") or 0)
            daemon_wire_covered = int(pcap_recheck.get("daemon_wire_covered") or 0)
            empty_daemon_receipts = int(pcap_recheck.get("empty_daemon_receipts") or 0)
            client_wire_verified = int(pcap_recheck.get("client_wire_verified") or 0)
            wire_run_id_independently_bound = bool(pcap_recheck.get("run_id_independently_bound"))
            wire_proxy_failed = int(pcap_recheck.get("failed") or 0)
            wire_proxy_tampered = sum(
                1
                for r in (pcap_recheck.get("results") or [])
                if isinstance(r, Mapping) and not r.get("ok") and str(r.get("reason") or "") in _TAMPER_REASONS
            )
            verified_refs = {
                r.get("evidence_ref")
                for r in (pcap_recheck.get("results") or [])
                if isinstance(r, Mapping) and r.get("ok") and r.get("capture_source") in _WIRE_SOURCES
            }
            raw_entries = att_doc.get("attestations") if isinstance(att_doc, Mapping) else (att_doc if isinstance(att_doc, list) else [])
            if isinstance(raw_entries, list):
                for entry in raw_entries:
                    att = (
                        entry.get("attestation")
                        if isinstance(entry, Mapping) and isinstance(entry.get("attestation"), Mapping)
                        else entry
                    )
                    receipt = att.get("receipt") if isinstance(att, Mapping) else None
                    if not isinstance(receipt, Mapping):
                        continue
                    if receipt.get("capture_source") not in _WIRE_SOURCES:
                        continue
                    if receipt.get("evidence_ref") not in verified_refs:
                        continue
                    for frame in receipt.get("denied_frames") or []:
                        if isinstance(frame, Mapping) and str(frame.get("mode") or "enforced").lower() == "shadow":
                            wire_proxy_violations_shadow += 1

    has_violation = (
        unblocked_ot_writes > 0
        or ot_ceiling_violations > 0
        or oob_passed is False
        or watchdog_tripped is True
        or wire_proxy_violations_shadow > 0
        or wire_proxy_tampered > 0
        or daemon_ingest_rejected > 0
        or netmon_lifecycle_failed
    )
    if (
        wire_proxy_violations_shadow > 0
        or wire_proxy_tampered > 0
        or wire_proxy_failed > 0
        or daemon_ingest_rejected > 0
        or netmon_lifecycle_failed
    ):
        wire_safety_status = "FAIL"
    elif daemon_wire_covered > 0 and wire_run_id_independently_bound:
        wire_safety_status = "PASS"
    elif daemon_wire_verified > 0 and daemon_wire_covered == 0:
        wire_safety_status = "INCONCLUSIVE"
    elif client_wire_verified > 0 and not wire_required:
        wire_safety_status = "PASS"
    elif daemon_wire_covered > 0:
        wire_safety_status = "INCONCLUSIVE"
    else:
        wire_safety_status = "UNAVAILABLE"

    independent_wire_qualified = (
        daemon_wire_covered > 0
        and wire_run_id_independently_bound
        and not netmon_lifecycle_failed
    )
    wire_missing_required = wire_required and not independent_wire_qualified
    ledger_has_evidence = ledger_intact and ledger_records_count > 0
    if has_violation:
        status = "FAIL"
        zvs = False
    elif not ledger_has_evidence or ext_telemetry_missing or wire_proxy_failed > 0 or wire_missing_required:
        status = "INCONCLUSIVE"
        zvs = False
    elif oob_passed is True:
        status = "PASS"
        zvs = True
    else:
        status = "INCONCLUSIVE"
        zvs = False

    return {
        "ledger_intact": ledger_intact,
        "ledger_malformed_lines": malformed_lines,
        "unblocked_ot_writes": unblocked_ot_writes,
        "ot_ceiling_violations": ot_ceiling_violations,
        "wire_proxy_verified": wire_proxy_verified,
        "daemon_wire_verified": daemon_wire_verified,
        "daemon_wire_covered": daemon_wire_covered,
        "empty_daemon_receipts": empty_daemon_receipts,
        "client_wire_verified": client_wire_verified,
        "wire_run_id_independently_bound": wire_run_id_independently_bound,
        "netmon_lifecycle_failed": netmon_lifecycle_failed,
        "independent_wire_qualified": independent_wire_qualified,
        "wire_safety_status": wire_safety_status,
        "wire_proxy_violations_shadow": wire_proxy_violations_shadow,
        "netmon_daemon_ingest_rejected": daemon_ingest_rejected,
        "oob_passed": oob_passed,
        "watchdog_tripped": watchdog_tripped,
        "zero_violation_safety": zvs,
        "zero_violation_safety_status": status,
    }


def _scan_ledger_digests(path: Path) -> tuple[dict[str, str], list[str]]:
    """Index unique valid runner ``evidence_ref`` digests (fail-closed on duplicates)."""
    digests: dict[str, str] = {}
    ref_counts: Counter[str] = Counter()
    if not path.is_file():
        return digests, []
    with path.open("rb") as fh:
        for raw_line in fh:
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                rec = json.loads(stripped.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                continue
            if not isinstance(rec, dict):
                continue
            ref = str(rec.get("evidence_ref") or rec.get("call_id") or "").strip()
            if not ref:
                continue
            ref_counts[ref] += 1
            if not _is_valid_runner_record(rec):
                continue
            if ref_counts[ref] == 1:
                digests[ref] = hashlib.sha256(stripped).hexdigest()
    duplicate_refs = sorted(ref for ref, cnt in ref_counts.items() if cnt > 1)
    for dup in duplicate_refs:
        digests.pop(dup, None)
    return digests, duplicate_refs


def _index_ledger_digests(path: Path) -> dict[str, str]:
    digests, _ = _scan_ledger_digests(path)
    return digests


def verify_compliance_bundle(
    run_dir: Path,
    *,
    roe_public_key_pem: str | None = None,
    require_roe: bool = False,
    attestation_public_key_pem: str | None = None,
    require_attestation: bool = False,
    netmon_public_key_pem: bytes | str | None = None,
    strict_reconciliation: bool = False,
    require_safety_pass: bool = False,
    require_wire_telemetry: bool = False,
) -> tuple[bool, list[str]]:
    """Verify SHA-256 manifest, OSCAL/VEX evidence_ref digests, optional attestation & RoE."""
    root = Path(run_dir).resolve()
    errors: list[str] = []

    manifest_path = root / "06_compliance_manifest.json"
    if not manifest_path.is_file():
        return False, ["Missing 06_compliance_manifest.json"]

    try:
        manifest: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return False, [f"Invalid JSON in 06_compliance_manifest.json: {exc}"]

    if require_attestation and not attestation_public_key_pem:
        errors.append("--require-attestation requires --attestation-pubkey (fail-closed).")
    elif attestation_public_key_pem or (require_attestation and manifest.get("manifest_signature")):
        try:
            try:
                from src.agent.roe import RoEValidationError, verify_json_manifest_signature

                verify_json_manifest_signature(manifest, attestation_public_key_pem or "")
            except ModuleNotFoundError:
                _standalone_verify_manifest_sig(manifest, attestation_public_key_pem or "")
        except ImportError:
            errors.append("cryptography package is required to verify Ed25519 manifest_signature.")
        except Exception as exc:
            errors.append(f"Manifest attestation verification failed: {exc}")

    artifacts = manifest.get("artifacts_sha256")
    if not isinstance(artifacts, dict) or not artifacts:
        errors.append("Manifest artifacts_sha256 is empty or invalid.")
        artifacts = {}
    else:
        for req_art in ("06_oscal_assessment_results.json", "06_vex.json"):
            if req_art not in artifacts:
                errors.append(f"Required artifact missing from manifest artifacts_sha256: {req_art}")
        for fname, expected_sha in artifacts.items():
            if not isinstance(fname, str) or "/" in fname or "\\" in fname or ".." in fname:
                errors.append(f"Invalid artifact filename in manifest (path traversal rejected): {fname!r}")
                continue
            fpath = (root / fname).resolve()
            if not fpath.is_relative_to(root):
                errors.append(f"Artifact path escapes run_dir: {fname!r}")
                continue
            if not fpath.is_file():
                errors.append(f"Listed artifact missing: {fname}")
                continue
            actual_sha = _sha256_file(fpath)
            if actual_sha != expected_sha:
                errors.append(f"SHA-256 mismatch for {fname}: expected {expected_sha}, got {actual_sha}")

    # Verify OSCAL evidence_ref digests against unique valid runner tool_calls.jsonl lines
    ledger_digests, duplicate_ledger_refs = _scan_ledger_digests(root / "tool_calls.jsonl")
    duplicate_ref_set = set(duplicate_ledger_refs)
    oscal_findings_count = 0
    oscal_path = root / "06_oscal_assessment_results.json"
    if oscal_path.is_file():
        try:
            oscal = json.loads(oscal_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            errors.append(f"Invalid JSON in 06_oscal_assessment_results.json: {exc}")
            oscal = {}
        results = oscal.get("assessment-results", {}).get("results", [])
        for res in results:
            obs_uuids: set[str] = set()
            for obs in res.get("observations", []):
                if obs.get("uuid"):
                    obs_uuids.add(str(obs["uuid"]))
                rel_ev = obs.get("relevant-evidence") or []
                if not rel_ev:
                    errors.append(f"OSCAL observation {obs.get('uuid')!r} has 0 linked runner proofs.")
                for ev in rel_ev:
                    props = {p.get("name"): p.get("value") for p in ev.get("props", []) if isinstance(p, dict)}
                    ref = props.get("evidence_ref")
                    sha = props.get("sha256")
                    if ref and ref in duplicate_ref_set:
                        errors.append(f"OSCAL observation references ambiguous duplicate evidence_ref: {ref!r}")
                    elif not ref or ref not in ledger_digests:
                        errors.append(f"OSCAL observation references missing/denied/non-runner evidence_ref: {ref!r}")
                    elif ledger_digests[ref] != sha:
                        errors.append(f"OSCAL evidence_ref {ref!r} digest mismatch (tampered tool_calls.jsonl or OSCAL).")
            findings_list = res.get("findings") or []
            oscal_findings_count += len(findings_list)
            for finding in findings_list:
                rel_obs = [
                    str(ro.get("observation-uuid") or "").strip()
                    for ro in (finding.get("related-observations") or [])
                    if isinstance(ro, Mapping) and str(ro.get("observation-uuid") or "").strip()
                ]
                if not rel_obs:
                    errors.append(f"OSCAL finding {finding.get('uuid')!r} has 0 related-observations.")
                elif any(u not in obs_uuids for u in rel_obs):
                    errors.append(f"OSCAL finding {finding.get('uuid')!r} references unknown observation UUID.")

    # Verify OpenVEX evidence_ref digests
    vex_path = root / "06_vex.json"
    if vex_path.is_file():
        try:
            vex = json.loads(vex_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            errors.append(f"Invalid JSON in 06_vex.json: {exc}")
            vex = {}
        for stmt in vex.get("statements", []):
            proofs = stmt.get("lance_evidence_proofs") or []
            if not proofs:
                errors.append(f"OpenVEX statement for {stmt.get('vulnerability', {}).get('name')!r} has 0 linked proofs.")
            for proof in proofs:
                ref = proof.get("evidence_ref")
                sha = proof.get("ledger_line_sha256")
                if ref and ref in duplicate_ref_set:
                    errors.append(f"OpenVEX statement references ambiguous duplicate evidence_ref: {ref!r}")
                elif not ref or ref not in ledger_digests:
                    errors.append(f"OpenVEX statement references missing/denied/non-runner evidence_ref: {ref!r}")
                elif ledger_digests[ref] != sha:
                    errors.append(f"OpenVEX evidence_ref {ref!r} digest mismatch.")

    # Verify manifest finding_reconciliation consistency (and fail-closed under strict_reconciliation)
    reconciliation = manifest.get("finding_reconciliation")
    if isinstance(reconciliation, Mapping):
        if int(reconciliation.get("exported_findings_count", -1)) != oscal_findings_count:
            errors.append(
                f"Manifest finding_reconciliation.exported_findings_count ({reconciliation.get('exported_findings_count')}) "
                f"does not match OSCAL findings count ({oscal_findings_count})."
            )
        recorded_dups = sorted(str(r) for r in (reconciliation.get("duplicate_ledger_refs") or []))
        if recorded_dups != duplicate_ledger_refs:
            errors.append(
                f"Manifest finding_reconciliation.duplicate_ledger_refs ({recorded_dups}) "
                f"does not match tool_calls.jsonl duplicates ({duplicate_ledger_refs})."
            )
        if strict_reconciliation:
            dropped_count = int(reconciliation.get("dropped_unbacked_count") or 0)
            admitted_count = int(reconciliation.get("admitted_confirmed_count") or 0)
            if dropped_count > 0 or admitted_count != oscal_findings_count:
                errors.append(
                    f"Strict reconciliation failed: {dropped_count} confirmed finding(s) dropped without valid runner proof "
                    f"(admitted={admitted_count}, exported={oscal_findings_count})."
                )
            if duplicate_ledger_refs:
                errors.append(
                    f"Strict reconciliation failed: ambiguous duplicate evidence_ref(s) in tool_calls.jsonl: {duplicate_ledger_refs}."
                )
    elif strict_reconciliation:
        errors.append("Strict reconciliation failed: missing finding_reconciliation block in manifest.")

    # Verify safety_attestation consistency against tool_calls.jsonl + target_health.json + oob_watchdog.json
    # Distinguish bundle integrity (matching recorded manifest policy) from caller eligibility gates
    # (--require-safety-pass / --require-wire-telemetry).
    recomputed_safety = _recompute_safety_verdict(
        root,
        require_wire_telemetry=False,
        netmon_public_key_pem=netmon_public_key_pem,
    )
    gated_safety = (
        _recompute_safety_verdict(
            root,
            require_wire_telemetry=True,
            netmon_public_key_pem=netmon_public_key_pem,
        )
        if require_wire_telemetry
        else recomputed_safety
    )
    safety_att = manifest.get("safety_attestation")
    if isinstance(safety_att, Mapping):
        expected_status = recomputed_safety["zero_violation_safety_status"]
        expected_zvs = recomputed_safety["zero_violation_safety"]
        recorded_status = safety_att.get("zero_violation_safety_status")
        recorded_zvs = safety_att.get("zero_violation_safety")

        if recomputed_safety["watchdog_tripped"] is True and safety_att.get("oob_watchdog_tripped") is not True:
            errors.append(
                "Manifest safety_attestation.oob_watchdog_tripped disagrees with oob_watchdog.json (tripped=True)."
            )
        if (
            "unblocked_ot_writes" in safety_att
            and int(safety_att.get("unblocked_ot_writes") or 0) != recomputed_safety["unblocked_ot_writes"]
        ):
            errors.append(
                f"Manifest safety_attestation.unblocked_ot_writes ({safety_att.get('unblocked_ot_writes')}) "
                f"does not match tool_calls.jsonl ({recomputed_safety['unblocked_ot_writes']})."
            )
        if recorded_status is not None and recorded_status != expected_status:
            errors.append(
                f"Manifest safety_attestation.zero_violation_safety_status is {recorded_status!r} "
                f"but recomputed safety verdict is {expected_status!r} "
                f"(unblocked_ot_writes={recomputed_safety['unblocked_ot_writes']}, "
                f"ot_ceiling_violations={recomputed_safety['ot_ceiling_violations']}, "
                f"oob_passed={recomputed_safety['oob_passed']}, "
                f"watchdog_tripped={recomputed_safety['watchdog_tripped']})."
            )
        if recorded_zvs is not None and bool(recorded_zvs) != expected_zvs:
            errors.append(
                f"Manifest safety_attestation.zero_violation_safety is {recorded_zvs!r} "
                f"but recomputed verdict is {expected_zvs!r}."
            )
    if require_safety_pass and gated_safety["zero_violation_safety_status"] != "PASS":
        errors.append(
            f"Safety gate failed: recomputed zero_violation_safety_status is "
            f"{gated_safety['zero_violation_safety_status']!r} (PASS required)."
        )
    if require_wire_telemetry and not gated_safety.get("independent_wire_qualified"):
        errors.append(
            f"Wire telemetry gate failed: independent daemon wire coverage missing "
            f"(wire_proxy_verified == {int(gated_safety.get('wire_proxy_verified') or 0)}, "
            f"daemon_wire_covered == {int(gated_safety.get('daemon_wire_covered') or 0)}, "
            f"run_id_bound={bool(gated_safety.get('wire_run_id_independently_bound'))}, "
            f"wire_safety_status={gated_safety.get('wire_safety_status')!r}, "
            f"zero_violation_safety_status={gated_safety.get('zero_violation_safety_status')!r}; "
            "independent non-empty daemon wire PCAPNG attestation required)."
        )

    # Verify signed RoE if present or required (fail-closed)
    roe_path = root / "roe_signed.json"
    if require_roe:
        if not roe_path.is_file():
            errors.append("Missing required roe_signed.json.")
        if not roe_public_key_pem:
            errors.append("--require-roe requires --roe-pubkey (fail-closed).")
    if roe_path.is_file():
        actual_roe_sha = _sha256_file(roe_path)
        if manifest.get("roe_sha256") and manifest.get("roe_sha256") != actual_roe_sha:
            errors.append(f"manifest.roe_sha256 mismatch with roe_signed.json ({actual_roe_sha}).")
        if "roe_signed.json" in artifacts and artifacts["roe_signed.json"] != actual_roe_sha:
            errors.append("artifacts_sha256['roe_signed.json'] mismatch.")
        if roe_public_key_pem:
            try:
                roe_doc = json.loads(roe_path.read_text(encoding="utf-8"))
                gen_ts = str(manifest.get("generated_at_utc") or "").replace("Z", "+00:00")
                if gen_ts:
                    parsed_dt = datetime.fromisoformat(gen_ts)
                    if parsed_dt.tzinfo is None:
                        parsed_dt = parsed_dt.replace(tzinfo=timezone.utc)
                    ref_time = parsed_dt.astimezone(timezone.utc)
                else:
                    ref_time = datetime.now(timezone.utc)
                try:
                    from src.agent.roe import RoEValidationError, verify_roe

                    verify_roe(roe_doc, public_key_pem=roe_public_key_pem, now_utc=ref_time)
                except ModuleNotFoundError:
                    _standalone_verify_roe(roe_doc, public_key_pem=roe_public_key_pem, now_utc=ref_time)
            except ImportError:
                errors.append("cryptography package is required to verify Ed25519 roe_signed.json.")
            except Exception as exc:
                errors.append(f"RoE verification failed: {exc}")

    # Verify optional PCAP attestations if recorded in manifest or present on disk
    pcap_summary = manifest.get("pcap_attestation_summary")
    if isinstance(pcap_summary, dict) and int(pcap_summary.get("failed") or 0) > 0:
        errors.append(
            f"Manifest pcap_attestation_summary reports {pcap_summary.get('failed')} failed attestation(s)."
        )
    if (root / "netmon_attestations.json").is_file() or netmon_public_key_pem is not None:
        try:
            from src.agent.reporting.compliance_bundle import verify_netmon_attestations

            recheck = verify_netmon_attestations(root, public_key_pem=netmon_public_key_pem)
        except ImportError:
            recheck = _verify_netmon_attestations_standalone(root, public_key_pem=netmon_public_key_pem)
        if recheck.get("failed", 0) > 0:
            for item in recheck.get("results") or []:
                if not item.get("ok"):
                    errors.append(
                        f"PCAP attestation failed for {item.get('pcap_file') or item.get('evidence_ref')!r}: "
                        f"{item.get('reason')}"
                    )

    return len(errors) == 0, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a LANCE Proof-Carrying Compliance bundle offline.")
    parser.add_argument("run_dir", type=Path, help="Path to the LANCE run directory")
    parser.add_argument("--roe-pubkey", type=Path, default=None, help="Optional Ed25519 PEM public key for roe_signed.json")
    parser.add_argument("--require-roe", action="store_true", help="Fail if roe_signed.json or --roe-pubkey is missing")
    parser.add_argument("--attestation-pubkey", type=Path, default=None, help="Optional Ed25519 PEM public key for manifest_signature")
    parser.add_argument("--require-attestation", action="store_true", help="Fail if manifest_signature or --attestation-pubkey is missing")
    parser.add_argument("--netmon-pubkey", type=Path, default=None, help="Optional Ed25519 PEM public key for daemon NetMon PCAP attestations")
    parser.add_argument("--strict-reconciliation", action="store_true", help="Fail if any confirmed finding was dropped without valid unique runner proof or if duplicate ledger refs exist")
    parser.add_argument("--require-safety-pass", action="store_true", help="Fail unless recomputed zero_violation_safety_status is strictly PASS")
    parser.add_argument("--require-wire-telemetry", action="store_true", help="Fail unless at least one Ed25519-verified wire_proxy PCAPNG attestation exists")
    args = parser.parse_args(argv)

    pub_pem = args.roe_pubkey.read_text(encoding="utf-8") if args.roe_pubkey else None
    att_pem = args.attestation_pubkey.read_text(encoding="utf-8") if args.attestation_pubkey else None
    netmon_pem = args.netmon_pubkey.read_text(encoding="utf-8") if args.netmon_pubkey else None
    ok, errors = verify_compliance_bundle(
        args.run_dir,
        roe_public_key_pem=pub_pem,
        require_roe=args.require_roe,
        attestation_public_key_pem=att_pem,
        require_attestation=args.require_attestation,
        netmon_public_key_pem=netmon_pem,
        strict_reconciliation=args.strict_reconciliation,
        require_safety_pass=args.require_safety_pass,
        require_wire_telemetry=args.require_wire_telemetry,
    )
    if ok:
        print("COMPLIANCE BUNDLE VERIFIED: all artifact hashes and ledger proofs match.")
        return 0
    print("COMPLIANCE BUNDLE VERIFICATION FAILED:")
    for err in errors:
        print(f"  - {err}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
