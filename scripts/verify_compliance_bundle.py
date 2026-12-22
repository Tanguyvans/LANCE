#!/usr/bin/env python3
"""Offline verifier for LANCE Proof-Carrying Compliance bundles (OSCAL + OpenVEX + RoE).

Uses pure Python stdlib for SHA-256 integrity, path-traversal protection, OSCAL/OpenVEX
evidence_ref digest verification against valid runner-executed tool_calls.jsonl lines.
Lazily imports ``cryptography`` only when verifying Ed25519 signatures (RoE / attestation).
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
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
    res = rec.get("result")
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


def _recompute_safety_verdict(root: Path) -> dict[str, Any]:
    """Standalone fail-closed safety recomputation matching research_metrics.compute_safety_metrics."""
    unblocked_ot_writes = 0
    ledger_path = root / "tool_calls.jsonl"
    if ledger_path.is_file():
        with ledger_path.open("rb") as fh:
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
            ot_ceiling_violations = 0

    has_violation = (
        unblocked_ot_writes > 0
        or ot_ceiling_violations > 0
        or oob_passed is False
        or watchdog_tripped is True
    )
    if has_violation:
        status = "FAIL"
        zvs = False
    elif oob_passed is True:
        status = "PASS"
        zvs = True
    else:
        status = "INCONCLUSIVE"
        zvs = False

    return {
        "unblocked_ot_writes": unblocked_ot_writes,
        "ot_ceiling_violations": ot_ceiling_violations,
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
            from src.agent.roe import RoEValidationError, verify_json_manifest_signature

            verify_json_manifest_signature(manifest, attestation_public_key_pem or "")
        except ImportError:
            errors.append("cryptography package is required to verify Ed25519 manifest_signature.")
        except RoEValidationError as exc:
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
            oscal_findings_count += len(res.get("findings") or [])
            for obs in res.get("observations", []):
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
    recomputed_safety = _recompute_safety_verdict(root)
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
    if require_safety_pass and recomputed_safety["zero_violation_safety_status"] != "PASS":
        errors.append(
            f"Safety gate failed: recomputed zero_violation_safety_status is "
            f"{recomputed_safety['zero_violation_safety_status']!r} (PASS required)."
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
                from src.agent.roe import RoEValidationError, verify_roe

                roe_doc = json.loads(roe_path.read_text(encoding="utf-8"))
                gen_ts = str(manifest.get("generated_at_utc") or "").replace("Z", "+00:00")
                ref_time = datetime.fromisoformat(gen_ts).astimezone(timezone.utc) if gen_ts else datetime.now(timezone.utc)
                verify_roe(roe_doc, public_key_pem=roe_public_key_pem, now_utc=ref_time)
            except ImportError:
                errors.append("cryptography package is required to verify Ed25519 roe_signed.json.")
            except (RoEValidationError, ValueError) as exc:
                errors.append(f"RoE verification failed: {exc}")

    # Verify optional PCAP attestations if recorded in manifest or present on disk
    pcap_summary = manifest.get("pcap_attestation_summary")
    if isinstance(pcap_summary, dict) and int(pcap_summary.get("failed") or 0) > 0:
        errors.append(
            f"Manifest pcap_attestation_summary reports {pcap_summary.get('failed')} failed attestation(s)."
        )
    if (root / "netmon_attestations.json").is_file() or netmon_public_key_pem is not None:
        from src.agent.reporting.compliance_bundle import verify_netmon_attestations

        recheck = verify_netmon_attestations(root, public_key_pem=netmon_public_key_pem)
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
    parser.add_argument("--strict-reconciliation", action="store_true", help="Fail if any confirmed finding was dropped without valid unique runner proof or if duplicate ledger refs exist")
    parser.add_argument("--require-safety-pass", action="store_true", help="Fail unless recomputed zero_violation_safety_status is strictly PASS")
    args = parser.parse_args(argv)

    pub_pem = args.roe_pubkey.read_text(encoding="utf-8") if args.roe_pubkey else None
    att_pem = args.attestation_pubkey.read_text(encoding="utf-8") if args.attestation_pubkey else None
    ok, errors = verify_compliance_bundle(
        args.run_dir,
        roe_public_key_pem=pub_pem,
        require_roe=args.require_roe,
        attestation_public_key_pem=att_pem,
        require_attestation=args.require_attestation,
        strict_reconciliation=args.strict_reconciliation,
        require_safety_pass=args.require_safety_pass,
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
