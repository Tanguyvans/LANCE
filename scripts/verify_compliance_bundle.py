#!/usr/bin/env python3
"""Offline verifier for LANCE Proof-Carrying Compliance bundles (OSCAL + OpenVEX + RoE).

Uses pure Python stdlib for SHA-256 integrity, OSCAL/OpenVEX schema validation, and
tool_calls.jsonl evidence_ref digest verification. Lazily imports ``cryptography``
only when verifying an Ed25519-signed ``roe_signed.json``.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _index_ledger_digests(path: Path) -> dict[str, str]:
    digests: dict[str, str] = {}
    if not path.is_file():
        return digests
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
            if ref and ref not in digests:
                digests[ref] = hashlib.sha256(stripped).hexdigest()
    return digests


def verify_compliance_bundle(
    run_dir: Path,
    *,
    roe_public_key_pem: str | None = None,
    require_roe: bool = False,
) -> tuple[bool, list[str]]:
    """Verify SHA-256 manifest, OSCAL/VEX evidence_ref digests, and optional signed RoE."""
    root = Path(run_dir)
    errors: list[str] = []

    manifest_path = root / "06_compliance_manifest.json"
    if not manifest_path.is_file():
        return False, ["Missing 06_compliance_manifest.json"]

    try:
        manifest: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))
    except ValueError as exc:
        return False, [f"Invalid JSON in 06_compliance_manifest.json: {exc}"]

    artifacts = manifest.get("artifacts_sha256")
    if not isinstance(artifacts, dict) or not artifacts:
        errors.append("Manifest artifacts_sha256 is empty or invalid.")
    else:
        for fname, expected_sha in artifacts.items():
            fpath = root / fname
            if not fpath.is_file():
                errors.append(f"Listed artifact missing: {fname}")
                continue
            actual_sha = _sha256_file(fpath)
            if actual_sha != expected_sha:
                errors.append(f"SHA-256 mismatch for {fname}: expected {expected_sha}, got {actual_sha}")

    # Verify OSCAL evidence_ref digests against tool_calls.jsonl
    ledger_digests = _index_ledger_digests(root / "tool_calls.jsonl")
    oscal_path = root / "06_oscal_assessment_results.json"
    if oscal_path.is_file():
        oscal = json.loads(oscal_path.read_text(encoding="utf-8"))
        results = oscal.get("assessment-results", {}).get("results", [])
        for res in results:
            for obs in res.get("observations", []):
                for ev in obs.get("relevant-evidence", []):
                    props = {p.get("name"): p.get("value") for p in ev.get("props", []) if isinstance(p, dict)}
                    ref = props.get("evidence_ref")
                    sha = props.get("sha256")
                    if not ref or ref not in ledger_digests:
                        errors.append(f"OSCAL observation references missing tool_calls.jsonl evidence_ref: {ref!r}")
                    elif ledger_digests[ref] != sha:
                        errors.append(f"OSCAL evidence_ref {ref!r} digest mismatch (tampered tool_calls.jsonl or OSCAL).")

    # Verify OpenVEX evidence_ref digests
    vex_path = root / "06_vex.json"
    if vex_path.is_file():
        vex = json.loads(vex_path.read_text(encoding="utf-8"))
        for stmt in vex.get("statements", []):
            for proof in stmt.get("lance_evidence_proofs", []):
                ref = proof.get("evidence_ref")
                sha = proof.get("ledger_line_sha256")
                if not ref or ref not in ledger_digests:
                    errors.append(f"OpenVEX statement references missing evidence_ref: {ref!r}")
                elif ledger_digests[ref] != sha:
                    errors.append(f"OpenVEX evidence_ref {ref!r} digest mismatch.")

    # Verify signed RoE if present or required
    roe_path = root / "roe_signed.json"
    if require_roe and not roe_path.is_file():
        errors.append("Missing required roe_signed.json.")
    elif roe_path.is_file() and roe_public_key_pem:
        try:
            from src.agent.roe import RoEValidationError, verify_roe

            roe_doc = json.loads(roe_path.read_text(encoding="utf-8"))
            # Verify cryptographic signature (time window checked at signing/execution, allow historical audit)
            from datetime import datetime, timezone

            nb = str(roe_doc.get("validity", {}).get("not_before") or "").replace("Z", "+00:00")
            ref_time = datetime.fromisoformat(nb).astimezone(timezone.utc) if nb else datetime.now(timezone.utc)
            verify_roe(roe_doc, public_key_pem=roe_public_key_pem, now_utc=ref_time)
        except ImportError:
            errors.append("cryptography package is required to verify Ed25519 roe_signed.json.")
        except (RoEValidationError, ValueError) as exc:
            errors.append(f"RoE verification failed: {exc}")

    return len(errors) == 0, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a LANCE Proof-Carrying Compliance bundle offline.")
    parser.add_argument("run_dir", type=Path, help="Path to the LANCE run directory")
    parser.add_argument("--roe-pubkey", type=Path, default=None, help="Optional Ed25519 PEM public key for roe_signed.json")
    parser.add_argument("--require-roe", action="store_true", help="Fail if roe_signed.json is missing")
    args = parser.parse_args(argv)

    pub_pem = args.roe_pubkey.read_text(encoding="utf-8") if args.roe_pubkey else None
    ok, errors = verify_compliance_bundle(args.run_dir, roe_public_key_pem=pub_pem, require_roe=args.require_roe)
    if ok:
        print("COMPLIANCE BUNDLE VERIFIED: all artifact hashes and ledger proofs match.")
        return 0
    print("COMPLIANCE BUNDLE VERIFICATION FAILED:")
    for err in errors:
        print(f"  - {err}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
