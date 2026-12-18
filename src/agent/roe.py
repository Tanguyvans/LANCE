"""Executable cryptographically signed Rules of Engagement (RoE, Ed25519).

Implements schema ``lance-roe/1.0``:
- Canonical JSON payload serialization (sorted keys, compact UTF-8) signed with Ed25519.
- Fail-closed verification of signature, UTC validity window (``not_before`` / ``not_after``),
  CIDR scope inclusion, excluded IPs, and forbidden tools.
- Immutable archival into ``<run_dir>/roe_signed.json`` with SHA-256 digest for ``run_meta.json``.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

ROE_SCHEMA_VERSION = "lance-roe/1.0"
ROE_FILENAME = "roe_signed.json"


class RoEValidationError(ValueError):
    """Raised when a signed RoE document fails cryptographic or policy validation."""


def _canonical_payload_bytes(doc: Mapping[str, Any]) -> bytes:
    """Serialize RoE payload deterministically (excluding the detached ``signature`` field)."""
    payload = {k: v for k, v in doc.items() if k != "signature"}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _parse_utc(ts: str, field: str) -> datetime:
    raw = str(ts or "").strip()
    if not raw:
        raise RoEValidationError(f"Missing required timestamp field '{field}'.")
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise RoEValidationError(f"Invalid ISO-8601 timestamp in '{field}': {ts!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _archived_doc_bytes(doc: Mapping[str, Any]) -> bytes:
    """Canonical archived representation used consistently for roe_sha256."""
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def sign_json_manifest(
    manifest: Mapping[str, Any],
    private_key_pem: str | bytes,
    *,
    key_id: str | None = None,
) -> dict[str, Any]:
    """Attach a detached Ed25519 ``manifest_signature`` to a compliance manifest."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    pem_bytes = private_key_pem.encode("utf-8") if isinstance(private_key_pem, str) else private_key_pem
    try:
        priv = serialization.load_pem_private_key(pem_bytes, password=None)
    except Exception as exc:
        raise RoEValidationError(f"Invalid Ed25519 private key PEM: {exc}") from exc
    if not isinstance(priv, Ed25519PrivateKey):
        raise RoEValidationError("Attestation key must be an Ed25519 private key.")

    doc = {k: v for k, v in manifest.items() if k != "manifest_signature"}
    canonical = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    sig_bytes = priv.sign(canonical)
    pub_der = priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    derived_key_id = key_id or f"ed25519:sha256:{hashlib.sha256(pub_der).hexdigest()[:16]}"
    doc["manifest_signature"] = {
        "algorithm": "Ed25519",
        "key_id": derived_key_id,
        "value_b64": base64.b64encode(sig_bytes).decode("ascii"),
    }
    return doc


def verify_json_manifest_signature(
    manifest: Mapping[str, Any],
    public_key_pem: str | bytes,
) -> None:
    """Verify the Ed25519 ``manifest_signature`` block of a compliance manifest."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    sig_block = manifest.get("manifest_signature")
    if not isinstance(sig_block, Mapping) or sig_block.get("algorithm") != "Ed25519":
        raise RoEValidationError("Missing or non-Ed25519 manifest_signature block.")
    raw_b64 = str(sig_block.get("value_b64") or "").strip()
    if not raw_b64:
        raise RoEValidationError("Missing manifest_signature.value_b64.")
    try:
        sig_bytes = base64.b64decode(raw_b64, validate=True)
    except Exception as exc:
        raise RoEValidationError("Invalid base64 in manifest_signature.value_b64.") from exc

    pem_bytes = public_key_pem.encode("utf-8") if isinstance(public_key_pem, str) else public_key_pem
    try:
        pub = serialization.load_pem_public_key(pem_bytes)
    except Exception as exc:
        raise RoEValidationError(f"Invalid Ed25519 public key PEM: {exc}") from exc
    if not isinstance(pub, Ed25519PublicKey):
        raise RoEValidationError("Attestation public key must be an Ed25519 key.")

    payload = {k: v for k, v in manifest.items() if k != "manifest_signature"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    try:
        pub.verify(sig_bytes, canonical)
    except InvalidSignature as exc:
        raise RoEValidationError("Ed25519 compliance manifest signature verification failed.") from exc


def generate_roe_keypair() -> tuple[str, str]:
    """Generate an Ed25519 (private_pem, public_pem) keypair for signing/verifying RoEs."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return priv_pem, pub_pem


def sign_roe(
    payload: Mapping[str, Any],
    private_key_pem: str | bytes,
    *,
    key_id: str | None = None,
) -> dict[str, Any]:
    """Sign a ``lance-roe/1.0`` payload with an Ed25519 private key (PEM)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    pem_bytes = private_key_pem.encode("utf-8") if isinstance(private_key_pem, str) else private_key_pem
    try:
        priv = serialization.load_pem_private_key(pem_bytes, password=None)
    except Exception as exc:
        raise RoEValidationError(f"Invalid Ed25519 private key PEM: {exc}") from exc
    if not isinstance(priv, Ed25519PrivateKey):
        raise RoEValidationError("Private key must be an Ed25519 key.")

    doc = dict(payload)
    doc.setdefault("schema_version", ROE_SCHEMA_VERSION)
    canonical = _canonical_payload_bytes(doc)
    sig_bytes = priv.sign(canonical)
    pub_der = priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    derived_key_id = key_id or f"ed25519:sha256:{hashlib.sha256(pub_der).hexdigest()[:16]}"
    doc["signature"] = {
        "algorithm": "Ed25519",
        "key_id": derived_key_id,
        "value_b64": base64.b64encode(sig_bytes).decode("ascii"),
    }
    return doc


def load_roe_public_key_pem() -> str | None:
    """Load configured RoE Ed25519 public key PEM from environment."""
    inline = (os.environ.get("LANCE_ROE_PUBLIC_KEY") or "").strip()
    if inline:
        return inline.replace("\\n", "\n")
    key_file = (os.environ.get("LANCE_ROE_PUBLIC_KEY_FILE") or "").strip()
    if key_file:
        path = Path(key_file)
        if path.is_file():
            return path.read_text(encoding="utf-8")
    return None


def verify_roe(
    roe_doc: Mapping[str, Any] | str,
    *,
    public_key_pem: str | bytes | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Verify Ed25519 signature, schema, validity window, and scope networks (fail-closed)."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if isinstance(roe_doc, str):
        try:
            parsed = json.loads(roe_doc)
        except ValueError as exc:
            raise RoEValidationError("RoE document is not valid JSON.") from exc
        if not isinstance(parsed, Mapping):
            raise RoEValidationError("RoE JSON document must be an object.")
        doc = dict(parsed)
    elif isinstance(roe_doc, Mapping):
        doc = dict(roe_doc)
    else:
        raise RoEValidationError("RoE document must be a JSON object or string.")

    if doc.get("schema_version") != ROE_SCHEMA_VERSION:
        raise RoEValidationError(f"Unsupported RoE schema_version: {doc.get('schema_version')!r}")

    sig_block = doc.get("signature")
    if not isinstance(sig_block, Mapping) or sig_block.get("algorithm") != "Ed25519":
        raise RoEValidationError("Missing or non-Ed25519 signature block in RoE.")

    raw_b64 = str(sig_block.get("value_b64") or "").strip()
    if not raw_b64:
        raise RoEValidationError("Missing signature.value_b64 in RoE.")
    try:
        sig_bytes = base64.b64decode(raw_b64, validate=True)
    except Exception as exc:
        raise RoEValidationError("Invalid base64 encoding in signature.value_b64.") from exc

    key_pem = public_key_pem if public_key_pem is not None else load_roe_public_key_pem()
    if not key_pem:
        raise RoEValidationError("No Ed25519 public key configured (LANCE_ROE_PUBLIC_KEY / LANCE_ROE_PUBLIC_KEY_FILE).")

    pem_bytes = key_pem.encode("utf-8") if isinstance(key_pem, str) else key_pem
    try:
        pub = serialization.load_pem_public_key(pem_bytes)
    except Exception as exc:
        raise RoEValidationError(f"Invalid Ed25519 public key PEM: {exc}") from exc
    if not isinstance(pub, Ed25519PublicKey):
        raise RoEValidationError("Configured public key is not an Ed25519 key.")

    canonical = _canonical_payload_bytes(doc)
    try:
        pub.verify(sig_bytes, canonical)
    except InvalidSignature as exc:
        raise RoEValidationError("Ed25519 signature verification failed (tampered or untrusted RoE).") from exc

    validity = doc.get("validity")
    if not isinstance(validity, Mapping):
        raise RoEValidationError("Missing validity block in RoE.")
    not_before = _parse_utc(validity.get("not_before", ""), "validity.not_before")
    not_after = _parse_utc(validity.get("not_after", ""), "validity.not_after")
    if not_after <= not_before:
        raise RoEValidationError("validity.not_after must be strictly after validity.not_before.")

    now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if now < not_before:
        raise RoEValidationError(f"RoE is not yet valid (not_before={not_before.isoformat()}).")
    if now > not_after:
        raise RoEValidationError(f"RoE has expired (not_after={not_after.isoformat()}).")

    scope = doc.get("scope")
    if not isinstance(scope, Mapping):
        raise RoEValidationError("Missing scope block in RoE.")
    raw_cidrs = scope.get("allowed_cidrs") or []
    if not isinstance(raw_cidrs, list) or not raw_cidrs:
        raise RoEValidationError("RoE scope.allowed_cidrs must be a non-empty list of CIDRs.")
    allowed_cidrs: list[str] = []
    for raw in raw_cidrs:
        try:
            allowed_cidrs.append(str(ipaddress.ip_network(str(raw).strip(), strict=False)))
        except ValueError as exc:
            raise RoEValidationError(f"Invalid CIDR in RoE scope.allowed_cidrs: {raw!r}") from exc

    excluded_ips: list[str] = []
    for raw in scope.get("excluded_ips") or []:
        try:
            excluded_ips.append(str(ipaddress.ip_network(str(raw).strip(), strict=False)))
        except ValueError as exc:
            raise RoEValidationError(f"Invalid IP/CIDR in RoE scope.excluded_ips: {raw!r}") from exc

    forbidden_tools = sorted({
        str(t).strip()
        for t in (scope.get("forbidden_tools") or [])
        if str(t).strip()
    })

    return {
        "roe_id": str(doc.get("roe_id") or "").strip() or "unnamed-roe",
        "schema_version": ROE_SCHEMA_VERSION,
        "key_id": str(sig_block.get("key_id") or ""),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "allowed_cidrs": allowed_cidrs,
        "excluded_ips": excluded_ips,
        "forbidden_tools": forbidden_tools,
        "roe_sha256": hashlib.sha256(_archived_doc_bytes(doc)).hexdigest(),
        "document": doc,
    }


def validate_target_against_roe(target_network: str | None, roe_policy: Mapping[str, Any]) -> None:
    """Ensure every CIDR in ``target_network`` is a subset of ``roe_policy['allowed_cidrs']``."""
    raw = str(target_network or "").strip()
    if not raw:
        return
    allowed_nets = [ipaddress.ip_network(c, strict=False) for c in (roe_policy.get("allowed_cidrs") or [])]
    for token in raw.replace(",", " ").split():
        try:
            target_net = ipaddress.ip_network(token.strip(), strict=False)
        except ValueError as exc:
            raise RoEValidationError(f"Invalid target_network {token!r} for RoE check.") from exc
        if not any(target_net.version == net.version and target_net.subnet_of(net) for net in allowed_nets):
            raise RoEValidationError(
                f"Target network {target_net} is outside signed RoE allowed_cidrs {roe_policy.get('allowed_cidrs')}."
            )


def archive_roe(run_dir: Path, roe_policy: Mapping[str, Any]) -> dict[str, Any]:
    """Write ``roe_signed.json`` into ``run_dir`` and return run_meta fields."""
    doc = roe_policy.get("document") if isinstance(roe_policy.get("document"), Mapping) else roe_policy
    raw_bytes = _archived_doc_bytes(doc)
    out_path = Path(run_dir) / ROE_FILENAME
    out_path.write_bytes(raw_bytes)
    digest = hashlib.sha256(raw_bytes).hexdigest()
    return {
        "roe_id": roe_policy.get("roe_id"),
        "roe_sha256": digest,
        "roe_key_id": roe_policy.get("key_id"),
        "roe_not_before": roe_policy.get("not_before"),
        "roe_not_after": roe_policy.get("not_after"),
        "roe_allowed_cidrs": list(roe_policy.get("allowed_cidrs") or []),
        "roe_forbidden_tools": list(roe_policy.get("forbidden_tools") or []),
    }
