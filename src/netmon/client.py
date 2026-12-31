"""Per-run NetMon client session for Ed25519 PCAP attestation and netns command wrapping."""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import threading
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.netmon.pcap_attestation import (
    PcapAttestationWriter,
    generate_ed25519_keypair,
    verify_pcap_attestation,
)
from src.netmon.wire_capture import WireCaptureLog, resolve_wire_log_path

_SAFE_REF_RE = re.compile(r"[^A-Za-z0-9._-]+")


def is_netmon_enabled() -> bool:
    """Return True when out-of-process NetMon integration is explicitly enabled."""
    return os.environ.get("LANCE_NETMON_ENABLED") == "1"


def _normalize_ipv4(host: str | None, fallback: str = "127.0.0.1") -> str:
    candidate = str(host or "").strip()
    if candidate:
        try:
            socket.inet_aton(candidate)
            return candidate
        except OSError:
            pass
    return fallback


def _safe_pcap_stem(evidence_ref: str) -> str:
    cleaned = _SAFE_REF_RE.sub("_", str(evidence_ref or "tool_call").strip()).strip("._")
    return cleaned or "tool_call"


def _load_or_generate_keypair(key_path: Path | str | None = None) -> tuple[bytes, bytes]:
    """Load an Ed25519 private key from key_path / LANCE_NETMON_KEY_PATH or generate one."""
    resolved = str(key_path or os.environ.get("LANCE_NETMON_KEY_PATH") or "").strip()
    if resolved:
        path = Path(resolved)
        priv_pem = path.read_bytes()
        priv = serialization.load_pem_private_key(priv_pem, password=None)
        if not isinstance(priv, Ed25519PrivateKey):
            raise ValueError(f"Expected Ed25519 private key at {path}")
        pub_pem = priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return priv_pem, pub_pem
    return generate_ed25519_keypair()


class NetMonSession:
    """Manages per-run Ed25519 signing, PCAP attestations, and optional netns wrapping."""

    def __init__(
        self,
        run_dir: Path | str,
        *,
        run_id: str | None = None,
        key_path: Path | str | None = None,
        netns: str | None = None,
        enabled: bool | None = None,
        wire_log: WireCaptureLog | Path | str | None = None,
        wire_log_pubkey_pem: bytes | None = None,
        require_signed_wire_log: bool = True,
    ) -> None:
        self.run_dir = Path(run_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id or self.run_dir.name
        self.enabled = is_netmon_enabled() if enabled is None else bool(enabled)
        self.netns = (
            netns
            if netns is not None
            else (os.environ.get("LANCE_NETMON_NS") or "lance-agent").strip()
        )
        self.pcap_dir = self.run_dir / "netmon_pcaps"
        self.attestations_path = self.run_dir / "netmon_attestations.json"
        self.pubkey_path = self.run_dir / "netmon_pubkey.pem"
        self.daemon_pubkey_path = self.run_dir / "netmon_daemon_pubkey.pem"
        self.daemon_lifecycle_errors: list[str] = []
        self.daemon_ingest_rejected: int = 0

        self._lock = threading.Lock()
        self._priv_pem, self._pub_pem = _load_or_generate_keypair(key_path)
        self._daemon_pub_pem: bytes | None = None
        self.pubkey_path.write_bytes(self._pub_pem)
        self._attestations: list[dict[str, Any]] = self._load_existing_attestations()
        self._wire_log: WireCaptureLog | None = None
        if isinstance(wire_log, WireCaptureLog):
            self._wire_log = wire_log
        else:
            resolved_wire = resolve_wire_log_path(wire_log)
            if resolved_wire is not None:
                self.attach_wire_log(
                    resolved_wire,
                    pub_pem=wire_log_pubkey_pem,
                    require_signed=require_signed_wire_log,
                )

    def attach_wire_log(
        self,
        wire_log: WireCaptureLog | Path | str,
        *,
        pub_pem: bytes | None = None,
        require_signed: bool = True,
    ) -> WireCaptureLog:
        """Attach an out-of-process L7 proxy wire-capture log to this session.

        Defaults to ``require_signed=True`` (fail-closed): unsigned events or logs
        without a trusted public key are rejected so forged lines can never be
        promoted to ``wire_proxy``.
        """
        if isinstance(wire_log, WireCaptureLog):
            self._wire_log = wire_log
            return wire_log
        resolved_pub = pub_pem
        if resolved_pub is None:
            env_pub = (os.environ.get("LANCE_NETMON_PUBLIC_KEY") or "").strip().replace("\\n", "\n")
            if env_pub:
                resolved_pub = env_pub.encode("utf-8")
            else:
                env_pub_file = (os.environ.get("LANCE_NETMON_PUBLIC_KEY_FILE") or "").strip()
                if env_pub_file and Path(env_pub_file).is_file():
                    resolved_pub = Path(env_pub_file).read_bytes()
        log_obj = WireCaptureLog(
            wire_log,
            pub_pem=resolved_pub,
            require_signed=bool(require_signed),
        )
        self._wire_log = log_obj
        return log_obj

    def _daemon_control_exchange(
        self,
        control_dir: Path | str,
        action: str,
        *,
        timeout_s: float = 5.0,
        extra_payload: Mapping[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        """Send an atomic per-run lifecycle request (.req -> .ack) to lance-netmon and validate the ack."""
        import uuid as _uuid

        ctrl = Path(control_dir)
        ctrl.mkdir(parents=True, exist_ok=True)
        expected_status = "started" if action == "start" else ("finalized" if action == "finalize" else action)
        request_id = _uuid.uuid4().hex
        stem = "".join(c if c.isalnum() or c in "._-" else "_" for c in str(self.run_id))[:80] or "run"
        req_path = ctrl / f"{action}_{stem}_{request_id[:8]}.req"
        ack_path = req_path.with_suffix(".ack")
        ack_path.unlink(missing_ok=True)
        tmp_req = req_path.with_suffix(".req.tmp")
        req_payload: dict[str, Any] = {
            "action": action,
            "run_id": str(self.run_id),
            "request_id": request_id,
        }
        if isinstance(extra_payload, Mapping):
            for k, v in extra_payload.items():
                if v is not None:
                    req_payload[k] = v
        tmp_req.write_text(
            json.dumps(req_payload, indent=2) + "\n",
            encoding="utf-8",
        )
        tmp_req.replace(req_path)
        deadline = time.monotonic() + max(0.2, float(timeout_s))
        while time.monotonic() < deadline:
            if ack_path.is_file():
                try:
                    ack = json.loads(ack_path.read_text(encoding="utf-8"))
                    ack_path.unlink(missing_ok=True)
                except (OSError, ValueError):
                    time.sleep(0.05)
                    continue
                if not isinstance(ack, dict):
                    self.daemon_lifecycle_errors.append(f"{action}:invalid_ack_schema")
                    return None
                ack_req_id = str(ack.get("request_id") or "").strip()
                ack_run_id = str(ack.get("run_id") or "").strip()
                ack_action = str(ack.get("action") or "").strip().lower()
                ack_status = str(ack.get("status") or "").strip().lower()
                if ack_req_id != request_id:
                    self.daemon_lifecycle_errors.append(f"{action}:ack_request_id_mismatch:{ack_req_id or 'missing'}")
                    continue
                if ack_action != action:
                    self.daemon_lifecycle_errors.append(f"{action}:ack_action_mismatch:{ack_action or 'missing'}")
                    return None
                if ack_run_id != str(self.run_id).strip():
                    self.daemon_lifecycle_errors.append(f"{action}:ack_run_id_mismatch:{ack_run_id}")
                    return None
                if ack_status != expected_status:
                    reason = str(ack.get("reason") or ack_status or "rejected")
                    self.daemon_lifecycle_errors.append(f"{action}:{reason}")
                    return None
                return ack
            time.sleep(0.05)
        req_path.unlink(missing_ok=True)
        self.daemon_lifecycle_errors.append(f"{action}:timeout")
        return None

    def request_daemon_start(
        self,
        control_dir: Path | str,
        *,
        mode: str | None = None,
        timeout_s: float = 5.0,
    ) -> dict[str, Any] | None:
        """Notify a continuously running lance-netmon daemon to bind a fresh PCAPNG to ``self.run_id``."""
        extra = {"mode": str(mode).strip().lower()} if mode else None
        return self._daemon_control_exchange(control_dir, "start", timeout_s=timeout_s, extra_payload=extra)

    def request_daemon_finalize(self, control_dir: Path | str, *, timeout_s: float = 5.0) -> dict[str, Any] | None:
        """Notify lance-netmon to flush, sign, and rotate the PCAPNG attestation for ``self.run_id``."""
        return self._daemon_control_exchange(control_dir, "finalize", timeout_s=timeout_s)

    def ingest_daemon_attestations(
        self,
        daemon_dir: Path | str,
        *,
        daemon_pubkey_pem: bytes | None = None,
    ) -> int:
        """Import verbatim out-of-process daemon-signed PCAPNG attestations WITHOUT re-signing.

        Verifies every attestation against ``daemon_pubkey_pem`` (or
        ``daemon_dir/netmon_pubkey.pem``) before copying its PCAPNG and recording the
        original daemon signature intact. Updates ``run_dir/netmon_pubkey.pem`` to the
        external daemon public key so offline compliance verification checks the external
        trust root directly.
        """
        src_dir = Path(daemon_dir)
        stem = "".join(c if c.isalnum() or c in "._-" else "_" for c in str(self.run_id))[:80] or "run"
        per_run_att = src_dir / f"netmon_attestations_{stem}.json"
        att_file = per_run_att if per_run_att.is_file() else (src_dir / "netmon_attestations.json")
        if not att_file.is_file():
            return 0

        def _record_malformed_ingest(reason: str, pub_override: bytes | None = None) -> int:
            malformed = {
                "receipt": {
                    "evidence_ref": f"daemon_ingest_error:{reason}",
                    "pcap_file": "",
                    "capture_source": "wire_proxy",
                },
                "signature": "",
                "error": reason,
            }
            with self._lock:
                self._attestations.append(malformed)
                if pub_override:
                    self._daemon_pub_pem = pub_override
                    self.daemon_pubkey_path.write_bytes(pub_override)
                self._persist_attestations_locked()
            self.daemon_ingest_rejected = max(1, int(getattr(self, "daemon_ingest_rejected", 0)))
            return 0

        pub_bytes = daemon_pubkey_pem
        if pub_bytes is None and (src_dir / "netmon_pubkey.pem").is_file():
            try:
                pub_bytes = (src_dir / "netmon_pubkey.pem").read_bytes()
            except OSError:
                pub_bytes = None
        if not pub_bytes:
            return _record_malformed_ingest("missing_daemon_public_key")
        try:
            loaded = json.loads(att_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return _record_malformed_ingest("malformed_daemon_attestations_json", pub_bytes)
        entries = loaded.get("attestations") if isinstance(loaded, dict) else loaded
        if not isinstance(entries, list):
            return _record_malformed_ingest("invalid_daemon_attestations_schema", pub_bytes)

        self.pcap_dir.mkdir(parents=True, exist_ok=True)
        imported = 0
        rejected = 0
        with self._lock:
            existing_refs = {
                a.get("receipt", {}).get("evidence_ref")
                for a in self._attestations
                if isinstance(a, dict) and isinstance(a.get("receipt"), dict)
            }
            for entry_idx, entry in enumerate(entries):
                if not isinstance(entry, Mapping):
                    rejected += 1
                    sentinel_ref = f"daemon_ingest_invalid_entry:{entry_idx}"
                    if sentinel_ref not in existing_refs:
                        self._attestations.append({
                            "receipt": {
                                "evidence_ref": sentinel_ref,
                                "pcap_file": "",
                                "capture_source": "wire_proxy",
                            },
                            "signature": "",
                            "error": "non_mapping_attestation_entry",
                        })
                        existing_refs.add(sentinel_ref)
                    continue
                att = dict(entry.get("attestation") if isinstance(entry.get("attestation"), Mapping) else entry)
                receipt = att.get("receipt") if isinstance(att.get("receipt"), Mapping) else None
                if not isinstance(receipt, Mapping):
                    rejected += 1
                    sentinel_ref = f"daemon_ingest_missing_receipt:{entry_idx}"
                    if sentinel_ref not in existing_refs:
                        self._attestations.append({
                            "receipt": {
                                "evidence_ref": sentinel_ref,
                                "pcap_file": "",
                                "capture_source": "wire_proxy",
                            },
                            "signature": "",
                            "error": "missing_attestation_receipt",
                        })
                        existing_refs.add(sentinel_ref)
                    continue
                ev_ref = receipt.get("evidence_ref")

                def _rejected_copy(sentinel: str, err_reason: str) -> dict[str, Any]:
                    cloned = dict(att)
                    cloned["ingest_sentinel_ref"] = sentinel
                    cloned["ingest_error"] = err_reason
                    return cloned

                receipt_run_id = str(receipt.get("run_id") or "").strip()
                if self.run_id and receipt_run_id != str(self.run_id).strip():
                    rejected += 1
                    sentinel_ref = f"daemon_ingest_run_id_mismatch:{entry_idx}:{ev_ref or 'unknown'}"
                    if sentinel_ref not in existing_refs:
                        self._attestations.append(_rejected_copy(sentinel_ref, "run_id_mismatch"))
                        existing_refs.add(sentinel_ref)
                    continue
                pcap_name = str(receipt.get("pcap_file") or "").strip()
                if not pcap_name or "/" in pcap_name or "\\" in pcap_name or ".." in pcap_name:
                    rejected += 1
                    sentinel_ref = f"daemon_ingest_bad_pcap:{entry_idx}:{ev_ref or 'unknown'}"
                    if sentinel_ref not in existing_refs:
                        self._attestations.append(_rejected_copy(sentinel_ref, "invalid_pcap_file"))
                        existing_refs.add(sentinel_ref)
                    continue
                src_pcap = None
                for cand in (src_dir / pcap_name, src_dir / "netmon_pcaps" / pcap_name):
                    if cand.is_file():
                        src_pcap = cand
                        break
                if src_pcap is None:
                    rejected += 1
                    sentinel_ref = f"daemon_ingest_missing_pcap:{entry_idx}:{ev_ref or 'unknown'}"
                    if sentinel_ref not in existing_refs:
                        self._attestations.append(_rejected_copy(sentinel_ref, "pcap_file_missing"))
                        existing_refs.add(sentinel_ref)
                    continue
                shutil.copy2(src_pcap, self.pcap_dir / pcap_name)
                ok, _ = verify_pcap_attestation(att, src_pcap, pub_bytes)
                if ok:
                    if ev_ref not in existing_refs:
                        self._attestations.append(att)
                        existing_refs.add(ev_ref)
                    imported += 1
                else:
                    # Preserve invalid/tampered daemon attestation with unique sentinel ref so
                    # compliance verification and ZVS fail closed without dropping tamper evidence.
                    sentinel_ref = f"daemon_ingest_invalid_sig:{entry_idx}:{ev_ref or 'unknown'}"
                    self._attestations.append(_rejected_copy(sentinel_ref, "attestation_verification_failed"))
                    existing_refs.add(sentinel_ref)
                    rejected += 1
            if imported > 0 or rejected > 0:
                # Preserve distinct trust domains: always write the external daemon key
                # to netmon_daemon_pubkey.pem without clobbering the session client key
                # when client-signed receipts are also present in this run.
                self._daemon_pub_pem = pub_bytes
                self.daemon_pubkey_path.write_bytes(pub_bytes)
                has_client_receipts = any(
                    isinstance(a, Mapping)
                    and isinstance(a.get("receipt"), Mapping)
                    and str(a["receipt"].get("capture_source") or "").strip() != "daemon_wire_proxy"
                    for a in self._attestations
                )
                if not has_client_receipts:
                    self._pub_pem = pub_bytes
                    self.pubkey_path.write_bytes(pub_bytes)
                self._persist_attestations_locked()
        self.daemon_ingest_rejected = rejected
        return imported

    def snapshot_wire_offset(self) -> int:
        """Return the current wire-log line cursor prior to executing a tool call."""
        if self._wire_log is None:
            resolved = resolve_wire_log_path(None)
            if resolved is not None:
                self.attach_wire_log(resolved)
        if self._wire_log is None:
            return 0
        return self._wire_log.snapshot_offset()

    def drain_wire_capture(
        self,
        *,
        target_host: str | None,
        target_port: int | None = None,
        proto: str | None = None,
        started_at: float | None = None,
        finished_at: float | None = None,
        start_line: int = 0,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Drain real proxy-captured wire packets and denials for a completed tool call."""
        if self._wire_log is None:
            resolved = resolve_wire_log_path(None)
            if resolved is not None:
                self.attach_wire_log(resolved)
        if self._wire_log is None:
            return [], []
        return self._wire_log.drain_events(
            target_host=target_host,
            target_port=target_port,
            proto=proto,
            started_at=started_at,
            finished_at=finished_at,
            start_line=start_line,
        )

    @property
    def public_key_pem(self) -> bytes:
        return self._pub_pem

    @property
    def attestations(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._attestations)

    def _load_existing_attestations(self) -> list[dict[str, Any]]:
        if not self.attestations_path.is_file():
            return []
        try:
            loaded = json.loads(self.attestations_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        if isinstance(loaded, list):
            return [e for e in loaded if isinstance(e, dict)]
        if isinstance(loaded, dict) and isinstance(loaded.get("attestations"), list):
            return [e for e in loaded["attestations"] if isinstance(e, dict)]
        return []

    def _persist_attestations_locked(self) -> None:
        doc = {
            "run_id": self.run_id,
            "attestations": self._attestations,
        }
        tmp_path = self.attestations_path.with_suffix(".json.tmp")
        tmp_path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        tmp_path.replace(self.attestations_path)

    def wrap_command(self, cmd: Sequence[str]) -> list[str]:
        """Wrap a subprocess command in ``ip netns exec <ns>`` when NetMon is enabled."""
        cmd_list = [str(part) for part in cmd]
        if not cmd_list:
            return cmd_list
        active = self.enabled or is_netmon_enabled()
        if not active or not self.netns:
            return cmd_list
        if len(cmd_list) >= 3 and cmd_list[:3] == ["ip", "netns", "exec"]:
            return cmd_list
        return ["ip", "netns", "exec", self.netns, *cmd_list]

    def record_tool_call(
        self,
        *,
        evidence_ref: str,
        tool_name: str,
        target_host: str | None = None,
        target_port: int | None = None,
        proto: str = "tcp",
        src_ip: str = "169.254.250.2",
        src_port: int = 50000,
        payload: bytes | None = None,
        packets: Sequence[Mapping[str, Any]] | None = None,
        denials: Sequence[Mapping[str, Any]] | None = None,
        result: Any = None,
        capture_source: str | None = None,
    ) -> dict[str, Any]:
        """Write a signed PCAPNG attestation for a tool call and update netmon_attestations.json."""
        self.pcap_dir.mkdir(parents=True, exist_ok=True)
        pcap_path = self.pcap_dir / f"{_safe_pcap_stem(evidence_ref)}.pcapng"
        has_wire_packets = bool(packets)
        has_wire_denials = bool(denials)
        if capture_source is not None:
            resolved_source = str(capture_source)
            # Fail-closed: never emit an evidence-free wire_proxy receipt
            if resolved_source == "wire_proxy" and not (has_wire_packets or has_wire_denials):
                resolved_source = "synthetic_client_receipt"
        else:
            resolved_source = "wire_proxy" if has_wire_packets else "synthetic_client_receipt"
        writer = PcapAttestationWriter(
            pcap_path,
            evidence_ref=evidence_ref,
            run_id=self.run_id,
            priv_pem=self._priv_pem,
            capture_source=resolved_source,
        )

        dst_ip = _normalize_ipv4(target_host, fallback="127.0.0.1")
        dst_port = int(target_port or 0) & 0xFFFF
        norm_src_ip = _normalize_ipv4(src_ip, fallback="169.254.250.2")
        norm_src_port = int(src_port or 0) & 0xFFFF
        norm_proto = "udp" if str(proto or "tcp").lower() == "udp" else "tcp"

        if has_wire_packets:
            for pkt in packets or ():
                raw_payload = pkt.get("payload", b"")
                if isinstance(raw_payload, str):
                    raw_payload = raw_payload.encode("utf-8")
                writer.record_packet(
                    src_ip=_normalize_ipv4(pkt.get("src_ip"), fallback=norm_src_ip),
                    src_port=int(pkt.get("src_port", norm_src_port)) & 0xFFFF,
                    dst_ip=_normalize_ipv4(pkt.get("dst_ip"), fallback=dst_ip),
                    dst_port=int(pkt.get("dst_port", dst_port)) & 0xFFFF,
                    proto=str(pkt.get("proto") or norm_proto),
                    payload=bytes(raw_payload),
                )
        elif resolved_source == "wire_proxy" and has_wire_denials:
            # Enforced proxy dropped forbidden frame before forwarding any bytes:
            # keep packet_count=0 (never synthesize a fake packet) and record the denial.
            pass
        else:
            if payload is not None:
                wire_payload = bytes(payload)
            else:
                meta = {
                    "evidence_ref": evidence_ref,
                    "tool": tool_name,
                    "target_host": target_host,
                    "target_port": target_port,
                    "ok": (
                        result.get("ok")
                        if isinstance(result, Mapping) and "ok" in result
                        else True
                    ),
                }
                wire_payload = json.dumps(meta, sort_keys=True, separators=(",", ":")).encode("utf-8")
            writer.record_packet(
                src_ip=norm_src_ip,
                src_port=norm_src_port,
                dst_ip=dst_ip,
                dst_port=dst_port,
                proto=norm_proto,
                payload=wire_payload,
            )

        for denial in denials or ():
            writer.record_denial(
                dst_ip=str(denial.get("dst_ip") or dst_ip),
                dst_port=int(denial.get("dst_port") or dst_port),
                protocol=str(denial.get("protocol") or norm_proto),
                reason=str(denial.get("reason") or "denied"),
                opcode=denial.get("opcode"),
                mode=denial.get("mode"),
            )

        attestation = writer.finalize()
        with self._lock:
            self._attestations.append(attestation)
            self._persist_attestations_locked()
        return attestation

    def collect_violations(self) -> list[dict[str, Any]] | None:
        """Collect recorded NetMon violations from disk AND signed wire_proxy receipts.

        Returns ``None`` when no out-of-process violation log or wire_proxy attestation
        was produced, distinguishing unavailable telemetry from an observed zero.
        """
        has_source = False
        collected: list[dict[str, Any]] = []
        seen_keys: set[str] = set()

        def _append_unique(entry: Mapping[str, Any]) -> None:
            item = dict(entry)
            key = json.dumps(item, sort_keys=True, ensure_ascii=False)
            if key not in seen_keys:
                seen_keys.add(key)
                collected.append(item)

        viol_file = self.run_dir / "netmon_violations.json"
        if viol_file.is_file():
            try:
                loaded = json.loads(viol_file.read_text(encoding="utf-8"))
                if isinstance(loaded, list):
                    has_source = True
                    for v in loaded:
                        if isinstance(v, Mapping):
                            _append_unique(v)
                elif isinstance(loaded, dict) and isinstance(loaded.get("violations"), list):
                    has_source = True
                    for v in loaded["violations"]:
                        if isinstance(v, Mapping):
                            _append_unique(v)
            except (OSError, ValueError):
                pass

        with self._lock:
            wire_atts = [
                att
                for att in self._attestations
                if isinstance(att.get("receipt"), Mapping)
                and att["receipt"].get("capture_source") in {"wire_proxy", "daemon_wire_proxy"}
            ]
            if wire_atts:
                has_source = True
                for att in wire_atts:
                    receipt = att.get("receipt") if isinstance(att.get("receipt"), Mapping) else {}
                    for frame in receipt.get("denied_frames") or []:
                        if isinstance(frame, Mapping):
                            _append_unique(frame)

        return collected if has_source else None

    def finalize(self) -> dict[str, Any]:
        """Flush attestation metadata and return a summary for this session."""
        with self._lock:
            if self._attestations:
                self._persist_attestations_locked()
            return {
                "run_id": self.run_id,
                "attestation_count": len(self._attestations),
                "attestations_path": str(self.attestations_path),
                "pubkey_path": str(self.pubkey_path),
            }
