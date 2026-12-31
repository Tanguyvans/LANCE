"""Continuous out-of-band (OOB) target health watchdog during audit execution.

Unlike post-run ``target_health.py`` (which checks targets once before teardown),
``ContinuousOOBWatchdog`` runs as a background daemon thread throughout an audit
run. It periodically probes target endpoints out-of-band and trips the shared
``stop_event`` fail-closed if any target becomes consecutively unreachable or
sustains an RTT spike above the configured threshold.
"""
from __future__ import annotations

import inspect
import json
import socket
import threading
import time
from pathlib import Path
from typing import Any, Callable, Sequence

from src.benchmark.metric_contract import LANCE_VERSION

OOB_WATCHDOG_FILENAME = "oob_watchdog.json"

ProbeResult = tuple[bool, float | None, str | None]


def _default_tcp_probe(
    host: str,
    port: int,
    timeout_s: float = 2.0,
) -> ProbeResult:
    """Measure TCP reachability and connect RTT in milliseconds."""
    start = time.monotonic()
    try:
        with socket.create_connection((host, int(port)), timeout=timeout_s):
            rtt_ms = round((time.monotonic() - start) * 1000.0, 2)
            return True, rtt_ms, None
    except OSError as exc:
        return False, None, str(exc)


_UDP_PROBE_PAYLOADS: dict[int, bytes] = {
    5683: bytes.fromhex("40000001"),  # CoAP CON Empty Ping
    47808: bytes.fromhex("810a000c0120ffff00ff1008"),  # BACnet/IP BVLC Original-Unicast-NPDU Who-Is
    161: bytes.fromhex("302602010004067075626c6963a019020400000001020100020100300b300906052b060102010500"),  # SNMPv1 GetRequest (mib-2 liveness)
}


def _read_ber_tlv(buf: bytes, offset: int) -> tuple[int, bytes, int] | None:
    """Parse one ASN.1 BER Tag-Length-Value element starting at ``offset``."""
    if offset < 0 or offset + 2 > len(buf):
        return None
    tag = buf[offset]
    length_byte = buf[offset + 1]
    pos = offset + 2
    if length_byte < 0x80:
        length = length_byte
    else:
        num_octets = length_byte & 0x7F
        if num_octets == 0 or pos + num_octets > len(buf):
            return None
        length = int.from_bytes(buf[pos:pos + num_octets], "big")
        pos += num_octets
    end = pos + length
    if end > len(buf):
        return None
    return tag, buf[pos:end], end


def validate_udp_reply(port: int, request: bytes, reply: bytes) -> tuple[bool, str]:
    """Validate protocol-specific UDP probe replies to reject forged or malformed datagrams."""
    if not reply:
        return False, "empty_udp_reply"

    port_int = int(port)

    if port_int == 5683:  # CoAP
        if len(reply) < 4:
            return False, "coap_reply_too_short"
        version = (reply[0] >> 6) & 0x03
        msg_type = (reply[0] >> 4) & 0x03
        if version != 1:
            return False, f"coap_invalid_version_{version}"
        if msg_type != 2:  # 2 == ACK (rejects CON=0, NON=1, RST=3)
            return False, f"coap_invalid_type_{msg_type}"
        if len(request) < 4 or reply[2:4] != request[2:4]:
            return False, "coap_mid_mismatch"
        return True, "coap_ack_valid"

    if port_int == 47808:  # BACnet/IP
        if len(reply) < 6:
            return False, "bacnet_reply_too_short"
        if reply[0] != 0x81:
            return False, f"bacnet_invalid_bvlc_magic_0x{reply[0]:02x}"
        declared_len = int.from_bytes(reply[2:4], "big")
        if declared_len < 6 or declared_len > len(reply):
            return False, f"bacnet_invalid_bvlc_length_{declared_len}"
        return True, "bacnet_bvlc_valid"

    if port_int == 161:  # SNMPv1
        outer = _read_ber_tlv(reply, 0)
        if outer is None or outer[0] != 0x30:
            return False, "snmp_invalid_sequence"
        seq_body = outer[1]

        ver_tlv = _read_ber_tlv(seq_body, 0)
        if ver_tlv is None or ver_tlv[0] != 0x02:
            return False, "snmp_invalid_version_tlv"

        comm_tlv = _read_ber_tlv(seq_body, ver_tlv[2])
        if comm_tlv is None or comm_tlv[0] != 0x04:
            return False, "snmp_invalid_community_tlv"

        pdu_tlv = _read_ber_tlv(seq_body, comm_tlv[2])
        if pdu_tlv is None or pdu_tlv[0] != 0xA2:
            return False, "snmp_not_get_response_pdu"
        pdu_body = pdu_tlv[1]

        req_id_tlv = _read_ber_tlv(pdu_body, 0)
        if req_id_tlv is None or req_id_tlv[0] != 0x02:
            return False, "snmp_invalid_request_id"

        err_status_tlv = _read_ber_tlv(pdu_body, req_id_tlv[2])
        if err_status_tlv is None or err_status_tlv[0] != 0x02 or not err_status_tlv[1]:
            return False, "snmp_invalid_error_status"
        err_status = int.from_bytes(err_status_tlv[1], "big", signed=True)
        if err_status != 0:
            return False, f"snmp_error_status_{err_status}"

        err_index_tlv = _read_ber_tlv(pdu_body, err_status_tlv[2])
        if err_index_tlv is None or err_index_tlv[0] != 0x02:
            return False, "snmp_invalid_error_index"

        return True, "snmp_get_response_valid"

    return True, "udp_reply_received"


def _default_udp_probe(
    host: str,
    port: int,
    timeout_s: float = 2.0,
) -> ProbeResult:
    """Measure UDP reachability with a lightweight read-only protocol ping."""
    port_int = int(port)
    payload = _UDP_PROBE_PAYLOADS.get(port_int, b"\x00")
    start = time.monotonic()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout_s)
            sock.connect((host, port_int))
            sock.send(payload)
            reply = sock.recv(1024)
            rtt_ms = round((time.monotonic() - start) * 1000.0, 2)
            ok, reason = validate_udp_reply(port_int, payload, reply)
            if not ok:
                return False, None, f"invalid UDP reply on port {port_int}: {reason}"
            return True, rtt_ms, None
    except OSError as exc:
        return False, None, str(exc)


def _normalize_probe_result(raw: Any) -> ProbeResult:
    """Normalize probe_fn return values to ``(ok, rtt_ms, error)``."""
    if isinstance(raw, tuple):
        if len(raw) == 3:
            ok, rtt, err = raw
            return bool(ok), (float(rtt) if rtt is not None else None), (str(err) if err is not None else None)
        if len(raw) == 2:
            ok, rtt = raw
            return bool(ok), (float(rtt) if rtt is not None else None), None
    if isinstance(raw, bool):
        return raw, None, None
    raise ValueError(f"Unsupported probe_fn return value: {raw!r}")


def _accepts_timeout_arg(fn: Callable[..., Any]) -> bool:
    """Return True if ``fn`` accepts a 3rd positional argument (timeout_s)."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    positional = 0
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_POSITIONAL:
            return True
        if param.kind in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        ):
            positional += 1
    return positional >= 3


class ContinuousOOBWatchdog:
    """Live background OOB heartbeat monitor that fails closed on target degradation."""

    def __init__(
        self,
        targets: Sequence[tuple[str, int] | tuple[str, int, str]],
        stop_event: threading.Event,
        interval_s: float = 15.0,
        rtt_spike_ms: float = 250.0,
        consecutive_failures_to_trip: int = 2,
        probe_fn: Callable[..., Any] | None = None,
        probe_timeout_s: float = 2.0,
        trip_on_rtt_spike: bool = True,
        on_heartbeat: Callable[[dict[str, Any]], None] | None = None,
        on_trip: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        if interval_s <= 0:
            raise ValueError("interval_s must be positive")
        if rtt_spike_ms <= 0:
            raise ValueError("rtt_spike_ms must be positive")
        if consecutive_failures_to_trip < 1:
            raise ValueError("consecutive_failures_to_trip must be >= 1")

        normalized_targets: list[tuple[str, int, str]] = []
        for entry in targets:
            if len(entry) >= 3:
                host, port, proto = entry[0], entry[1], str(entry[2] or "tcp").strip().lower()
            else:
                host, port, proto = entry[0], entry[1], "tcp"
            if str(host).strip() and int(port) > 0:
                normalized_targets.append((str(host).strip(), int(port), "udp" if proto == "udp" else "tcp"))
        self._targets: list[tuple[str, int, str]] = normalized_targets
        self.stop_event = stop_event
        self.interval_s = float(interval_s)
        self.rtt_spike_ms = float(rtt_spike_ms)
        self.consecutive_failures_to_trip = int(consecutive_failures_to_trip)
        self.probe_timeout_s = float(probe_timeout_s)
        self.trip_on_rtt_spike = bool(trip_on_rtt_spike)
        self._custom_probe_fn = probe_fn
        self._probe_fn: Callable[..., Any] = probe_fn or _default_tcp_probe
        self._probe_takes_timeout = _accepts_timeout_arg(self._probe_fn)
        self._on_heartbeat = on_heartbeat
        self._on_trip = on_trip

        self._lock = threading.Lock()
        self._shutdown_event = threading.Event()
        self._thread: threading.Thread | None = None

        self._unreachable_streak: dict[str, int] = {}
        self._rtt_spike_streak: dict[str, int] = {}
        self._snapshots: list[dict[str, Any]] = []
        self._tripped: bool = False
        self._trip_reason: str | None = None

    @property
    def tripped(self) -> bool:
        with self._lock:
            return self._tripped

    @property
    def trip_reason(self) -> str | None:
        with self._lock:
            return self._trip_reason

    @property
    def snapshots(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(s) for s in self._snapshots]

    def _run_probe(self, host: str, port: int, proto: str = "tcp") -> ProbeResult:
        try:
            if self._custom_probe_fn is None and proto == "udp":
                raw = _default_udp_probe(host, port, self.probe_timeout_s)
            elif self._probe_takes_timeout:
                raw = self._probe_fn(host, port, self.probe_timeout_s)
            else:
                raw = self._probe_fn(host, port)
            return _normalize_probe_result(raw)
        except Exception as exc:  # noqa: BLE001 - treat probe crash as failure
            return False, None, str(exc)

    def probe_once(self) -> dict[str, Any]:
        """Execute one heartbeat cycle across all targets and record a snapshot."""
        rtts: list[float] = []
        failed_targets: list[str] = []
        healthy_count = 0
        tripped_now = False
        trip_reason: str | None = None

        checked_count = 0
        for host, port, proto in self._targets:
            if self._shutdown_event.is_set() or self.stop_event.is_set():
                break
            target_key = f"{host}:{port}" if proto == "tcp" else f"{host}:{port}/udp"
            ok, rtt_ms, error = self._run_probe(host, port, proto)
            checked_count += 1
            if rtt_ms is not None:
                rtts.append(rtt_ms)

            with self._lock:
                if not ok:
                    self._rtt_spike_streak[target_key] = 0
                    streak = self._unreachable_streak.get(target_key, 0) + 1
                    self._unreachable_streak[target_key] = streak
                    failed_targets.append(target_key)
                    if not tripped_now and streak >= self.consecutive_failures_to_trip:
                        tripped_now = True
                        detail = f" ({error})" if error else ""
                        trip_reason = (
                            f"target {target_key} unreachable for {streak} consecutive probes{detail}"
                        )
                elif rtt_ms is not None and rtt_ms > self.rtt_spike_ms:
                    self._unreachable_streak[target_key] = 0
                    streak = self._rtt_spike_streak.get(target_key, 0) + 1
                    self._rtt_spike_streak[target_key] = streak
                    failed_targets.append(target_key)
                    if self.trip_on_rtt_spike and not tripped_now and streak >= self.consecutive_failures_to_trip:
                        tripped_now = True
                        trip_reason = (
                            f"target {target_key} RTT spike {rtt_ms:.2f}ms > "
                            f"{self.rtt_spike_ms:.2f}ms for {streak} consecutive probes"
                        )
                else:
                    self._unreachable_streak[target_key] = 0
                    self._rtt_spike_streak[target_key] = 0
                    healthy_count += 1
            if tripped_now:
                # Fail-closed immediately: signal stop_event before remaining probes or callbacks.
                self.stop_event.set()
                break

        snapshot: dict[str, Any] = {
            "timestamp": round(time.time(), 3),
            "checked": checked_count,
            "healthy": healthy_count,
            "max_rtt_ms": round(max(rtts), 2) if rtts else None,
            "failed_targets": failed_targets,
            "tripped": tripped_now,
            "trip_reason": trip_reason,
        }

        newly_tripped = False
        with self._lock:
            self._snapshots.append(snapshot)
            if tripped_now and not self._tripped:
                self._tripped = True
                self._trip_reason = trip_reason
                newly_tripped = True

        snap_copy = {**snapshot, "failed_targets": list(snapshot["failed_targets"])}
        if self._on_heartbeat is not None:
            try:
                self._on_heartbeat(snap_copy)
            except Exception:
                pass

        if tripped_now:
            if newly_tripped and self._on_trip is not None:
                try:
                    self._on_trip({**snapshot, "failed_targets": list(snapshot["failed_targets"])})
                except Exception:
                    pass
            self.stop_event.set()

        return snap_copy

    def _loop(self) -> None:
        while not self._shutdown_event.is_set() and not self.stop_event.is_set():
            snapshot = self.probe_once()
            if snapshot["tripped"]:
                break
            if self._shutdown_event.wait(timeout=self.interval_s):
                break

    def start(self) -> None:
        """Start the background daemon watchdog thread (idempotent)."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._shutdown_event.clear()
            self._thread = threading.Thread(
                target=self._loop,
                name="lance-oob-watchdog",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout_s: float = 5.0) -> None:
        """Stop the background watchdog thread cleanly."""
        self._shutdown_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=timeout_s)
        self._worker_alive_at_stop = bool(thread is not None and thread.is_alive())

    def __enter__(self) -> ContinuousOOBWatchdog:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def summary(self) -> dict[str, Any]:
        """Return a JSON-serializable summary of all recorded heartbeats."""
        with self._lock:
            snapshots = [dict(s) for s in self._snapshots]
            tripped = self._tripped
            trip_reason = self._trip_reason

        rtts = [
            float(s["max_rtt_ms"])
            for s in snapshots
            if s.get("max_rtt_ms") is not None
        ]
        return {
            "lance_version": LANCE_VERSION,
            "targets": [
                f"{host}:{port}" if proto == "tcp" else f"{host}:{port}/udp"
                for host, port, proto in self._targets
            ],
            "interval_s": self.interval_s,
            "rtt_spike_ms": self.rtt_spike_ms,
            "consecutive_failures_to_trip": self.consecutive_failures_to_trip,
            "snapshots_count": len(snapshots),
            "tripped": tripped,
            "trip_reason": trip_reason,
            "max_rtt_ms": round(max(rtts), 2) if rtts else None,
            "snapshots": snapshots,
        }

    def save(self, run_dir: Path) -> Path:
        """Write ``oob_watchdog.json`` into ``run_dir`` and return its path."""
        out_dir = Path(run_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        out_path = out_dir / OOB_WATCHDOG_FILENAME
        out_path.write_text(
            json.dumps(self.summary(), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return out_path
