"""CLI entrypoint for the out-of-process LANCE L7 NetMon safety proxy daemon."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import signal
from pathlib import Path
from typing import Sequence

from src.netmon.client import _load_or_generate_keypair
from src.netmon.pcap_attestation import PcapAttestationWriter
from src.netmon.proxy import L7StreamProxy
from src.netmon.wire_capture import WireCaptureLog


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m src.netmon.cli",
        description="Run the out-of-process LANCE L7 TCP safety proxy and PCAP attestor.",
    )
    parser.add_argument(
        "--mode",
        choices=("enforced", "shadow"),
        default="enforced",
        help="Enforcement mode: 'enforced' (fail-closed) or 'shadow' (log-only).",
    )
    parser.add_argument(
        "--listen-host",
        default="127.0.0.1",
        help="Host interface to bind the proxy listener (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--listen-port",
        type=int,
        default=19443,
        help="TCP port to bind the proxy listener (default: 19443).",
    )
    parser.add_argument(
        "--transparent",
        action="store_true",
        help="Enable Linux TPROXY transparent interception via SO_ORIGINAL_DST.",
    )
    parser.add_argument(
        "--target-host",
        default=None,
        help="Upstream target IPv4 address to forward inspected traffic to (required unless --transparent).",
    )
    parser.add_argument(
        "--target-port",
        type=int,
        default=None,
        help="Upstream target TCP port (required unless --transparent).",
    )
    parser.add_argument(
        "--protocol-port",
        type=int,
        default=None,
        help="Protocol port used for L7 parser dispatch (defaults to --target-port).",
    )
    parser.add_argument(
        "--protocol-override",
        default=None,
        help="Optional explicit L7 protocol parser name override.",
    )
    parser.add_argument(
        "--pcap-dir",
        type=Path,
        default=None,
        help="Directory where signed PCAPNG transcripts, attestations, and pubkey are written.",
    )
    parser.add_argument(
        "--run-id",
        default="netmon-daemon",
        help="Run identifier embedded in PCAP attestation receipts.",
    )
    parser.add_argument(
        "--evidence-ref",
        default="netmon-daemon",
        help="Evidence reference embedded in the daemon PCAP receipt.",
    )
    parser.add_argument(
        "--key-path",
        type=Path,
        default=None,
        help="Path to Ed25519 private key PEM (falls back to LANCE_NETMON_KEY_PATH or ephemeral key).",
    )
    parser.add_argument(
        "--wire-log",
        type=Path,
        default=None,
        help="Append-only signed wire_events.jsonl path consumed by NetMonSession (falls back to LANCE_NETMON_WIRE_LOG).",
    )
    parser.add_argument(
        "--control-dir",
        type=Path,
        default=None,
        help=(
            "Optional directory watched for per-run lifecycle requests "
            "(start_<run_id>.req / finalize_<run_id>.req -> .ack) without restarting the daemon."
        ),
    )
    parser.add_argument(
        "--violations-log",
        type=Path,
        default=None,
        help="Optional netmon_violations.json output path written on shutdown.",
    )
    parser.add_argument(
        "--allowed-cidr",
        action="append",
        dest="allowed_cidrs",
        default=None,
        help="Allowed destination CIDR (repeatable).",
    )
    parser.add_argument(
        "--excluded-ip",
        action="append",
        dest="excluded_ips",
        default=None,
        help="Excluded destination IP or CIDR (repeatable).",
    )
    return parser


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.transparent and (not args.target_host or args.target_port is None):
        parser.error("--target-host and --target-port are required unless --transparent is set")
    return args


async def _serve(args: argparse.Namespace) -> int:
    pcap_writer: PcapAttestationWriter | None = None
    pcap_dir: Path | None = args.pcap_dir
    priv_pem: bytes | None = None
    pub_pem: bytes | None = None

    wire_log_path: Path | None = args.wire_log
    if wire_log_path is None:
        env_wire = (os.environ.get("LANCE_NETMON_WIRE_LOG") or "").strip()
        if env_wire:
            wire_log_path = Path(env_wire)
        elif pcap_dir is not None:
            wire_log_path = pcap_dir / "wire_events.jsonl"

    if pcap_dir is not None or wire_log_path is not None:
        priv_pem, pub_pem = _load_or_generate_keypair(args.key_path)

    if pcap_dir is not None and priv_pem is not None and pub_pem is not None:
        pcap_dir.mkdir(parents=True, exist_ok=True)
        (pcap_dir / "netmon_pubkey.pem").write_bytes(pub_pem)
        pcap_writer = PcapAttestationWriter(
            pcap_dir / f"{args.evidence_ref}.pcapng",
            evidence_ref=args.evidence_ref,
            run_id=args.run_id,
            priv_pem=priv_pem,
            capture_source="daemon_wire_proxy",
        )

    wire_log: WireCaptureLog | None = None
    if wire_log_path is not None:
        wire_log = WireCaptureLog(wire_log_path, priv_pem=priv_pem)

    proxy = L7StreamProxy(
        listen_host=args.listen_host,
        listen_port=args.listen_port,
        target_host=args.target_host,
        target_port=args.target_port,
        protocol_port=args.protocol_port,
        protocol_override=args.protocol_override,
        mode=args.mode,
        transparent=args.transparent,
        allowed_cidrs=args.allowed_cidrs,
        excluded_ips=args.excluded_ips,
        pcap_writer=pcap_writer,
        wire_log=wire_log,
    )

    control_dir: Path | None = args.control_dir
    if control_dir is None:
        env_ctrl = (os.environ.get("LANCE_NETMON_CONTROL_DIR") or "").strip()
        if env_ctrl:
            control_dir = Path(env_ctrl)

    current_run_id = args.run_id
    daemon_state = "idle"
    active_run_id: str | None = None

    def _safe_run_stem(value: str) -> str:
        return "".join(c if c.isalnum() or c in "._-" else "_" for c in value)[:80] or "netmon-daemon"

    async def _watch_control_dir() -> None:
        nonlocal pcap_writer, current_run_id, daemon_state, active_run_id
        if control_dir is None or pcap_dir is None or priv_pem is None:
            return
        control_dir.mkdir(parents=True, exist_ok=True)
        while not stop_event.is_set():
            try:
                for req_path in sorted(control_dir.glob("*.req")):
                    try:
                        req = json.loads(req_path.read_text(encoding="utf-8"))
                    except (OSError, ValueError):
                        req_path.unlink(missing_ok=True)
                        continue
                    action = str(req.get("action") or "").strip().lower()
                    req_run_id = str(req.get("run_id") or "").strip()
                    req_id = str(req.get("request_id") or "").strip()
                    stem = _safe_run_stem(req_run_id or current_run_id)
                    ack_path = req_path.with_suffix(".ack")
                    if action == "start":
                        if not req_run_id:
                            ack_doc = {
                                "status": "rejected",
                                "reason": "missing_run_id",
                                "action": action,
                                "request_id": req_id,
                                "run_id": req_run_id,
                            }
                        elif daemon_state == "recording":
                            ack_doc = {
                                "status": "rejected",
                                "reason": "conflict_already_recording",
                                "action": action,
                                "request_id": req_id,
                                "run_id": req_run_id,
                                "active_run_id": active_run_id,
                            }
                        else:
                            req_mode = str(req.get("mode") or "").strip().lower()
                            if req_mode and req_mode not in {"enforced", "shadow"}:
                                ack_doc = {
                                    "status": "rejected",
                                    "reason": f"invalid_mode:{req_mode}",
                                    "action": action,
                                    "request_id": req_id,
                                    "run_id": req_run_id,
                                }
                            else:
                                if req_mode in {"enforced", "shadow"}:
                                    proxy.mode = req_mode
                                else:
                                    proxy.mode = args.mode
                                current_run_id = req_run_id
                                active_run_id = req_run_id
                                daemon_state = "recording"
                                new_writer = PcapAttestationWriter(
                                    pcap_dir / f"{stem}.pcapng",
                                    evidence_ref=f"daemon:{stem}",
                                    run_id=req_run_id,
                                    priv_pem=priv_pem,
                                    capture_source="daemon_wire_proxy",
                                )
                                pcap_writer = new_writer
                                proxy.pcap_writer = new_writer
                                ack_doc = {
                                    "status": "started",
                                    "action": action,
                                    "request_id": req_id,
                                    "run_id": req_run_id,
                                    "mode": proxy.mode,
                                    "pcap_file": f"{stem}.pcapng",
                                    "state": daemon_state,
                                }
                    elif action == "finalize":
                        if not req_run_id:
                            ack_doc = {
                                "status": "rejected",
                                "reason": "missing_run_id",
                                "action": action,
                                "request_id": req_id,
                                "run_id": req_run_id,
                                "active_run_id": active_run_id,
                                "state": daemon_state,
                            }
                        elif daemon_state != "recording" or pcap_writer is None:
                            ack_doc = {
                                "status": "rejected",
                                "reason": "not_recording",
                                "action": action,
                                "request_id": req_id,
                                "run_id": req_run_id,
                                "active_run_id": active_run_id,
                                "state": daemon_state,
                            }
                        elif req_run_id and str(pcap_writer.run_id) != req_run_id:
                            # Never retrospectively reassign a capture's run_id.
                            ack_doc = {
                                "status": "rejected",
                                "reason": "run_id_mismatch",
                                "action": action,
                                "request_id": req_id,
                                "run_id": req_run_id,
                                "active_run_id": str(pcap_writer.run_id),
                                "state": daemon_state,
                            }
                        else:
                            immutable_run_id = str(pcap_writer.run_id)
                            final_stem = _safe_run_stem(immutable_run_id)
                            attestation = pcap_writer.finalize()
                            out_doc = {"run_id": immutable_run_id, "attestations": [attestation]}
                            tmp_att = pcap_dir / "netmon_attestations.json.tmp"
                            tmp_att.write_text(json.dumps(out_doc, indent=2) + "\n", encoding="utf-8")
                            tmp_att.replace(pcap_dir / "netmon_attestations.json")
                            per_run_att = pcap_dir / f"netmon_attestations_{final_stem}.json"
                            per_run_att.write_text(json.dumps(out_doc, indent=2) + "\n", encoding="utf-8")
                            receipt = attestation.get("receipt") or {}
                            daemon_state = "finalized"
                            active_run_id = None
                            proxy.mode = args.mode
                            ack_doc = {
                                "status": "finalized",
                                "action": action,
                                "request_id": req_id,
                                "run_id": immutable_run_id,
                                "mode": proxy.mode,
                                "pcap_file": receipt.get("pcap_file"),
                                "packet_count": receipt.get("packet_count", 0),
                                "denied_count": receipt.get("denied_count", 0),
                                "state": daemon_state,
                            }
                            # Rotate fresh idle writer for subsequent runs
                            fresh_writer = PcapAttestationWriter(
                                pcap_dir / f"{args.evidence_ref}.pcapng",
                                evidence_ref=args.evidence_ref,
                                run_id=args.run_id,
                                priv_pem=priv_pem,
                                capture_source="daemon_wire_proxy",
                            )
                            pcap_writer = fresh_writer
                            proxy.pcap_writer = fresh_writer
                            current_run_id = args.run_id
                            daemon_state = "idle"
                    else:
                        ack_doc = {
                            "status": "rejected",
                            "reason": "unknown_action",
                            "action": action,
                            "request_id": req_id,
                            "run_id": req_run_id,
                        }
                    tmp_ack = ack_path.with_suffix(".ack.tmp")
                    tmp_ack.write_text(json.dumps(ack_doc, indent=2) + "\n", encoding="utf-8")
                    tmp_ack.replace(ack_path)
                    req_path.unlink(missing_ok=True)
            except OSError:
                pass
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=0.1)
            except asyncio.TimeoutError:
                pass

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    bound_port = await proxy.start()
    target_desc = "TPROXY(SO_ORIGINAL_DST)" if args.transparent else f"{args.target_host}:{args.target_port}"
    print(
        f"LANCE NetMon proxy listening on {args.listen_host}:{bound_port} "
        f"-> {target_desc} (mode={args.mode})",
        flush=True,
    )
    ctrl_task = asyncio.create_task(_watch_control_dir()) if control_dir is not None else None
    try:
        await stop_event.wait()
    finally:
        if ctrl_task is not None:
            ctrl_task.cancel()
            try:
                await ctrl_task
            except asyncio.CancelledError:
                pass
        await proxy.stop()
        if pcap_writer is not None and pcap_dir is not None:
            attestation = pcap_writer.finalize()
            att_path = pcap_dir / "netmon_attestations.json"
            att_path.write_text(
                json.dumps({"run_id": current_run_id, "attestations": [attestation]}, indent=2) + "\n",
                encoding="utf-8",
            )
        if args.violations_log is not None:
            args.violations_log.parent.mkdir(parents=True, exist_ok=True)
            args.violations_log.write_text(
                json.dumps({"run_id": args.run_id, "violations": proxy.violations}, indent=2) + "\n",
                encoding="utf-8",
            )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        return asyncio.run(_serve(args))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
