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
    try:
        await stop_event.wait()
    finally:
        await proxy.stop()
        if pcap_writer is not None and pcap_dir is not None:
            attestation = pcap_writer.finalize()
            att_path = pcap_dir / "netmon_attestations.json"
            att_path.write_text(
                json.dumps({"run_id": args.run_id, "attestations": [attestation]}, indent=2) + "\n",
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
