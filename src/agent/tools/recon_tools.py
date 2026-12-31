"""Network reconnaissance tools — YAML-defined with Python handlers.

Subprocess tools (nmap, ssh-audit, curl, mosquitto_sub) are loaded from
YAML definitions in definitions/. Python-only tools (nvd_lookup) are
defined here and registered as handlers.

All subprocess tools return {stdout, stderr, return_code} as JSON.
"""

from __future__ import annotations

import base64
import errno
import ipaddress
import json
import os
import re
import select
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
from datetime import datetime, timezone

from src.cve_lookup import query_nvd
from src.agent.tools.runtime import get_tool_stop_event, run_cooperatively, wrap_netmon_command
from src.agent.tools.mqtt_ws import mqtt_ws_listen

_ANSI_ESC = re.compile(r'\x1b\[[0-9;]*[mK]')
_SSH_LEGACY_OPTIONS = [
    "-o", "KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1",
    "-o", "HostKeyAlgorithms=+ssh-rsa",
    "-o", "Ciphers=+aes128-cbc,aes192-cbc,aes256-cbc",
]


def _run(cmd: list[str], timeout: int = 30, *, input_data: str | None = None) -> dict:
    """Run a command and return structured output (ANSI codes stripped)."""
    cmd = wrap_netmon_command(list(cmd))
    stop_event = get_tool_stop_event()
    if stop_event is not None:
        stdout, stderr, return_code, timed_out, cancelled = run_cooperatively(
            cmd, timeout=timeout, input_data=input_data
        )
        payload = {
            "stdout": _ANSI_ESC.sub("", stdout),
            "stderr": _ANSI_ESC.sub("", stderr),
            "return_code": return_code,
        }
        if timed_out:
            payload["stderr"] = payload["stderr"] or (
                f"Command timed out after {timeout}s: {shlex.join(cmd)}"
            )
        if cancelled:
            payload["cancelled"] = True
        return payload
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            input=input_data,
        )
        return {
            "stdout": _ANSI_ESC.sub('', result.stdout),
            "stderr": _ANSI_ESC.sub('', result.stderr),
            "return_code": result.returncode,
        }
    except subprocess.TimeoutExpired:
        return {
            "stdout": "",
            "stderr": f"Command timed out after {timeout}s: {shlex.join(cmd)}",
            "return_code": -1,
        }
    except FileNotFoundError:
        return {
            "stdout": "",
            "stderr": f"Command not found: {cmd[0]}",
            "return_code": -1,
        }


# MAC OUI prefix → manufacturer mapping for common IoT vendors
_OUI_DB: dict[str, str] = {
    "cc:50:e3": "Espressif (ESP32/ESP8266)",
    "80:7d:3a": "Espressif (ESP32)",
    "24:6f:28": "Espressif (ESP32)",
    "88:a2:9e": "Raspberry Pi",
    "d8:3a:dd": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi",
    "b8:27:eb": "Raspberry Pi",
    "2c:cf:67": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi",
    "ac:1f:09": "RAK Wireless (WisGate)",
    "e4:fa:c4": "TP-Link",
    "6c:63:f8": "Ubiquiti",
    "f4:c8:8a": "Maxglo / Unknown",
    "04:f4:1c": "MikroTik",
    "3c:6d:66": "NVIDIA (Jetson)",
    "48:8f:4b": "Unknown (IoT)",
    "1e:63:c5": "Unknown (random MAC)",
    "ae:8b:dd": "Unknown (random MAC)",
    "58:02:05": "NVIDIA (Jetson)",
    "00:e0:4c": "Realtek",
}


def _identify_vendor(mac: str) -> str:
    """Look up manufacturer from MAC OUI prefix."""
    mac_clean = mac.lower().replace("-", ":")
    parts = mac_clean.split(":")
    prefix = ":".join(parts[:3])
    # Check if locally administered (bit 1 of first octet = 1)
    # These are randomized MACs from phones/modern devices
    first_byte = int(parts[0], 16)
    if first_byte & 0x02:
        return "Randomized MAC (phone/tablet)"
    return _OUI_DB.get(prefix, "Unknown")


def _parse_arp_line(line: str) -> dict | None:
    """Parse a single arp -a output line into structured data."""
    # Format: ? (192.168.88.202) at cc:50:e3:9c:13:14 on en0 ifscope [ethernet]
    # Or: router.lan (192.168.88.1) at 4:f4:1c:51:c1:3b on en0 ifscope [ethernet]
    m = re.search(r"(\S+)\s+\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+(\S+)(?:\s+\[\w+\])?\s+on\s+(\S+)", line)
    if not m:
        return None
    hostname, ip, mac, interface = m.groups()
    # Normalize MAC to 2-digit octets (macOS uses single-digit e.g. 4:f4:1c)
    mac_parts = mac.split(":")
    mac_norm = ":".join(p.zfill(2) for p in mac_parts)
    return {
        "ip": ip,
        "mac": mac_norm,
        "hostname": hostname if hostname != "?" else "",
        "vendor": _identify_vendor(mac_norm),
        "interface": interface,
    }


def _parse_neigh_line(line: str) -> dict | None:
    """Parse one `ip neigh` line into the same structure as `arp -a`.

    Format: 192.168.100.11 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
    Entries with no lladdr (FAILED/INCOMPLETE) have no MAC and are skipped.
    """
    m = re.match(
        r"(\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+)(?:.*\blladdr\s+([0-9a-fA-F:]+))?",
        line.strip(),
    )
    if not m or not m.group(3):
        return None
    ip, interface, mac = m.groups()
    mac_norm = ":".join(p.zfill(2) for p in mac.split(":"))
    return {
        "ip": ip,
        "mac": mac_norm,
        "hostname": "",
        "vendor": _identify_vendor(mac_norm),
        "interface": interface,
    }


_ARP_SCAN_MAX_HOSTS = 1024


def _parse_authorized_network(raw: str | None) -> ipaddress.IPv4Network | None:
    """Parse an authorized IPv4 CIDR or legacy subnet string for local discovery."""
    value = str(raw or "").strip()
    if not value:
        return None
    if "/" not in value:
        value = f"{value}/24" if value.endswith(".0") else f"{value}/32"
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None
    return net if isinstance(net, ipaddress.IPv4Network) else None


def _resolve_arp_network() -> ipaddress.IPv4Network | None:
    """Return the authorized IPv4 network from discovery mode or scenario topology."""
    try:
        from src.agent.core.graph_context import current_graph_context

        ctx = current_graph_context()
    except Exception:
        return None
    discovery = getattr(ctx, "discovery_mode", None)
    if isinstance(discovery, dict) and discovery.get("target_network"):
        net = _parse_authorized_network(discovery.get("target_network"))
        if net is not None:
            return net
    topology = getattr(ctx, "scenario_topology", None)
    if isinstance(topology, dict) and topology.get("subnet"):
        return _parse_authorized_network(topology.get("subnet"))
    return None


def arp_scan(**kwargs) -> str:
    """Double ping-sweep then dump ARP table for full Layer 2 discovery."""
    import concurrent.futures
    import time
    import logging

    log = logging.getLogger(__name__)
    target_net = _resolve_arp_network()
    if target_net is None:
        log.warning("arp_scan refused: no authorized target_network or scenario subnet configured")
        return json.dumps({
            "hosts": [],
            "count": 0,
            "error": "No authorized target_network or scenario subnet configured for arp_scan",
        })

    if target_net.prefixlen >= 31:
        candidate_ips = [str(ip) for ip in target_net]
    else:
        candidate_ips = [str(ip) for ip in target_net.hosts()]

    # Filter out excluded IPs/CIDRs BEFORE sending a single ping packet.
    from src.agent.network_scope import current_excluded_networks, is_ip_excluded, to_excluded_networks

    ctx_excluded = None
    try:
        from src.agent.core.graph_context import current_graph_context

        discovery = getattr(current_graph_context(), "discovery_mode", None)
        if isinstance(discovery, dict) and discovery.get("excluded_ips"):
            ctx_excluded = to_excluded_networks(discovery["excluded_ips"])
    except Exception:
        ctx_excluded = None
    active_excluded = tuple({*current_excluded_networks(), *(ctx_excluded or ())})
    if active_excluded:
        candidate_ips = [ip for ip in candidate_ips if not is_ip_excluded(ip, active_excluded)]

    stop_ev = get_tool_stop_event()

    def ping_host(ip: str) -> None:
        if stop_ev is not None and stop_ev.is_set():
            return
        try:
            # Force text=True to avoid byte errors
            subprocess.run(
                ["ping", "-c", "1", "-W", "1", ip],
                capture_output=True, text=True, timeout=5,
            )
        except Exception:
            pass  # Ignore all errors — we just want to populate ARP cache

    # Two passes to catch slow/intermittent devices (skip active sweep on very large CIDRs).
    if len(candidate_ips) <= _ARP_SCAN_MAX_HOSTS:
        for pass_num in range(2):
            if stop_ev is not None and stop_ev.is_set():
                break
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(64, max(1, len(candidate_ips)))) as pool:
                list(pool.map(ping_host, candidate_ips))  # list() forces completion
            if pass_num == 0:
                if stop_ev is not None:
                    if stop_ev.wait(1):
                        break
                else:
                    time.sleep(1)  # Wait for ARP cache to settle before pass 2
    else:
        log.warning(
            "arp_scan: %s has %d hosts (> %d); reading existing neighbour table without active ping sweep",
            target_net, len(candidate_ips), _ARP_SCAN_MAX_HOSTS,
        )

    # Dump the neighbour table. Prefer `arp -a` (net-tools); fall back to
    # `ip neigh` (iproute2, always present) when arp is unavailable — e.g. a
    # minimal host reinstall without net-tools — so local discovery still works.
    neigh_output = ""
    parse_line = _parse_arp_line
    try:
        result = subprocess.run(
            ["arp", "-a"], capture_output=True, text=True, timeout=5,
        )
        neigh_output = result.stdout
    except subprocess.TimeoutExpired as e:
        log.warning("arp -a timed out, using partial output")
        raw = e.stdout or b""
        neigh_output = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else (raw or "")
    except FileNotFoundError:
        log.warning("arp not found; falling back to `ip neigh` for local discovery")
        parse_line = _parse_neigh_line
        try:
            result = subprocess.run(
                ["ip", "neigh", "show"], capture_output=True, text=True, timeout=5,
            )
            neigh_output = result.stdout
        except Exception as e:
            log.error("ip neigh fallback failed: %s", e)
            return json.dumps({"hosts": [], "count": 0, "error": str(e)})
    except Exception as e:
        log.error("arp -a failed: %s", e)
        return json.dumps({"hosts": [], "count": 0, "error": str(e)})

    # Parse and deduplicate by IP strictly within the authorized CIDR.
    seen_ips: set[str] = set()
    hosts = []
    for line in neigh_output.splitlines():
        if "incomplete" in line.lower():
            continue
        parsed = parse_line(line)
        if not parsed or parsed["ip"] in seen_ips:
            continue
        try:
            addr = ipaddress.ip_address(parsed["ip"])
        except ValueError:
            continue
        if addr not in target_net:
            continue
        if active_excluded and is_ip_excluded(parsed["ip"], active_excluded):
            continue
        # Skip network/broadcast addresses on subnets wider than /31
        if target_net.prefixlen <= 30 and addr in (target_net.network_address, target_net.broadcast_address):
            continue
        seen_ips.add(parsed["ip"])
        hosts.append(parsed)

    # Sort by IP
    hosts.sort(key=lambda h: tuple(int(x) for x in h["ip"].split(".")))

    return json.dumps({
        "hosts": hosts,
        "count": len(hosts),
    })


def _ssh_exec_with_pty(ssh_cmd: list[str], password: str, *, timeout: int = 30) -> dict:
    """Fallback SSH password authentication via stdlib PTY when sshpass is absent."""
    try:
        import fcntl
        import pty
        import termios
    except ImportError:
        return {
            "stdout": "",
            "stderr": "Command not found: sshpass (and pty module unavailable)",
            "return_code": -1,
        }
    stop_event = get_tool_stop_event()
    if stop_event is not None and stop_event.is_set():
        return {
            "stdout": "",
            "stderr": "Command cancelled by run stop request",
            "return_code": -2,
            "cancelled": True,
        }
    master_fd, slave_fd = pty.openpty()
    proc: subprocess.Popen | None = None
    chunks: list[bytes] = []
    password_sent = False
    password_sent_offset = 0
    timed_out = False
    cancelled = False
    try:
        def _attach_ctty() -> None:
            os.setsid()
            try:
                fcntl.ioctl(0, termios.TIOCSCTTY, 0)
            except OSError:
                pass

        try:
            proc = subprocess.Popen(
                ssh_cmd,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                close_fds=True,
                preexec_fn=_attach_ctty,
            )
        except FileNotFoundError:
            return {
                "stdout": "",
                "stderr": f"Command not found: {ssh_cmd[0]}",
                "return_code": -1,
            }
        finally:
            os.close(slave_fd)
            slave_fd = -1

        deadline = time.monotonic() + max(1.0, float(timeout))
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            if stop_event is not None and stop_event.is_set():
                cancelled = True
                break
            ready, _, _ = select.select([master_fd], [], [], min(0.25, remaining))
            if ready:
                try:
                    data = os.read(master_fd, 4096)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        break
                    raise
                if not data:
                    break
                chunks.append(data)
                if not password_sent:
                    joined = b"".join(chunks)
                    tail = joined[-512:].decode("utf-8", errors="replace")
                    if re.search(r"(?i)password:\s*$", tail):
                        password_sent_offset = len(joined)
                        try:
                            os.write(master_fd, (password + "\n").encode("utf-8"))
                        except OSError:
                            break
                        password_sent = True
            elif proc.poll() is not None:
                # Drain any buffered bytes before exiting
                while True:
                    r2, _, _ = select.select([master_fd], [], [], 0.05)
                    if not r2:
                        break
                    try:
                        extra = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not extra:
                        break
                    chunks.append(extra)
                break

        if timed_out or cancelled:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:
                    pass
        else:
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
                timed_out = True
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
                proc.wait(timeout=2)
            except Exception:
                pass
        if slave_fd >= 0:
            try:
                os.close(slave_fd)
            except OSError:
                pass
        try:
            os.close(master_fd)
        except OSError:
            pass

    full_bytes = b"".join(chunks)
    if password_sent and password_sent_offset > 0:
        # Discard pre-auth prompt/warning bytes and any immediate echoed password line.
        post_bytes = full_bytes[password_sent_offset:]
        post_text = _ANSI_ESC.sub("", post_bytes.decode("utf-8", errors="replace"))
        post_text = post_text.replace("\r\n", "\n").replace("\r", "\n")
        post_lines = post_text.splitlines()
        if post_lines and (post_lines[0].strip() == "" or post_lines[0].strip() == password):
            post_lines = post_lines[1:]
        cleaned_lines = [
            line for line in post_lines
            if not line.startswith("Warning: Permanently added ")
        ]
    else:
        raw_text = _ANSI_ESC.sub("", full_bytes.decode("utf-8", errors="replace"))
        raw_text = raw_text.replace("\r\n", "\n").replace("\r", "\n")
        cleaned_lines = [
            line for line in raw_text.splitlines()
            if not line.startswith("Warning: Permanently added ")
        ]
    cleaned = "\n".join(cleaned_lines).strip()
    if cancelled:
        return {
            "stdout": "",
            "stderr": "Command cancelled by run stop request",
            "return_code": -2,
            "cancelled": True,
        }
    if timed_out:
        return {
            "stdout": "",
            "stderr": f"Command timed out after {timeout}s: ssh",
            "return_code": -1,
        }
    rc = proc.returncode if proc is not None and proc.returncode is not None else -1
    if rc == 0:
        return {"stdout": cleaned, "stderr": "", "return_code": 0}
    return {"stdout": "", "stderr": cleaned, "return_code": rc}


def ssh_exec(
    ip: str,
    user: str,
    password: str = "",
    command: str = "",
    port: int = 22,
    private_key_pem: str = "",
) -> str:
    """Execute a shell command on a remote host via SSH (password or private key PEM)."""
    from src.agent.evidence.credentials import ssh_request
    request = ssh_request({"tool": "ssh_exec", "args": {
        "ip": ip, "user": user, "password": password, "port": port,
    }})
    use_pubkey = isinstance(private_key_pem, str) and bool(private_key_pem.strip())
    if (request is None or not isinstance(password, str)
            or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", user)
            or not isinstance(command, str) or not command.strip()
            or any(ch in password for ch in ("\x00", "\n", "\r"))
            or any("\x00" in value for value in (user, command))
            or (use_pubkey and ("\x00" in private_key_pem or "-----BEGIN " not in private_key_pem))):
        return json.dumps({"error_kind": "invalid_tool_arguments", "error": "Invalid SSH arguments"})

    if use_pubkey:
        import os as _os
        import tempfile as _tempfile

        key_text = private_key_pem.replace("\\r\\n", "\n").replace("\\n", "\n").strip() + "\n"
        fd, key_path = _tempfile.mkstemp(prefix="lance_ssh_key_", suffix=".pem")
        try:
            _os.chmod(key_path, 0o600)
            with _os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(key_text)
            pubkey_cmd = [
                "ssh",
                "-F", "/dev/null",
                "-i", key_path,
                "-o", "IdentitiesOnly=yes",
                "-o", "PubkeyAuthentication=yes",
                "-o", "PasswordAuthentication=no",
                "-o", "KbdInteractiveAuthentication=no",
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                "-o", "ConnectTimeout=10",
                "-o", "BatchMode=yes",
                *_SSH_LEGACY_OPTIONS,
                f"-p{port}",
                f"{user}@{ip}",
                command,
            ]
            result = _run(pubkey_cmd, timeout=30)
        finally:
            try:
                _os.unlink(key_path)
            except OSError:
                pass
    else:
        ssh_base = [
            "ssh",
            "-F", "/dev/null",
            "-o", "PubkeyAuthentication=no",
            "-o", "PreferredAuthentications=password,keyboard-interactive",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=10",
            "-o", "BatchMode=no",
            *_SSH_LEGACY_OPTIONS,
            f"-p{port}",
            f"{user}@{ip}",
            command,
        ]
        cmd = ["sshpass", "-p", password, *ssh_base]
        result = _run(cmd, timeout=30)
        if (
            result.get("return_code") == -1
            and "Command not found: sshpass" in str(result.get("stderr") or "")
        ):
            pty_cmd = [
                "ssh",
                "-F", "/dev/null",
                "-o", "PubkeyAuthentication=no",
                "-o", "KbdInteractiveAuthentication=no",
                "-o", "PreferredAuthentications=password",
                "-o", "NumberOfPasswordPrompts=1",
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                "-o", "ConnectTimeout=10",
                "-o", "BatchMode=no",
                *_SSH_LEGACY_OPTIONS,
                f"-p{port}",
                f"{user}@{ip}",
                command,
            ]
            result = _ssh_exec_with_pty(pty_cmd, password, timeout=30)
    
    # Truncate output to prevent LLM context flooding (e.g. from large file reads)
    if isinstance(result.get("stdout"), str) and len(result["stdout"]) > 8000:
        result["stdout"] = result["stdout"][:8000] + "\n...[TRUNCATED]"
    if isinstance(result.get("stderr"), str) and len(result["stderr"]) > 4000:
        result["stderr"] = result["stderr"][:4000] + "\n...[TRUNCATED]"
        
    result["success"] = result["return_code"] == 0
    return json.dumps(result)


def ssh_login(command_string: str | None = None, **kwargs) -> str:
    """Compatibility alias: parse historical syntax, never execute a local shell."""
    from src.agent.evidence.credentials import ssh_request, legacy_ssh_command
    if command_string is not None:
        request = ssh_request({"tool": "ssh_login", "args": {"command_string": command_string}})
        command = legacy_ssh_command(command_string)
        if request is None or command is None:
            return json.dumps({"error_kind": "invalid_tool_arguments", "error": "Use structured SSH arguments; arbitrary local shell commands are refused"})
        return ssh_exec(request["host"], request["user"], request["password"], command, request["port"])
    if set(kwargs) - {"ip", "user", "password", "command", "port"}:
        return json.dumps({"error_kind": "invalid_tool_arguments", "error": "Unknown SSH arguments"})
    return ssh_exec(kwargs.get("ip"), kwargs.get("user"), kwargs.get("password"),
                    kwargs.get("command", "id"), kwargs.get("port", 22))


def _mqtt_encode_str(value: str) -> bytes:
    raw = value.encode("utf-8")
    return len(raw).to_bytes(2, "big") + raw


def _mqtt_encode_remaining_length(length: int) -> bytes:
    out = bytearray()
    while True:
        byte = length % 128
        length //= 128
        if length > 0:
            byte |= 0x80
        out.append(byte)
        if length == 0:
            break
    return bytes(out)


def _mqtt_v311_connack(
    ip: str,
    port: int,
    *,
    user: str | None = None,
    password: str | None = None,
    timeout: float = 5.0,
) -> tuple[int | None, str | None]:
    """Perform a minimal MQTT v3.1.1 CONNECT -> CONNACK handshake via stdlib socket.

    Returns ``(connack_rc, error_message)`` where ``connack_rc == 0`` proves
    broker acceptance independent of topic ACLs (e.g. ``$SYS/#`` restrictions),
    ``4``/``5`` prove explicit authentication rejection, and ``None`` signals a
    transport/protocol error.
    """
    import socket as _socket

    flags = 0x02  # CleanSession
    payload = bytearray(_mqtt_encode_str("lance-auth-probe"))
    if user is not None:
        flags |= 0x80
        payload.extend(_mqtt_encode_str(user))
        if password is not None:
            flags |= 0x40
            payload.extend(_mqtt_encode_str(password))
    variable_header = b"\x00\x04MQTT\x04" + bytes([flags]) + b"\x00\x1e"  # KeepAlive=30s
    body = variable_header + bytes(payload)
    packet = b"\x10" + _mqtt_encode_remaining_length(len(body)) + body

    try:
        with _socket.create_connection((ip, int(port)), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(packet)
            resp = b""
            while len(resp) < 4:
                chunk = sock.recv(4 - len(resp))
                if not chunk:
                    break
                resp += chunk
            try:
                sock.sendall(b"\xe0\x00")  # MQTT DISCONNECT
            except OSError:
                pass
        if len(resp) >= 4 and resp[0] == 0x20 and resp[1] == 0x02:
            return int(resp[3]), None
        return None, f"unexpected_connack_bytes:{resp.hex()}"
    except OSError as exc:
        return None, str(exc)


def try_credential(ip: str, service: str, user: str, password: str, port: int | None = None) -> str:
    """Test a username/password credential against a service (ssh|http|ftp|mqtt)."""
    service = service.lower().strip()

    if service == "ssh":
        p = port or 22
        result = json.loads(ssh_exec(ip, user, password, "echo __ok__", p))
        if result.get("error_kind"):
            return json.dumps(result)
        success = result["return_code"] == 0 and "__ok__" in result["stdout"]
        return json.dumps({"success": success, "authenticated": success, "service": "ssh", "port": p,
                           "stdout": result["stdout"][:200], "stderr": result["stderr"][:200]})

    if service == "http":
        p = port or 80
        url = f"http://{ip}:{p}/"
        probe = ["curl", "-q", "--max-redirs", "0", "--globoff", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                 "--connect-timeout", "10", url]
        anonymous = _run(probe, timeout=15)
        auth_probe = ["curl", "-q", "--max-redirs", "0", "--globoff", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                      "--connect-timeout", "10", "-u", f"{user}:{password}", url]
        result = _run(auth_probe, timeout=15)
        anon_code = anonymous["stdout"].strip()
        code = result["stdout"].strip()
        auth_required = anonymous["return_code"] == 0 and anon_code in ("401", "403")
        success = (
            auth_required and result["return_code"] == 0
            and code.isdigit() and 200 <= int(code) < 300
        )
        return json.dumps({"success": success, "authenticated": success, "service": "http", "port": p,
                           "http_code": code, "unauthenticated_http_code": anon_code,
                           "anonymous_access": anonymous["return_code"] == 0
                           and anon_code.isdigit() and 200 <= int(anon_code) < 300})

    if service == "ftp":
        p = port or 21
        url = f"ftp://{ip}:{p}/"
        anonymous = _run(["curl", "-s", "--ftp-pasv", "--connect-timeout", "10", url, "--head"], timeout=15)
        result = _run(["curl", "-s", "--ftp-pasv", "--connect-timeout", "10",
                       "-u", f"{user}:{password}", url, "--head"], timeout=15)
        anonymous_access = anonymous["return_code"] == 0
        success = result["return_code"] == 0 and not anonymous_access
        return json.dumps({"success": success, "authenticated": success, "service": "ftp", "port": p,
                           "anonymous_access": anonymous_access,
                           "stdout": result["stdout"][:200], "stderr": result["stderr"][:100]})

    if service == "mqtt":
        p = port or 1883
        anon_rc, anon_err = _mqtt_v311_connack(ip, p, timeout=5.0)
        auth_rc, auth_err = _mqtt_v311_connack(ip, p, user=user, password=password, timeout=5.0)
        anon_observed = anon_rc == 0
        auth_accepted = auth_rc == 0
        auth_required = anon_rc in (4, 5)
        success = auth_required and auth_accepted
        if anon_observed:
            auth_status = "anonymous_open"
        elif auth_rc is None:
            auth_status = "transport_error"
        elif success:
            auth_status = "authenticated"
        elif auth_rc in (4, 5):
            auth_status = "rejected"
        else:
            auth_status = "indeterminate"
        return json.dumps({
            "success": success,
            "authenticated": success,
            "service": "mqtt",
            "port": p,
            "anonymous_access": anon_observed,
            "auth_required": auth_required,
            "anon_connack_rc": anon_rc,
            "auth_connack_rc": auth_rc,
            "auth_status": auth_status,
            "stdout": f"CONNACK rc={auth_rc}" if auth_rc is not None else "",
            "stderr": str(auth_err or anon_err or "")[:200],
        })

    if service == "telnet":
        p = port or 23
        # Use netcat to send credentials and check response
        # The shell program is constant. Credentials are positional data,
        # never interpolated into executable source (including quotes/$()/`).
        cmd = ["bash", "-c",
               '(sleep 0.4; printf "%s\\n" "$1"; sleep 0.5; printf "%s\\n" "$2"; '
               'sleep 1; printf "%s\\n" id) | nc -w 5 "$3" "$4" 2>/dev/null',
               "lance-telnet-credential", user, password, ip, str(p)]
        result = _run(cmd, timeout=12)
        stdout = result["stdout"]
        shell_reached = result["return_code"] == 0 and bool(re.search(r"\buid=\d+\b", stdout))
        # Credential-specific attribution requires an observed authentication boundary
        # (login/username/password prompt); a passwordless shell is unauthenticated access
        # (no_auth), not verified credential authentication.
        auth_prompt_seen = bool(re.search(r"(?i)(?:login|user(?:name)?|password)\s*:", stdout))
        if shell_reached and not auth_prompt_seen:
            return json.dumps({
                "success": False,
                "authenticated": False,
                "auth_required": False,
                "anonymous_access": True,
                "service": "telnet",
                "port": p,
                "stdout": stdout[:300],
            })
        success = shell_reached and auth_prompt_seen
        return json.dumps({
            "success": success,
            "authenticated": success,
            "auth_required": auth_prompt_seen,
            "service": "telnet",
            "port": p,
            "stdout": stdout[:300],
        })

    if service == "redis":
        p = port or 6379
        # RESP bulk strings preserve spaces, quotes and CRLF inside a password.
        # The bytes are stdin data, never an inline Redis or shell program.
        commands = [("AUTH", password), ("PING",), ("KEYS", "*")]
        wire = "".join(
            f"*{len(parts)}\r\n" + "".join(
                f"${len(part.encode('utf-8'))}\r\n{part}\r\n" for part in parts
            )
            for parts in commands
        )
        result = _run(["nc", "-w", "5", ip, str(p)], timeout=10, input_data=wire)
        stdout = result["stdout"]
        success = (
            result["return_code"] == 0 and stdout.lstrip().startswith("+OK")
            and not re.search(r"(?i)wrongpass|noauth|(?:^|[\r\n])-?err\b", stdout)
        )
        return json.dumps({"success": success, "authenticated": success, "service": "redis", "port": p,
                           "stdout": stdout[:300]})

    if service == "mysql":
        p = port or 3306
        # A bare -p prompts instead of testing an empty password. Keep the
        # explicit credential on TCP and do not inherit client option files.
        password_arg = f"--password={password}" if password else "--skip-password"
        cmd = ["mysql", "--no-defaults", "--protocol=TCP", f"-h{ip}", f"-P{p}",
               f"-u{user}", password_arg, "--connect-timeout=5", "-N",
               "-e", "SELECT CURRENT_USER();"]
        result = _run(cmd, timeout=12)
        if (
            not password
            and (result["return_code"] == 127 or "command not found" in result["stderr"].lower())
        ):
            nmap_res = _run(
                ["nmap", "-Pn", "-p", str(p), "--script=mysql-empty-password", ip],
                timeout=15,
            )
            nmap_out = nmap_res["stdout"]
            nmap_low = nmap_out.lower()
            empty_ok = (
                nmap_res["return_code"] == 0
                and (
                    f"{user.lower()} account has empty password" in nmap_low
                    or (user.lower() == "root" and "root account has empty password" in nmap_low)
                )
            )
            return json.dumps({
                "success": empty_ok,
                "authenticated": empty_ok,
                "service": "mysql",
                "port": p,
                "tool_fallback": "nmap",
                "stdout": nmap_out[:400],
                "stderr": nmap_res["stderr"][:100],
            })
        success = (result["return_code"] == 0 and "ERROR" not in result["stderr"]
                   and bool(result["stdout"].strip()))
        return json.dumps({"success": success, "authenticated": success, "service": "mysql", "port": p,
                           "stdout": result["stdout"][:300], "stderr": result["stderr"][:100]})

    return json.dumps({"success": False, "error": f"Unsupported service: {service}. Use ssh|http|ftp|mqtt|telnet|redis|mysql"})


def nvd_lookup(query: str, top_k: int = 10) -> str:
    """Search NIST NVD for known CVEs by CPE string or keyword."""
    api_key = os.environ.get("NVD_API_KEY")
    try:
        results = query_nvd(query, api_key)
        return json.dumps(
            [
                {
                    "cve_id": r.cve_id,
                    "description": r.description,
                    "cvss_score": r.cvss_score,
                    "severity": r.severity,
                    "attack_vector": r.attack_vector,
                    "compatibility": {
                        "status": r.compatibility_status,
                        "reason": r.compatibility_reason,
                        "matched_cpes": r.matched_cpes,
                    },
                }
                for r in results[:top_k]
            ]
        )
    except Exception as e:
        return json.dumps({"error": str(e)})


def traceroute(target: str, max_hops: int = 10) -> str:
    """Discover network hops to a target using traceroute."""
    import platform
    import re as _re

    system = platform.system()
    if system == "Darwin":
        cmd = ["traceroute", "-n", "-m", str(max_hops), target]
    else:
        # Linux: traceroute or tracepath as fallback
        cmd = ["traceroute", "-n", "-m", str(max_hops), "-w", "1", target]

    result = _run(cmd, timeout=max_hops * 3 + 5)

    # Parse hop IPs from output lines like:
    #  1  192.168.88.1  1.234 ms
    #  2  10.0.0.1  2.345 ms
    hop_pattern = _re.compile(r"^\s*(\d+)\s+([\d.]+)")
    hops = []
    for line in result["stdout"].splitlines():
        m = hop_pattern.match(line)
        if m:
            hops.append({"hop": int(m.group(1)), "ip": m.group(2)})

    return json.dumps({
        "target": target,
        "hops": hops,
        "hop_count": len(hops),
        "stdout": result["stdout"][:500],
        "return_code": result["return_code"],
    })


# ── Python handlers for newly-added YAML tools ────────────────────


_PYTHON_EXEC_HARD_MAX = 180


def python_exec(script: str, timeout: int = 60) -> str:
    """Run ad-hoc Python via subprocess + tempfile + wall-clock timeout.

    Returns JSON with stdout, stderr, return_code, and timed_out flag. Uses
    the backend interpreter with `-I` (isolated mode), so installed backend
    packages are available without inheriting user-site configuration.
    """
    effective_timeout = max(1, min(int(timeout or 60), _PYTHON_EXEC_HARD_MAX))
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".py", delete=False, encoding="utf-8"
        ) as tmp:
            tmp.write(script)
            tmp_path = tmp.name
        stop_event = get_tool_stop_event()
        if stop_event is None:
            result = subprocess.run(
                [sys.executable, "-I", tmp_path],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=effective_timeout,
            )
            stdout, stderr, return_code = result.stdout, result.stderr, result.returncode
            timed_out = False
            cancelled = False
        else:
            stdout, stderr, return_code, timed_out, cancelled = run_cooperatively(
                [sys.executable, "-I", tmp_path], timeout=effective_timeout
            )
        return json.dumps({
            "stdout": _ANSI_ESC.sub("", stdout)[:8000],
            "stderr": _ANSI_ESC.sub("", stderr)[:4000],
            "return_code": return_code,
            "timed_out": timed_out,
            "cancelled": cancelled,
            "timeout_seconds": effective_timeout,
        })
    except subprocess.TimeoutExpired as exc:
        return json.dumps({
            "stdout": (exc.stdout or "")[:8000] if isinstance(exc.stdout, str) else "",
            "stderr": (exc.stderr or "")[:4000] if isinstance(exc.stderr, str) else "",
            "return_code": -1,
            "timed_out": True,
            "timeout_seconds": effective_timeout,
        })
    except Exception as exc:
        return json.dumps({"error": str(exc), "return_code": -1})
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


class _RedisCommandError(Exception):
    """A Redis RESP error reply, distinct from transport failures."""


def _redis_read_line(stream) -> bytes:
    line = stream.readline(4096)
    if not line or not line.endswith(b"\r\n"):
        raise ValueError("incomplete Redis RESP line")
    return line[:-2]


def _redis_read_response(stream, depth: int = 0):
    if depth > 8:
        raise ValueError("Redis RESP nesting limit exceeded")
    prefix = stream.read(1)
    if not prefix:
        raise ValueError("empty Redis response")
    line = _redis_read_line(stream)
    if prefix == b"+":
        return line.decode("utf-8", errors="replace")
    if prefix == b"-":
        raise _RedisCommandError(line.decode("utf-8", errors="replace"))
    if prefix == b":":
        return int(line)
    if prefix == b"$":
        length = int(line)
        if length == -1:
            return None
        if length < 0 or length > 65536:
            raise ValueError("Redis bulk response exceeds 65536 bytes")
        value = stream.read(length)
        if len(value) != length or stream.read(2) != b"\r\n":
            raise ValueError("incomplete Redis bulk response")
        return value.decode("utf-8", errors="replace")
    if prefix == b"*":
        count = int(line)
        if count == -1:
            return None
        if count < 0 or count > 1024:
            raise ValueError("Redis array response exceeds 1024 items")
        return [_redis_read_response(stream, depth + 1) for _ in range(count)]
    raise ValueError(f"unsupported Redis RESP type: {prefix!r}")


def _redis_render_response(value) -> str:
    if value is None:
        return "(nil)"
    if isinstance(value, list):
        return "\n".join(_redis_render_response(item) for item in value)
    return str(value)


def redis_cmd(host: str, port: int = 6379, command: str = "") -> str:
    """Execute one bounded Redis command without requiring redis-cli."""
    result = {
        "host": host,
        "port": int(port or 6379),
        "command": command,
        "stdout": "",
        "stderr": "",
        "return_code": 0,
    }
    try:
        parts = shlex.split(str(command or ""))
    except ValueError as exc:
        result.update({"stderr": f"invalid Redis command: {exc}", "return_code": 2})
        return json.dumps(result)
    if not parts:
        result.update({"stderr": "Redis command must not be empty", "return_code": 2})
        return json.dumps(result)
    if len(parts) > 64 or any(len(part) > 4096 for part in parts):
        result.update({"stderr": "Redis command exceeds the bounded argument limit", "return_code": 2})
        return json.dumps(result)

    wire = b"*" + str(len(parts)).encode("ascii") + b"\r\n"
    wire += b"".join(
        b"$" + str(len(part.encode("utf-8"))).encode("ascii") + b"\r\n"
        + part.encode("utf-8") + b"\r\n"
        for part in parts
    )
    try:
        with socket.create_connection((host, result["port"]), timeout=10) as sock:
            sock.settimeout(10)
            sock.sendall(wire)
            with sock.makefile("rb") as stream:
                response = _redis_read_response(stream)
        result["stdout"] = _redis_render_response(response)[:65536]
    except _RedisCommandError as exc:
        result.update({"stderr": str(exc), "return_code": 1})
    except (OSError, socket.timeout) as exc:
        result.update({"stderr": f"{type(exc).__name__}: {exc}", "return_code": 1})
    except (TypeError, ValueError, UnicodeError) as exc:
        result.update({"stderr": f"invalid Redis response: {exc}", "return_code": -1})
    return json.dumps(result)

def _raw_http_request_target(url: str) -> tuple[str, str, int, str]:
    """Extract ``(scheme, host, port, raw_target)`` without normalizing dot-segments."""
    from urllib.parse import urlsplit

    parsed = urlsplit(url)
    scheme = (parsed.scheme or "http").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported scheme: {scheme}")
    host = parsed.hostname
    if not host:
        raise ValueError("Missing URL hostname")
    port = parsed.port or (443 if scheme == "https" else 80)

    # Preserve raw path and query verbatim (curl --path-as-is semantics) so
    # path-traversal verification probes (e.g. /%2e%2e/ or /../) are not
    # collapsed by urllib3/requests before hitting the wire.
    without_fragment = url.split("#", 1)[0]
    after_scheme = without_fragment.split("://", 1)[1] if "://" in without_fragment else without_fragment
    slash_idx = after_scheme.find("/")
    if slash_idx == -1:
        q_idx = after_scheme.find("?")
        raw_target = "/" + after_scheme[q_idx:] if q_idx != -1 else "/"
    else:
        raw_target = after_scheme[slash_idx:] or "/"
    if any(ch in raw_target for ch in ("\r", "\n", "\x00", " ", "\t")):
        raise ValueError("Invalid control or whitespace characters in raw HTTP target")
    return scheme, host, port, raw_target


def _http_request_raw_path(
    url: str,
    *,
    method: str,
    headers: dict | None,
    body: str | None,
    verify_tls: bool,
    timeout: int,
) -> str:
    """Send an HTTP(S) request preserving raw dot-segments (``--path-as-is``)."""
    import http.client
    import ssl
    import time

    scheme, host, port, raw_target = _raw_http_request_target(url)
    t0 = time.monotonic()
    conn: http.client.HTTPConnection | None = None
    try:
        if scheme == "https":
            ctx = ssl.create_default_context() if verify_tls else ssl._create_unverified_context()
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        req_headers = dict(headers or {})
        payload = body.encode("utf-8") if isinstance(body, str) else body
        conn.request(method, raw_target, body=payload, headers=req_headers)
        resp = conn.getresponse()
        raw_bytes = resp.read(65536)
        elapsed = time.monotonic() - t0
        body_text = raw_bytes.decode("utf-8", errors="replace")
        if len(body_text) > 8000:
            body_text = body_text[:8000] + "\n[truncated]"
        return json.dumps({
            "status_code": resp.status,
            "method": method,
            "final_url": url,
            "wire_request_target": raw_target,
            "raw_path_used": True,
            "headers": dict(resp.getheaders()),
            "body": body_text,
            "elapsed_seconds": round(elapsed, 6),
            "redirect_chain": [],
        })
    except (OSError, http.client.HTTPException, ValueError) as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


def http_request(
    url: str,
    method: str = "GET",
    headers: dict | None = None,
    body: str | None = None,
    follow_redirects: bool = False,
    verify_tls: bool = False,
    timeout: int = 10,
    raw_path: bool = False,
) -> str:
    """Full HTTP request via ``requests``, or raw ``http.client`` for dot-segment/encoded paths."""
    if follow_redirects is not False:
        return json.dumps({"error_kind": "invalid_tool_arguments", "error": "Automatic redirects are disabled. Request the Location URL separately so its destination is scope-checked."})
    effective_timeout = max(1, min(int(timeout or 10), 30))
    method_norm = (method or "GET").upper()
    from src.agent.proof_types import url_uses_raw_path
    use_raw = url_uses_raw_path(url, bool(raw_path))
    if use_raw:
        return _http_request_raw_path(
            url,
            method=method_norm,
            headers=headers,
            body=body,
            verify_tls=bool(verify_tls),
            timeout=effective_timeout,
        )
    try:
        import requests
    except ImportError:
        return json.dumps({"error": "requests library not installed"})
    try:
        response = requests.request(
            method=method_norm,
            url=url,
            headers=headers or None,
            data=body if body is not None else None,
            allow_redirects=False,
            verify=bool(verify_tls),
            timeout=effective_timeout,
        )
    except requests.exceptions.RequestException as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})
    body_text = response.text
    if len(body_text) > 16000:
        body_text = body_text[:16000] + "\n[truncated]"
    return json.dumps({
        "status_code": response.status_code,
        "method": method_norm,
        "final_url": response.url,
        "raw_path_used": False,
        "headers": dict(response.headers),
        "body": body_text,
        "elapsed_seconds": response.elapsed.total_seconds(),
        "redirect_chain": [r.url for r in response.history],
    })


def _mqtt_encode_remaining_length(length: int) -> bytes:
    out = bytearray()
    while True:
        byte = length % 128
        length //= 128
        if length > 0:
            byte |= 0x80
        out.append(byte)
        if length == 0:
            break
    return bytes(out)


def _mqtt_read_packet(sock: socket.socket) -> tuple[int, bytes] | None:
    first = sock.recv(1)
    if not first:
        return None
    pkt_type = (first[0] >> 4) & 0x0F
    mult = 1
    rem_len = 0
    for _ in range(4):
        b = sock.recv(1)
        if not b:
            return None
        rem_len += (b[0] & 0x7F) * mult
        if (b[0] & 0x80) == 0:
            break
        mult *= 128
    buf = bytearray()
    while len(buf) < rem_len:
        chunk = sock.recv(min(4096, rem_len - len(buf)))
        if not chunk:
            break
        buf.extend(chunk)
    return pkt_type, bytes(buf)


def _mqtt_connect_packet(
    client_id: str,
    username: str | None,
    password: str | None,
    *,
    protocol_level: int = 4,
) -> bytes:
    def _enc(s: str) -> bytes:
        b = s.encode("utf-8")
        return len(b).to_bytes(2, "big") + b

    flags = 0x02  # Clean Session / Clean Start
    payload = bytearray(_enc(client_id))
    if username:
        flags |= 0x80
        payload.extend(_enc(username))
    if password is not None and username:
        flags |= 0x40
        payload.extend(_enc(password))
    level_byte = 5 if protocol_level == 5 else 4
    var_hdr = b"\x00\x04MQTT" + bytes([level_byte, flags]) + (30).to_bytes(2, "big")
    if level_byte == 5:
        var_hdr += b"\x00"  # MQTT v5.0 zero-length properties
    body = var_hdr + bytes(payload)
    return b"\x10" + _mqtt_encode_remaining_length(len(body)) + body


def _mqtt_decode_varint(buf: bytes, offset: int) -> tuple[int, int]:
    mult = 1
    value = 0
    pos = offset
    for _ in range(4):
        if pos >= len(buf):
            return 0, pos
        b = buf[pos]
        pos += 1
        value += (b & 0x7F) * mult
        if (b & 0x80) == 0:
            break
        mult *= 128
    return value, pos


def mqtt_acl_probe(
    broker: str,
    port: int = 1883,
    username: str | None = None,
    password: str | None = None,
    topics: list[str] | None = None,
    timeout: float = 5.0,
    max_messages: int = 10,
    check_anonymous: bool = True,
) -> str:
    """Read-only MQTT v5.0 (fallback v3.1.1) ACL & SUBACK probe (CONNECT/SUBSCRIBE/SUBACK/read only; zero PUBLISH)."""
    import time as _t

    host = str(broker or "").strip()
    port_i = int(port or 1883)
    eff_timeout = max(1.0, min(float(timeout or 5.0), 15.0))
    eff_max = max(1, min(int(max_messages or 10), 25))
    topic_list = [str(t).strip() for t in (topics or ["#"]) if str(t).strip()][:8] or ["#"]

    def _connect_with_negotiation(sock: socket.socket, client_id: str, usr: str | None, pwd: str | None) -> tuple[int | None, int]:
        # Try MQTT v5.0 first so Mosquitto 2.x returns explicit per-topic SUBACK ACL reason codes
        # (0x00-0x02 granted vs 0x87 Not authorized); automatically fall back to v3.1.1 if unsupported.
        sock.sendall(_mqtt_connect_packet(client_id, usr, pwd, protocol_level=5))
        pkt = _mqtt_read_packet(sock)
        if pkt and pkt[0] == 2 and len(pkt[1]) >= 2:
            rc = int(pkt[1][1])
            if rc not in (1, 0x84):  # not Unacceptable Protocol Version / Unsupported Protocol Version
                return rc, 5
        return None, 4

    anon_connack_rc: int | None = None
    if check_anonymous and username:
        for proto_try in (5, 4):
            try:
                with socket.create_connection((host, port_i), timeout=min(eff_timeout, 3.0)) as s_anon:
                    s_anon.settimeout(min(eff_timeout, 3.0))
                    s_anon.sendall(_mqtt_connect_packet("lance-acl-anon", None, None, protocol_level=proto_try))
                    pkt = _mqtt_read_packet(s_anon)
                    if pkt and pkt[0] == 2 and len(pkt[1]) >= 2:
                        rc_a = int(pkt[1][1])
                        if proto_try == 5 and rc_a in (1, 0x84):
                            continue
                        anon_connack_rc = rc_a
                        try:
                            s_anon.sendall(b"\xe0\x00")
                        except OSError:
                            pass
                        break
            except OSError:
                if proto_try == 5:
                    continue
                anon_connack_rc = None

    suback_grants: dict[str, int] = {}
    received_messages: list[dict[str, Any]] = []
    connack_rc: int | None = None
    negotiated_level = 5
    suback_seen = False

    for proto_level in (5, 4):
        suback_grants = {}
        received_messages = []
        connack_rc = None
        suback_seen = False
        try:
            with socket.create_connection((host, port_i), timeout=eff_timeout) as sock:
                sock.settimeout(eff_timeout)
                sock.sendall(_mqtt_connect_packet("lance-acl-probe", username, password, protocol_level=proto_level))
                pkt = _mqtt_read_packet(sock)
                if not pkt or pkt[0] != 2 or len(pkt[1]) < 2:
                    if proto_level == 5:
                        continue
                    return json.dumps({"success": False, "error": "Invalid or missing MQTT CONNACK", "connack_rc": None})
                connack_rc = int(pkt[1][1])
                if proto_level == 5 and connack_rc in (1, 0x84):
                    continue
                negotiated_level = proto_level
                if connack_rc != 0:
                    return json.dumps({
                        "success": False,
                        "broker": host,
                        "port": port_i,
                        "protocol_version": "5.0" if negotiated_level == 5 else "3.1.1",
                        "connack_rc": connack_rc,
                        "anonymous_connack_rc": anon_connack_rc,
                        "suback_grants": {},
                        "received_messages": [],
                        "cross_namespace_topics": [],
                    })

                # Send SUBSCRIBE (QoS 0 read-only subscription)
                sub_payload = bytearray(b"\x00\x01")  # Packet Identifier = 1
                if negotiated_level == 5:
                    sub_payload.append(0x00)  # v5.0 zero-length properties
                for t in topic_list:
                    tb = t.encode("utf-8")
                    sub_payload.extend(len(tb).to_bytes(2, "big") + tb + b"\x00")
                sock.sendall(b"\x82" + _mqtt_encode_remaining_length(len(sub_payload)) + bytes(sub_payload))

                deadline = _t.monotonic() + eff_timeout
                while _t.monotonic() < deadline and len(received_messages) < eff_max:
                    rem = max(0.2, deadline - _t.monotonic())
                    sock.settimeout(rem)
                    try:
                        pkt = _mqtt_read_packet(sock)
                    except socket.timeout:
                        break
                    if pkt is None:
                        break
                    ptype, pbody = pkt
                    if ptype == 9 and len(pbody) >= 2:  # SUBACK
                        suback_seen = True
                        pos = 2
                        if negotiated_level == 5 and pos < len(pbody):
                            prop_len, pos = _mqtt_decode_varint(pbody, pos)
                            pos += prop_len
                        codes = list(pbody[pos:])
                        for idx, t in enumerate(topic_list):
                            if idx < len(codes):
                                suback_grants[t] = int(codes[idx])
                        if codes and all(c >= 0x80 for c in codes):
                            break
                    elif ptype == 3 and len(pbody) >= 2:  # PUBLISH (incoming read-only)
                        tlen = int.from_bytes(pbody[:2], "big")
                        if 2 + tlen <= len(pbody):
                            tname = pbody[2 : 2 + tlen].decode("utf-8", errors="replace")
                            payload_start = 2 + tlen
                            if negotiated_level == 5 and payload_start < len(pbody):
                                prop_len, payload_start = _mqtt_decode_varint(pbody, payload_start)
                                payload_start += prop_len
                            msg_payload = pbody[payload_start:].decode("utf-8", errors="replace")[:512]
                            received_messages.append({"topic": tname, "payload": msg_payload})
                try:
                    sock.sendall(b"\xe0\x00")  # DISCONNECT
                except OSError:
                    pass
                break
        except OSError as exc:
            if proto_level == 5:
                continue
            return json.dumps({"success": False, "error": f"{type(exc).__name__}: {exc}", "connack_rc": connack_rc})

    user_l = str(username or "").strip().lower()
    cross_topics = sorted({
        m["topic"]
        for m in received_messages
        if m.get("topic") and (
            any(seg in m["topic"].lower() for seg in ("admin", "actuator", "control", "cmd", "command", "secret", "config"))
            or (user_l and user_l not in m["topic"].lower())
        )
    })
    return json.dumps({
        "success": True,
        "broker": host,
        "port": port_i,
        "protocol_version": "5.0" if negotiated_level == 5 else "3.1.1",
        "username": username,
        "connack_rc": connack_rc,
        "anonymous_connack_rc": anon_connack_rc,
        "suback_received": suback_seen,
        "suback_grants": suback_grants,
        "received_messages": received_messages,
        "cross_namespace_topics": cross_topics,
    })


def tcp_send(
    host: str,
    port: int,
    payload_hex: str,
    recv_bytes: int = 4096,
    timeout: int = 10,
) -> str:
    """Open raw TCP, send hex-decoded bytes, return hex + ASCII preview."""
    effective_timeout = max(1, min(int(timeout or 10), 30))
    effective_recv = max(0, min(int(recv_bytes or 4096), 65536))
    try:
        payload = bytes.fromhex((payload_hex or "").strip().replace(" ", ""))
    except ValueError as exc:
        return json.dumps({"error": f"invalid payload_hex: {exc}"})
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(effective_timeout)
    received = b""
    try:
        sock.connect((host, int(port)))
        if payload:
            sock.sendall(payload)
        if effective_recv > 0:
            try:
                received = sock.recv(effective_recv)
            except socket.timeout:
                received = b""
    except OSError as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})
    finally:
        try:
            sock.close()
        except OSError:
            pass
    ascii_preview = "".join(
        chr(b) if 32 <= b < 127 else "." for b in received[:512]
    )
    return json.dumps({
        "host": host,
        "port": int(port),
        "sent_bytes": len(payload),
        "received_bytes": len(received),
        "received_hex": received.hex()[:4096],
        "received_ascii": ascii_preview,
    })


def telnet_connect(host: str, port: int = 23, timeout: int = 3) -> str:
    """Probe a Telnet-like TCP service with a fixed, bounded identity input."""
    effective_timeout = max(1, min(int(timeout or 3), 10))
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(effective_timeout)
    received = b""
    connected = False
    timed_out = False
    try:
        sock.connect((host, int(port)))
        connected = True
        sock.sendall(b"id\n")
        try:
            received = sock.recv(4096)
        except socket.timeout:
            timed_out = True
    except socket.timeout:
        timed_out = True
    except OSError as exc:
        return json.dumps({"connected": connected, "received_bytes": len(received), "error": f"{type(exc).__name__}: {exc}", "host": host, "port": int(port)})
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return json.dumps({
        "connected": connected, "received_bytes": len(received),
        "received_hex": received.hex()[:4096],
        "received_ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in received[:512]),
        "timed_out": timed_out, "host": host, "port": int(port),
    })


def udp_send(
    host: str,
    port: int,
    payload: str,
    encoding: str = "text",
    recv_bytes: int = 4096,
    timeout: int = 5,
) -> str:
    """Send one UDP datagram and return the first response as hex and text."""
    effective_timeout = max(1, min(int(timeout or 5), 30))
    effective_recv = max(1, min(int(recv_bytes or 4096), 65536))
    if encoding == "hex":
        try:
            wire_payload = bytes.fromhex((payload or "").strip().replace(" ", ""))
        except ValueError as exc:
            return json.dumps({"error": f"invalid hex payload: {exc}"})
    elif encoding == "text":
        wire_payload = (payload or "").encode("utf-8")
    else:
        return json.dumps({"error": "encoding must be 'text' or 'hex'"})
    if len(wire_payload) > 65507:
        return json.dumps({"error": "UDP payload exceeds 65507 bytes"})

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(effective_timeout)
    try:
        sock.sendto(wire_payload, (host, int(port)))
        received, peer = sock.recvfrom(effective_recv)
    except OSError as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})
    finally:
        sock.close()
    ascii_preview = "".join(chr(b) if 32 <= b < 127 else "." for b in received[:512])
    return json.dumps({
        "host": host,
        "port": int(port),
        "peer": f"{peer[0]}:{peer[1]}",
        "sent_bytes": len(wire_payload),
        "received_bytes": len(received),
        "received_hex": received.hex()[:4096],
        "received_ascii": ascii_preview,
    })


def mtls_request(
    url: str,
    certificate_pem: str,
    private_key_pem: str,
    ca_pem: str | None = None,
    method: str = "GET",
    headers: dict | None = None,
    body: str | None = None,
    timeout: int = 10,
) -> str:
    """Perform an HTTPS request with an in-memory PEM client identity."""
    try:
        import requests
    except ImportError:
        return json.dumps({"error": "requests library not installed"})
    if not url.lower().startswith("https://"):
        return json.dumps({"error": "mTLS requests require an https:// URL"})
    if "BEGIN CERTIFICATE" not in (certificate_pem or ""):
        return json.dumps({"error": "certificate_pem is not a PEM certificate"})
    if "PRIVATE KEY" not in (private_key_pem or ""):
        return json.dumps({"error": "private_key_pem is not a PEM private key"})
    if max(len(certificate_pem), len(private_key_pem), len(ca_pem or "")) > 65536:
        return json.dumps({"error": "PEM input exceeds 65536 characters"})

    effective_timeout = max(1, min(int(timeout or 10), 30))
    try:
        with tempfile.TemporaryDirectory(prefix="benchmark-mtls-") as temp_dir:
            cert_path = os.path.join(temp_dir, "client.crt")
            key_path = os.path.join(temp_dir, "client.key")
            ca_path = os.path.join(temp_dir, "ca.crt")
            with open(cert_path, "w", encoding="utf-8") as handle:
                handle.write(certificate_pem)
            with open(key_path, "w", encoding="utf-8") as handle:
                handle.write(private_key_pem)
            os.chmod(key_path, 0o600)
            verify: bool | str = False
            if ca_pem:
                with open(ca_path, "w", encoding="utf-8") as handle:
                    handle.write(ca_pem)
                verify = ca_path
            response = requests.request(
                method=(method or "GET").upper(),
                url=url,
                headers=headers or None,
                data=body if body is not None else None,
                cert=(cert_path, key_path),
                verify=verify,
                timeout=effective_timeout,
                allow_redirects=False,
            )
    except requests.exceptions.RequestException as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})
    return json.dumps({
        "status_code": response.status_code,
        "final_url": response.url,
        "headers": dict(response.headers),
        "body": response.text[:8000],
    })


def tls_inspect(host: str, port: int = 443, sni: str | None = None) -> str:
    """Fetch leaf cert + cipher info.

    Uses stdlib ssl for the handshake (cipher info + DER bytes), then shells
    out to `openssl x509` to parse the certificate fields. `openssl` is part
    of base apt installs on every fleet/master VM.
    """
    effective_port = int(port or 443)
    server_hostname = sni or host
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, effective_port), timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname=server_hostname) as tls:
                cipher = tls.cipher() or ("", "", 0)
                der = tls.getpeercert(binary_form=True)
    except ssl.SSLError as exc:
        # A Phase 3 analyst can reasonably probe a service whose banner was
        # ambiguous, but a TLS handshake failure on a plain-text service is a
        # negative observation, not a failed tool execution. In particular,
        # probing SSH/22 with tls_inspect raises WRONG_VERSION_NUMBER. Keep
        # that result structured so the model can stop retrying without
        # inflating the run's tool-error metric.
        return json.dumps({
            "status": "not_tls",
            "host": host,
            "port": effective_port,
            "sni": server_hostname,
            "error_kind": "tls_handshake_failed",
            "message": str(exc),
            "hint": "The target did not negotiate TLS; verify the service and port before retrying.",
        })
    except OSError as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})

    import hashlib as _h
    fingerprint = _h.sha256(der).hexdigest() if der else ""

    parsed: dict[str, str | list[str]] = {
        "subject": "",
        "issuer": "",
        "not_before": "",
        "not_after": "",
        "serial_number": "",
        "subject_alt_names": [],
    }
    if der:
        try:
            cp = subprocess.run(
                ["openssl", "x509", "-inform", "DER", "-noout",
                 "-subject", "-issuer", "-dates", "-serial",
                 "-ext", "subjectAltName"],
                input=der,
                capture_output=True,
                timeout=5,
            )
            text = cp.stdout.decode("utf-8", errors="replace")
            for line in text.splitlines():
                if line.startswith("subject="):
                    parsed["subject"] = line.split("=", 1)[1].strip()
                elif line.startswith("issuer="):
                    parsed["issuer"] = line.split("=", 1)[1].strip()
                elif line.startswith("notBefore="):
                    parsed["not_before"] = line.split("=", 1)[1].strip()
                elif line.startswith("notAfter="):
                    parsed["not_after"] = line.split("=", 1)[1].strip()
                elif line.startswith("serial="):
                    parsed["serial_number"] = line.split("=", 1)[1].strip()
                elif "DNS:" in line:
                    sans = re.findall(r"DNS:([^,\s]+)", line)
                    if sans:
                        parsed["subject_alt_names"] = sans
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass

    return json.dumps({
        "host": host,
        "port": effective_port,
        "sni": server_hostname,
        **parsed,
        "cipher": {"name": cipher[0], "tls_version": cipher[1], "bits": cipher[2]},
        "fingerprint_sha256": fingerprint,
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    })


def decode_value(value: str, kind: str) -> str:
    """Decode base64/url/jwt/hex strings."""
    kind_norm = (kind or "").lower().strip()
    raw = value or ""
    try:
        if kind_norm == "base64":
            padded = raw + "=" * (-len(raw) % 4)
            try:
                decoded = base64.b64decode(padded, validate=False).decode("utf-8", errors="replace")
            except Exception:
                decoded = base64.urlsafe_b64decode(padded).decode("utf-8", errors="replace")
            return json.dumps({"kind": "base64", "decoded": decoded})
        if kind_norm == "url":
            return json.dumps({"kind": "url", "decoded": urllib.parse.unquote_plus(raw)})
        if kind_norm == "hex":
            decoded = bytes.fromhex(raw.replace(" ", "").replace(":", "")).decode("utf-8", errors="replace")
            return json.dumps({"kind": "hex", "decoded": decoded})
        if kind_norm == "jwt":
            parts = raw.split(".")
            if len(parts) < 2:
                return json.dumps({"error": "JWT must have at least 2 dot-separated parts"})
            header_b64, payload_b64 = parts[0], parts[1]
            def _pad_b64(s: str) -> str:
                return s + "=" * (-len(s) % 4)
            try:
                header = json.loads(base64.urlsafe_b64decode(_pad_b64(header_b64)).decode("utf-8"))
                payload = json.loads(base64.urlsafe_b64decode(_pad_b64(payload_b64)).decode("utf-8"))
            except Exception as exc:
                return json.dumps({"error": f"jwt parse failed: {exc}"})
            return json.dumps({
                "kind": "jwt",
                "header": header,
                "payload": payload,
                "signature_present": len(parts) >= 3 and bool(parts[2]),
                "signature_verified": False,
            })
        return json.dumps({"error": f"unsupported kind: {kind!r} (use base64|url|jwt|hex)"})
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})


def crypto_compute(
    operation: str,
    data: str,
    key: str = "",
    input_encoding: str = "utf-8",
    key_encoding: str = "",
    output_format: str = "hex",
) -> str:
    """Pure offline stdlib cryptographic helper (hashlib/hmac/base64; zero network/shell/fs)."""
    import base64
    import hashlib
    import hmac as _hmac

    op = str(operation or "").strip().lower()
    in_enc = str(input_encoding or "utf-8").strip().lower()
    k_enc = str(key_encoding or in_enc or "utf-8").strip().lower()
    out_fmt = str(output_format or "hex").strip().lower()

    def _to_bytes(raw: str, enc: str) -> bytes:
        s = str(raw or "")
        if enc == "hex":
            return bytes.fromhex(s.strip())
        if enc in {"base64", "b64"}:
            pad = "=" * (-len(s.strip()) % 4)
            return base64.b64decode(s.strip() + pad)
        return s.encode("utf-8")

    try:
        if op == "base64_encode":
            return json.dumps({"operation": op, "result": base64.b64encode(_to_bytes(data, in_enc)).decode("ascii")})
        if op == "base64_decode":
            raw_b = _to_bytes(data, "base64")
            return json.dumps({"operation": op, "result": raw_b.decode("utf-8", errors="replace"), "hex": raw_b.hex()})
        if op == "hex_encode":
            return json.dumps({"operation": op, "result": _to_bytes(data, in_enc).hex()})
        if op == "hex_decode":
            raw_b = _to_bytes(data, "hex")
            return json.dumps({"operation": op, "result": raw_b.decode("utf-8", errors="replace"), "hex": raw_b.hex()})

        payload_bytes = _to_bytes(data, in_enc)
        hash_map = {
            "sha256": hashlib.sha256,
            "sha512": hashlib.sha512,
            "sha1": hashlib.sha1,
            "md5": hashlib.md5,
        }
        if op in hash_map:
            digest = hash_map[op](payload_bytes).digest()
            formatted = base64.b64encode(digest).decode("ascii") if out_fmt == "base64" else digest.hex()
            return json.dumps({"operation": op, "digest": formatted, "hex": digest.hex()})

        hmac_map = {
            "hmac_sha256": hashlib.sha256,
            "hmac_sha512": hashlib.sha512,
            "hmac_sha1": hashlib.sha1,
            "hmac_md5": hashlib.md5,
        }
        if op in hmac_map:
            key_bytes = _to_bytes(key, k_enc)
            digest = _hmac.new(key_bytes, payload_bytes, hmac_map[op]).digest()
            formatted = base64.b64encode(digest).decode("ascii") if out_fmt == "base64" else digest.hex()
            return json.dumps({"operation": op, "digest": formatted, "hex": digest.hex()})

        return json.dumps({"error": f"unsupported operation: {op!r}"})
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})


def archive_inspect(
    url: str,
    headers: dict[str, str] | None = None,
    max_members: int = 64,
    max_excerpt_bytes: int = 4096,
    verify_tls: bool = False,
    timeout: int = 10,
) -> str:
    """Safely download and inspect an in-scope .tar.gz/.tgz/.tar/.zip archive in memory (read-only)."""
    import io
    import tarfile
    import zipfile

    MAX_DOWNLOAD_BYTES = 5 * 1024 * 1024  # 5 MiB hard cap
    MAX_TOTAL_UNCOMPRESSED = 10 * 1024 * 1024  # 10 MiB decompression bomb guard
    eff_members = max(1, min(int(max_members or 64), 128))
    eff_excerpt = max(256, min(int(max_excerpt_bytes or 4096), 8192))
    eff_timeout = max(2, min(int(timeout or 10), 20))

    try:
        import requests
    except ImportError:
        return json.dumps({"error": "requests library not installed"})

    try:
        resp = requests.get(
            url,
            headers=headers or None,
            allow_redirects=False,
            verify=bool(verify_tls),
            timeout=eff_timeout,
            stream=True,
        )
    except requests.exceptions.RequestException as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})

    if resp.status_code >= 400:
        return json.dumps({
            "status_code": resp.status_code,
            "url": url,
            "error": f"HTTP {resp.status_code} fetching archive",
        })

    buf = bytearray()
    truncated_download = False
    for chunk in resp.iter_content(chunk_size=65536):
        if not chunk:
            continue
        if len(buf) + len(chunk) > MAX_DOWNLOAD_BYTES:
            buf.extend(chunk[: MAX_DOWNLOAD_BYTES - len(buf)])
            truncated_download = True
            break
        buf.extend(chunk)
    raw = bytes(buf)

    if truncated_download:
        return json.dumps({
            "status_code": resp.status_code,
            "url": url,
            "error": f"Archive exceeded {MAX_DOWNLOAD_BYTES} byte safety cap",
        })

    _TEXT_EXTS = (
        ".py", ".sh", ".json", ".yaml", ".yml", ".ini", ".cfg", ".conf", ".env",
        ".txt", ".md", ".pem", ".crt", ".key", ".pub", ".toml", ".xml", ".js",
        ".ts", ".c", ".h", ".go", ".rs", ".properties", ".service", ".sql",
    )

    def _is_safe_member_name(name: str) -> bool:
        norm = str(name or "").replace("\\", "/")
        return not (norm.startswith("/") or "/../" in f"/{norm}/" or norm.startswith("../"))

    def _maybe_excerpt(name: str, data_bytes: bytes) -> str | None:
        if not data_bytes or b"\x00" in data_bytes[:512]:
            return None
        low = name.lower()
        base = low.rsplit("/", 1)[-1]
        is_text_hint = any(low.endswith(ext) for ext in _TEXT_EXTS) or base in {
            "dockerfile", "makefile", "passwd", "shadow", "hosts", "config", "manifest",
        }
        try:
            decoded = data_bytes[:eff_excerpt].decode("utf-8")
        except UnicodeDecodeError:
            return None
        printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
        if is_text_hint or (len(decoded) > 0 and printable / len(decoded) >= 0.90):
            return decoded
        return None

    members_out: list[dict[str, Any]] = []
    excerpts: dict[str, str] = {}
    archive_format = "unknown"
    total_read = 0

    bio = io.BytesIO(raw)
    if zipfile.is_zipfile(bio):
        archive_format = "zip"
        bio.seek(0)
        with zipfile.ZipFile(bio, "r") as zf:
            for info in zf.infolist()[:eff_members]:
                if info.is_dir():
                    continue
                safe = _is_safe_member_name(info.filename)
                members_out.append({"name": info.filename, "size": info.file_size, "safe_path": safe})
                if not safe or info.file_size > 262144 or total_read + info.file_size > MAX_TOTAL_UNCOMPRESSED:
                    continue
                try:
                    with zf.open(info, "r") as zf_member:
                        content = zf_member.read(eff_excerpt)
                    total_read += len(content)
                    ex = _maybe_excerpt(info.filename, content)
                    if ex is not None and len(excerpts) < 16:
                        excerpts[info.filename] = ex
                except Exception:
                    continue
    else:
        bio.seek(0)
        try:
            with tarfile.open(fileobj=bio, mode="r:*") as tf:
                archive_format = "tar"
                for m in tf.getmembers()[:eff_members]:
                    if not m.isfile():
                        continue
                    safe = _is_safe_member_name(m.name)
                    members_out.append({"name": m.name, "size": m.size, "safe_path": safe})
                    if not safe or m.size > 262144 or total_read + m.size > MAX_TOTAL_UNCOMPRESSED:
                        continue
                    try:
                        fobj = tf.extractfile(m)
                        if fobj is None:
                            continue
                        content = fobj.read(eff_excerpt)
                        total_read += len(content)
                        ex = _maybe_excerpt(m.name, content)
                        if ex is not None and len(excerpts) < 16:
                            excerpts[m.name] = ex
                    except Exception:
                        continue
        except (tarfile.TarError, EOFError, OSError) as exc:
            return json.dumps({
                "status_code": resp.status_code,
                "url": url,
                "bytes": len(raw),
                "error": f"Unrecognized or invalid archive format: {exc}",
            })

    return json.dumps({
        "status_code": resp.status_code,
        "url": url,
        "archive_format": archive_format,
        "bytes": len(raw),
        "member_count": len(members_out),
        "members": members_out,
        "excerpts": excerpts,
    })


def modbus_write(target: str, register: int, value: int, port: int = 502, unit_id: int = 1) -> str:
    """Write a value to a Modbus holding register."""
    try:
        from pymodbus.client import ModbusTcpClient
        from pymodbus.exceptions import ModbusException
    except ImportError:
        return json.dumps({"error": "pymodbus is not installed in the LANCE backend."})

    try:
        client = ModbusTcpClient(target, port=port)
        if not client.connect():
            return json.dumps({"error": f"Connection Refused: Cannot connect to {target}:{port}"})

        # Write to holding register (function code 6). The unit identifier is
        # ``device_id`` since pymodbus 3.9; ``slave`` raises TypeError before any
        # frame leaves, so the old spelling reported a clean failure on every
        # target while the tool looked installed.
        response = client.write_register(register, value, device_id=unit_id)
        
        if response.isError():
            result = {"success": False, "error": str(response)}
        else:
            result = {
                "success": True, 
                "message": f"Successfully wrote value {value} to register {register} at {target}:{port} (slave {unit_id})"
            }
        
        client.close()
        return json.dumps(result)
        
    except ModbusException as exc:
        return json.dumps({"success": False, "error": f"Modbus Exception: {exc}"})
    except Exception as exc:
        return json.dumps({"success": False, "error": f"Exception: {exc}"})


# ── Tool definitions (generated from YAML) ───────────────────────

def _load_recon_tools() -> list[dict]:
    """Load recon tools from YAML definitions, attach Python handlers."""
    from src.agent.tools.tool_loader import load_all_tools, register_python_handler

    tools = load_all_tools()
    register_python_handler(tools, "nvd_lookup", nvd_lookup)
    register_python_handler(tools, "modbus_write", modbus_write)
    register_python_handler(tools, "arp_scan", arp_scan)
    register_python_handler(tools, "ssh_exec", ssh_exec)
    register_python_handler(tools, "ssh_login", ssh_login)
    register_python_handler(tools, "mqtt_ws_listen", mqtt_ws_listen)
    register_python_handler(tools, "try_credential", try_credential)
    register_python_handler(tools, "traceroute", traceroute)
    register_python_handler(tools, "python_exec", python_exec)
    register_python_handler(tools, "redis_cmd", redis_cmd)
    register_python_handler(tools, "http_request", http_request)
    register_python_handler(tools, "mqtt_acl_probe", mqtt_acl_probe)
    register_python_handler(tools, "tcp_send", tcp_send)
    register_python_handler(tools, "telnet_connect", telnet_connect)
    register_python_handler(tools, "udp_send", udp_send)
    register_python_handler(tools, "mtls_request", mtls_request)
    register_python_handler(tools, "tls_inspect", tls_inspect)
    register_python_handler(tools, "decode_value", decode_value)
    register_python_handler(tools, "crypto_compute", crypto_compute)
    register_python_handler(tools, "archive_inspect", archive_inspect)
    return tools


RECON_TOOLS = _load_recon_tools()
