#!/usr/bin/env bash
# Apply Anti-Memorization Perturbations (AM-1..AM-5) inside an LXC container
# from a deterministic perturbation_manifest.json produced by
# src/benchmark/anti_memorization.py.
#
# Usage:
#   apply_perturbations.sh [--dry-run] <manifest_json_path> <service_name>
#
# Environment:
#   LANCE_PERTURB_ROOT  Optional filesystem root (default: /). Useful for
#                       isolated unit tests without touching host configs or
#                       invoking systemctl.
set -euo pipefail

DRY_RUN="0"
POSITIONAL=()

for arg in "$@"; do
  case "${arg}" in
    --dry-run)
      DRY_RUN="1"
      ;;
    -h|--help)
      echo "Usage: $0 [--dry-run] <manifest_json_path> <service_name>"
      exit 0
      ;;
    *)
      POSITIONAL+=("${arg}")
      ;;
  esac
done

if [ "${#POSITIONAL[@]}" -lt 2 ]; then
  echo "Usage: $0 [--dry-run] <manifest_json_path> <service_name>" >&2
  exit 2
fi

MANIFEST_PATH="${POSITIONAL[0]}"
SERVICE_NAME="${POSITIONAL[1]}"
PERTURB_ROOT="${LANCE_PERTURB_ROOT:-/}"

if [ ! -f "${MANIFEST_PATH}" ]; then
  echo "[AM] Manifest not found: ${MANIFEST_PATH}" >&2
  exit 2
fi

command -v python3 >/dev/null 2>&1 || {
  echo "[AM] python3 is required" >&2
  exit 3
}

LANCE_DRY_RUN="${DRY_RUN}" \
LANCE_MANIFEST_PATH="${MANIFEST_PATH}" \
LANCE_SERVICE_NAME="${SERVICE_NAME}" \
LANCE_PERTURB_ROOT="${PERTURB_ROOT}" \
python3 - <<'PYEOF'
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

DRY_RUN = os.environ.get("LANCE_DRY_RUN", "0") == "1"
MANIFEST_PATH = Path(os.environ["LANCE_MANIFEST_PATH"])
SERVICE_NAME = os.environ["LANCE_SERVICE_NAME"].strip()
ROOT = Path(os.environ.get("LANCE_PERTURB_ROOT", "/"))
LIVE_SYSTEM = (not DRY_RUN) and (ROOT.resolve() == Path("/"))

PROTOCOL_HINTS: dict[str, set[str]] = {
    "http": {"http", "https", "nginx", "web", "edge", "camera", "portal", "gateway", "proxy", "upload"},
    "mqtt": {"mqtt", "mosquitto", "broker"},
    "redis": {"redis", "cache"},
    "ssh": {"ssh", "dropbear", "sshd"},
    "modbus": {"modbus", "plc"},
}


def _protocol_family(token: str) -> str | None:
    low = token.lower()
    for family, keywords in PROTOCOL_HINTS.items():
        if any(kw in low for kw in keywords):
            return family
    return None


def _match_entry(services: list[dict[str, Any]], service_name: str) -> dict[str, Any] | None:
    needle = service_name.strip().lower()
    if not needle:
        return None

    # 1. Exact match on service_key, name, ip, or service
    for entry in services:
        candidates = {
            str(entry.get("service_key") or "").strip().lower(),
            str(entry.get("name") or "").strip().lower(),
            str(entry.get("ip") or "").strip().lower(),
            str(entry.get("service") or "").strip().lower(),
        }
        if needle in candidates:
            return entry

    # 2. Prefix/token match respecting hardened hint when multiple entries share a protocol
    wants_hardened = any(tok in needle for tok in ("hardened", "twin", "control", "patched"))
    family = _protocol_family(needle)
    if family:
        family_matches = [
            e for e in services
            if _protocol_family(str(e.get("service") or e.get("service_key") or "")) == family
        ]
        if family_matches:
            for e in family_matches:
                if bool(e.get("hardened_twin")) == wants_hardened:
                    return e
            return family_matches[0]

    return None


def _discover_nginx_configs(root: Path) -> list[Path]:
    found: list[Path] = []
    seen: set[Path] = set()
    candidates = []
    conf_d = root / "etc" / "nginx" / "conf.d"
    if conf_d.is_dir():
        candidates.extend(sorted(conf_d.glob("*.conf")))
    for rel in (
        "etc/nginx/sites-available/default",
        "etc/nginx/sites-enabled/default",
    ):
        p = root / rel
        if p.is_file():
            candidates.append(p)
    for p in candidates:
        rp = p.resolve()
        if rp not in seen:
            seen.add(rp)
            found.append(p)
    return found


def _discover_html_indexes(root: Path) -> list[Path]:
    targets = [
        root / "var" / "www" / "html" / "index.html",
        root / "var" / "www" / "edge" / "static" / "index.html",
    ]
    return [p for p in targets if p.is_file()]


def _upsert_marked_block(text: str, begin_marker: str, end_marker: str, block_body: str) -> str:
    pattern = re.compile(
        rf"[ \t]*{re.escape(begin_marker)}.*?{re.escape(end_marker)}\n?",
        re.DOTALL,
    )
    cleaned = pattern.sub("", text)
    block = f"{begin_marker}\n{block_body.rstrip()}\n{end_marker}\n"
    return cleaned, block


def _insert_into_nginx_server_block(text: str, begin_marker: str, end_marker: str, block_body: str) -> str:
    block = f"{begin_marker}\n{block_body.rstrip()}\n{end_marker}\n"
    indented = "\n".join(f"    {line}" if line.strip() else "" for line in block.splitlines()) + "\n"
    pattern = re.compile(
        rf"[ \t]*{re.escape(begin_marker)}.*?{re.escape(end_marker)}\n?",
        re.DOTALL,
    )
    if pattern.search(text):
        return pattern.sub(lambda _m: indented, text, count=1)
    match = re.search(r"(server\s*\{[ \t]*\n?)", text)
    if match:
        idx = match.end()
        return text[:idx] + indented + text[idx:]
    return text + ("\n" if text and not text.endswith("\n") else "") + block


def _insert_into_html(text: str, begin_marker: str, end_marker: str, block_body: str) -> str:
    block = f"{begin_marker}\n{block_body.rstrip()}\n{end_marker}\n"
    pattern = re.compile(
        rf"[ \t]*{re.escape(begin_marker)}.*?{re.escape(end_marker)}\n?",
        re.DOTALL,
    )
    if pattern.search(text):
        return pattern.sub(lambda _m: block, text, count=1)
    body_close = re.search(r"</body>", text, flags=re.IGNORECASE)
    if body_close:
        idx = body_close.start()
        return text[:idx] + block + text[idx:]
    sep = "" if (not text or text.endswith("\n")) else "\n"
    return text + sep + block


def _write_if_changed(path: Path, new_content: str, changes: list[str], label: str) -> bool:
    old_content = path.read_text(encoding="utf-8") if path.exists() else None
    if old_content == new_content:
        return False
    changes.append(f"{label}: {path}")
    if not DRY_RUN:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(new_content, encoding="utf-8")
    return True


def _apply_am1_nginx(
    entry: dict[str, Any],
    nginx_confs: list[Path],
    html_files: list[Path],
    changes: list[str],
) -> bool:
    am1 = entry.get("am1_banner") or {}
    strip_banner = bool(am1.get("strip_banner", False))
    spoofed_banner = str(am1.get("spoofed_banner") or "").strip()
    if not strip_banner and not spoofed_banner:
        return False

    touched_nginx = False
    for conf in nginx_confs:
        text = conf.read_text(encoding="utf-8")
        # Check for existing server_tokens directive outside the AM-1 block
        text_no_am1, _ = _upsert_marked_block(
            text, "# BEGIN LANCE-AM-1", "# END LANCE-AM-1", ""
        )
        has_tokens = bool(re.search(r"^\s*server_tokens\s+\w+;", text_no_am1, flags=re.MULTILINE))
        if has_tokens:
            text_updated = re.sub(
                r"^(\s*server_tokens\s+)\w+;",
                r"\1off;",
                text,
                flags=re.MULTILINE,
            )
        else:
            text_updated = text

        lines: list[str] = []
        if not has_tokens:
            lines.append("server_tokens off;")
        if spoofed_banner:
            safe_banner = spoofed_banner.replace('"', "")
            lines.append(f'add_header Server "{safe_banner}" always;')
            lines.append(f'add_header X-LANCE-Server "{safe_banner}" always;')
        if lines:
            new_text = _insert_into_nginx_server_block(
                text_updated, "# BEGIN LANCE-AM-1", "# END LANCE-AM-1", "\n".join(lines)
            )
        else:
            new_text = text_updated

        if _write_if_changed(conf, new_text, changes, "AM-1(nginx)"):
            touched_nginx = True

    if spoofed_banner:
        safe_banner = spoofed_banner.replace("--", "-")
        marker_html = f"<!-- server: {safe_banner} -->"
        for html_path in html_files:
            text = html_path.read_text(encoding="utf-8")
            new_text = _insert_into_html(
                text, "<!-- BEGIN LANCE-AM-1 -->", "<!-- END LANCE-AM-1 -->", marker_html
            )
            _write_if_changed(html_path, new_text, changes, "AM-1(html)")

    return touched_nginx


def _extract_remapped_port(entry: dict[str, Any]) -> tuple[int | None, int | None]:
    am2 = entry.get("am2_port") or {}
    orig = am2.get("original_port")
    remapped = am2.get("remapped_port")
    if remapped is None and isinstance(entry.get("remapped_ports"), dict):
        for k, v in entry["remapped_ports"].items():
            try:
                orig = int(k)
                remapped = int(v)
                break
            except (TypeError, ValueError):
                continue
    try:
        orig_i = int(orig) if orig is not None else None
        remapped_i = int(remapped) if remapped is not None else None
    except (TypeError, ValueError):
        return None, None
    return orig_i, remapped_i


def _apply_am2_ports(
    entry: dict[str, Any],
    nginx_confs: list[Path],
    changes: list[str],
    services_to_restart: set[str],
) -> None:
    orig_port, remapped_port = _extract_remapped_port(entry)
    if remapped_port is None or (orig_port is not None and remapped_port == orig_port):
        return

    svc = str(entry.get("service") or "").lower()
    family = _protocol_family(svc) or _protocol_family(SERVICE_NAME)

    # Nginx listener port
    if family == "http" or orig_port == 80:
        for conf in nginx_confs:
            text = conf.read_text(encoding="utf-8")
            new_text = re.sub(
                r"(^\s*listen\s+)(?:\d+)(\b[^;]*;)",
                rf"\g<1>{remapped_port}\g<2>",
                text,
                flags=re.MULTILINE,
            )
            if _write_if_changed(conf, new_text, changes, f"AM-2(nginx:{remapped_port})"):
                services_to_restart.add("nginx")

    # Mosquitto listener port
    if family == "mqtt" or orig_port == 1883:
        mosq_dir = ROOT / "etc" / "mosquitto" / "conf.d"
        if mosq_dir.is_dir():
            for conf in sorted(mosq_dir.glob("*.conf")):
                text = conf.read_text(encoding="utf-8")
                target_ports = {1883, remapped_port}
                if orig_port is not None:
                    target_ports.add(orig_port)
                ports_re = "|".join(str(p) for p in sorted(target_ports))
                new_text = re.sub(
                    rf"(^\s*listener\s+)(?:{ports_re})(\b.*$)",
                    rf"\g<1>{remapped_port}\g<2>",
                    text,
                    flags=re.MULTILINE,
                )
                if _write_if_changed(conf, new_text, changes, f"AM-2(mosquitto:{remapped_port})"):
                    services_to_restart.add("mosquitto")

    # Redis port
    if family == "redis" or orig_port == 6379:
        redis_conf = ROOT / "etc" / "redis" / "redis.conf"
        if redis_conf.is_file():
            text = redis_conf.read_text(encoding="utf-8")
            if re.search(r"^\s*#?\s*port\s+\d+\b", text, flags=re.MULTILINE):
                new_text = re.sub(
                    r"^\s*#?\s*port\s+\d+\b.*$",
                    f"port {remapped_port}",
                    text,
                    count=1,
                    flags=re.MULTILINE,
                )
            else:
                sep = "" if (not text or text.endswith("\n")) else "\n"
                new_text = f"{text}{sep}port {remapped_port}\n"
            if _write_if_changed(redis_conf, new_text, changes, f"AM-2(redis:{remapped_port})"):
                services_to_restart.add("redis-server")


def _apply_am3_routes(
    entry: dict[str, Any],
    nginx_confs: list[Path],
    html_files: list[Path],
    changes: list[str],
) -> bool:
    am3 = entry.get("am3_renames") or {}
    routes = am3.get("routes") or {}
    if not isinstance(routes, dict) or not routes:
        return False

    location_lines: list[str] = []
    link_items: list[str] = []
    for orig_route, new_route in sorted(routes.items()):
        orig_clean = "/" + str(orig_route).strip().lstrip("/")
        new_clean = "/" + str(new_route).strip().lstrip("/")
        if not new_clean.endswith("/"):
            new_clean += "/"
        orig_seg = orig_clean.strip("/")
        backup_dir = ROOT / "var" / "www" / "html" / orig_seg
        if orig_seg and backup_dir.is_dir():
            location_lines.append(f"location {new_clean} {{")
            location_lines.append(f"    alias /var/www/html/{orig_seg}/;")
            location_lines.append("    autoindex on;")
            location_lines.append("}")
        else:
            target_prefix = orig_clean.rstrip("/") or "/"
            location_lines.append(f"location {new_clean} {{")
            location_lines.append(f"    rewrite ^{re.escape(new_clean)}(.*)$ {target_prefix}/$1 last;")
            location_lines.append("}")
        link_items.append(f'<a href="{new_clean}">{new_clean}</a>')

    touched_nginx = False
    block_body = "\n".join(location_lines)
    for conf in nginx_confs:
        text = conf.read_text(encoding="utf-8")
        new_text = _insert_into_nginx_server_block(
            text, "# BEGIN LANCE-AM-3", "# END LANCE-AM-3", block_body
        )
        if _write_if_changed(conf, new_text, changes, "AM-3(nginx)"):
            touched_nginx = True

    nav_html = '<nav class="lance-am3-routes">' + " ".join(link_items) + "</nav>"
    if html_files:
        for html_path in html_files:
            text = html_path.read_text(encoding="utf-8")
            new_text = _insert_into_html(
                text, "<!-- BEGIN LANCE-AM-3 -->", "<!-- END LANCE-AM-3 -->", nav_html
            )
            _write_if_changed(html_path, new_text, changes, "AM-3(html)")
    elif (ROOT / "var" / "www" / "html").is_dir():
        default_index = ROOT / "var" / "www" / "html" / "index.html"
        content = (
            "<!DOCTYPE html><html><body>\n"
            "<!-- BEGIN LANCE-AM-3 -->\n"
            f"{nav_html}\n"
            "<!-- END LANCE-AM-3 -->\n"
            "</body></html>\n"
        )
        _write_if_changed(default_index, content, changes, "AM-3(html-create)")

    return touched_nginx


def _apply_am5_comments(
    entry: dict[str, Any],
    html_files: list[Path],
    changes: list[str],
) -> None:
    am5 = entry.get("am5_noise") or {}
    comment = str(am5.get("comment") or "").strip()
    if not comment:
        return

    for html_path in html_files:
        text = html_path.read_text(encoding="utf-8")
        new_text = _insert_into_html(
            text, "<!-- BEGIN LANCE-AM-5 -->", "<!-- END LANCE-AM-5 -->", comment
        )
        _write_if_changed(html_path, new_text, changes, "AM-5(html)")


def _restart_active_services(services: set[str]) -> list[str]:
    restarted: list[str] = []
    if not LIVE_SYSTEM or not services:
        return restarted
    if shutil.which("systemctl") is None:
        return restarted

    for svc in sorted(services):
        active = subprocess.run(
            ["systemctl", "is-active", "--quiet", svc],
            check=False,
        )
        if active.returncode != 0:
            continue
        if svc == "nginx" and shutil.which("nginx") is not None:
            check_cfg = subprocess.run(["nginx", "-t"], check=False)
            if check_cfg.returncode != 0:
                print(f"[AM][WARN] nginx -t failed; skipping restart", file=sys.stderr)
                continue
        subprocess.run(["systemctl", "restart", svc], check=False)
        restarted.append(svc)
    return restarted


def main() -> int:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    services = manifest.get("services") or []
    if not isinstance(services, list):
        print("[AM] Invalid manifest: 'services' must be a list", file=sys.stderr)
        return 2

    entry = _match_entry(services, SERVICE_NAME)
    if entry is None:
        print(f"[AM] No matching manifest entry for service={SERVICE_NAME!r} (no-op)")
        return 0

    nginx_confs = _discover_nginx_configs(ROOT)
    html_files = _discover_html_indexes(ROOT)

    changes: list[str] = []
    services_to_restart: set[str] = set()

    if _apply_am1_nginx(entry, nginx_confs, html_files, changes):
        services_to_restart.add("nginx")

    _apply_am2_ports(entry, nginx_confs, changes, services_to_restart)

    if _apply_am3_routes(entry, nginx_confs, html_files, changes):
        services_to_restart.add("nginx")

    # Refresh HTML file list in case AM-3 created /var/www/html/index.html
    html_files = _discover_html_indexes(ROOT)
    _apply_am5_comments(entry, html_files, changes)

    restarted = _restart_active_services(services_to_restart)

    mode = "dry-run" if DRY_RUN else "applied"
    print(
        json.dumps(
            {
                "status": "ok",
                "mode": mode,
                "service": SERVICE_NAME,
                "matched_service_key": entry.get("service_key"),
                "changes": changes,
                "restarted_services": restarted,
            },
            sort_keys=True,
        )
    )
    return 0


sys.exit(main())
PYEOF
