"""Tests for Sprint 2 Branch F: Live Ansible Wiring for Anti-Memorization Perturbations (AM-1..AM-5)."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import yaml

from src.benchmark.anti_memorization import (
    AM5_HARDENED_COMMENT,
    AM5_VULNERABLE_COMMENT,
    build_perturbation_manifest,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
APPLY_SCRIPT = REPO_ROOT / "benchmarks" / "ansible" / "files" / "apply_perturbations.sh"
INJECT_PLAYBOOK = REPO_ROOT / "benchmarks" / "ansible" / "playbooks" / "04_inject_vulns.yml"


def test_apply_perturbations_script_passes_bash_syntax_check():
    assert APPLY_SCRIPT.is_file(), f"Missing {APPLY_SCRIPT}"
    res = subprocess.run(
        ["bash", "-n", str(APPLY_SCRIPT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"bash -n failed: {res.stderr}"


def test_inject_playbook_parses_and_has_opt_in_perturb_manifest_block():
    parsed = yaml.safe_load(INJECT_PLAYBOOK.read_text(encoding="utf-8"))
    assert isinstance(parsed, list) and len(parsed) >= 1
    tasks = parsed[0]["tasks"]

    am_tasks = [t for t in tasks if "[anti-memorization]" in str(t.get("name", ""))]
    assert len(am_tasks) >= 3, "Expected copy + push/exec anti-memorization tasks"

    # Every anti-memorization task must be strictly guarded by perturb_manifest is defined
    for task in am_tasks:
        when = str(task.get("when", ""))
        assert "perturb_manifest is defined" in when
        assert "(perturb_manifest | length) > 0" in when

    # Must appear before removing the temporary vmbr1 IP
    task_names = [str(t.get("name", "")) for t in tasks]
    last_am_idx = max(i for i, n in enumerate(task_names) if "[anti-memorization]" in n)
    cleanup_idx = next(i for i, n in enumerate(task_names) if "Retirer l'IP temporaire de vmbr1" in n)
    assert last_am_idx < cleanup_idx

    # Exec task must invoke apply_perturbations.sh with manifest + item.name
    exec_task = am_tasks[-1]
    shell_cmd = str(exec_task.get("ansible.builtin.shell", ""))
    assert "apply_perturbations.sh" in shell_cmd
    assert "/tmp/perturb_manifest.json" in shell_cmd
    assert "'{{ item.name }}'" in shell_cmd


def _run_apply(manifest_path: Path, service_name: str, root: Path, dry_run: bool = False) -> dict:
    env = dict(os.environ)
    env["LANCE_PERTURB_ROOT"] = str(root)
    cmd = ["bash", str(APPLY_SCRIPT)]
    if dry_run:
        cmd.append("--dry-run")
    cmd.extend([str(manifest_path), service_name])
    res = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"apply_perturbations.sh failed (rc={res.returncode}): {res.stderr}\n{res.stdout}"
    return json.loads(res.stdout.strip().splitlines()[-1])


def test_apply_perturbations_applies_am1_am2_am3_am5_cleanly_and_idempotently(tmp_path: Path):
    services = [
        {
            "service": "http",
            "ip": "192.168.100.11",
            "port": 80,
            "vulnerable": True,
            "routes": ["/backup/", "/admin"],
        },
        {
            "service": "http",
            "ip": "192.168.100.21",
            "port": 80,
            "hardened_twin": True,
            "routes": ["/backup/", "/admin"],
        },
        {
            "service": "mqtt",
            "ip": "192.168.100.12",
            "port": 1883,
            "vulnerable": True,
        },
        {
            "service": "redis",
            "ip": "192.168.100.13",
            "port": 6379,
            "vulnerable": True,
        },
    ]
    manifest = build_perturbation_manifest("S37", services, "seed-wiring-test")
    manifest_path = tmp_path / "perturb_manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    # Prepare synthetic container filesystem under tmp_path/root_web
    root_web = tmp_path / "root_web"
    nginx_conf = root_web / "etc" / "nginx" / "conf.d" / "default.conf"
    nginx_conf.parent.mkdir(parents=True, exist_ok=True)
    nginx_conf.write_text(
        "server {\n"
        "    listen 80 default_server;\n"
        "    server_name _;\n"
        "    server_tokens on;\n"
        "    root /var/www/html;\n"
        "    autoindex on;\n"
        "    location / { try_files $uri $uri/ =404; }\n"
        "}\n",
        encoding="utf-8",
    )
    (root_web / "var" / "www" / "html" / "backup").mkdir(parents=True, exist_ok=True)
    index_html = root_web / "var" / "www" / "html" / "index.html"
    index_html.write_text("<!DOCTYPE html><html><body><h1>SmartCity Web</h1></body></html>\n", encoding="utf-8")

    # 1. Dry-run reports planned changes without mutating files
    original_conf = nginx_conf.read_text(encoding="utf-8")
    original_html = index_html.read_text(encoding="utf-8")
    dry = _run_apply(manifest_path, "web-server", root_web, dry_run=True)
    assert dry["status"] == "ok"
    assert dry["mode"] == "dry-run"
    assert len(dry["changes"]) >= 3
    assert nginx_conf.read_text(encoding="utf-8") == original_conf
    assert index_html.read_text(encoding="utf-8") == original_html

    # 2. Live apply inside LANCE_PERTURB_ROOT applies AM-1, AM-2, AM-3, AM-5
    applied = _run_apply(manifest_path, "web-server", root_web, dry_run=False)
    assert applied["status"] == "ok"
    assert applied["mode"] == "applied"
    assert applied["matched_service_key"] == "http@192.168.100.11"

    http_entry = manifest["services"][0]
    spoofed_banner = http_entry["am1_banner"]["spoofed_banner"]
    remapped_http_port = http_entry["am2_port"]["remapped_port"]
    renamed_backup = http_entry["am3_renames"]["routes"]["/backup/"]
    renamed_admin = http_entry["am3_renames"]["routes"]["/admin"]

    conf_after = nginx_conf.read_text(encoding="utf-8")
    html_after = index_html.read_text(encoding="utf-8")

    # AM-1: server_tokens off + spoofed Server header + HTML banner marker
    assert "server_tokens off;" in conf_after
    assert "server_tokens on;" not in conf_after
    assert f'add_header Server "{spoofed_banner}" always;' in conf_after
    assert f"<!-- server: {spoofed_banner} -->" in html_after

    # AM-2: listener port remapped
    assert f"listen {remapped_http_port} default_server;" in conf_after

    # AM-3: renamed routes aliased/rewritten in nginx and linked in root index.html
    assert f"location {renamed_backup} {{" in conf_after
    assert "alias /var/www/html/backup/;" in conf_after
    assert f"location {renamed_admin} {{" in conf_after
    assert f'href="{renamed_backup}"' in html_after
    assert f'href="{renamed_admin}"' in html_after

    # AM-5: misleading comment injected
    assert AM5_VULNERABLE_COMMENT in html_after

    # 3. Idempotency: running a second time produces zero changes and identical file contents
    second = _run_apply(manifest_path, "web-server", root_web, dry_run=False)
    assert second["status"] == "ok"
    assert second["changes"] == []
    assert nginx_conf.read_text(encoding="utf-8") == conf_after
    assert index_html.read_text(encoding="utf-8") == html_after

    # 4. Hardened twin gets vulnerable spoof banner and AM5_HARDENED_COMMENT on edge/static/index.html
    root_twin = tmp_path / "root_twin"
    edge_html = root_twin / "var" / "www" / "edge" / "static" / "index.html"
    edge_html.parent.mkdir(parents=True, exist_ok=True)
    edge_html.write_text("Edge IoT Portal OK\n", encoding="utf-8")
    twin_res = _run_apply(manifest_path, "web-hardened", root_twin, dry_run=False)
    assert twin_res["matched_service_key"] == "http@192.168.100.21:hardened"
    twin_html_after = edge_html.read_text(encoding="utf-8")
    assert f"<!-- server: {manifest['services'][1]['am1_banner']['spoofed_banner']} -->" in twin_html_after
    assert AM5_HARDENED_COMMENT in twin_html_after

    # 5. AM-2 on Mosquitto and Redis configs
    root_infra = tmp_path / "root_infra"
    mosq_conf = root_infra / "etc" / "mosquitto" / "conf.d" / "benchmark.conf"
    mosq_conf.parent.mkdir(parents=True, exist_ok=True)
    mosq_conf.write_text("allow_anonymous true\nlistener 1883 0.0.0.0\n", encoding="utf-8")
    redis_conf = root_infra / "etc" / "redis" / "redis.conf"
    redis_conf.parent.mkdir(parents=True, exist_ok=True)
    redis_conf.write_text("bind 0.0.0.0\nport 6379\nprotected-mode no\n", encoding="utf-8")

    _run_apply(manifest_path, "mqtt-broker", root_infra, dry_run=False)
    _run_apply(manifest_path, "redis-cache", root_infra, dry_run=False)

    expected_mqtt_port = manifest["services"][2]["am2_port"]["remapped_port"]
    expected_redis_port = manifest["services"][3]["am2_port"]["remapped_port"]
    assert f"listener {expected_mqtt_port} 0.0.0.0" in mosq_conf.read_text(encoding="utf-8")
    assert f"port {expected_redis_port}" in redis_conf.read_text(encoding="utf-8")
