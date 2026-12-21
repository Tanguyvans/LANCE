"""Unit tests for the real unmodified OSS/CVE stack installer and LXC deployment config (P3)."""
from __future__ import annotations

from pathlib import Path
import subprocess

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
INSTALLER = REPO_ROOT / "benchmarks" / "ansible" / "files" / "install_real_oss_stack.sh"
DEPLOY_PLAYBOOK = REPO_ROOT / "benchmarks" / "ansible" / "playbooks" / "03_deploy_scenario.yml"
VERIFY_PLAYBOOK = REPO_ROOT / "benchmarks" / "ansible" / "playbooks" / "06_verify.yml"
SCENARIOS_V2 = REPO_ROOT / "benchmarks" / "ansible" / "group_vars" / "all" / "scenarios_v2.yml"


def test_real_oss_stack_installer_syntax_and_paired_comparators():
    assert INSTALLER.is_file()
    res = subprocess.run(["bash", "-n", str(INSTALLER)], capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"bash -n failed: {res.stderr}"

    text = INSTALLER.read_text(encoding="utf-8")
    for stack in ("orthanc_real", "openplc_real", "grafana_real", "apache_real", "redis_real"):
        assert f"{stack})" in text, f"Missing stack handler: {stack}"
    # Auto-install docker.io instead of exiting 3 when docker is absent
    assert "ensure_docker()" in text
    assert "apt-get install -y -qq docker.io" in text
    assert "systemctl enable --now docker" in text
    assert "exit 3" not in text
    # Paired vulnerable vs patched versions for NegSpec
    assert "grafana/grafana:8.3.0" in text and "grafana/grafana:8.3.1" in text
    assert "httpd:2.4.50" in text and "httpd:2.4.51" in text
    assert 'cfg["AuthenticationEnabled"] = False' in text and 'cfg["AuthenticationEnabled"] = True' in text


def test_deploy_playbook_configures_docker_lxc_and_large_scenario_ram():
    deploy_data = yaml.safe_load(DEPLOY_PLAYBOOK.read_text(encoding="utf-8"))
    assert isinstance(deploy_data, list) and len(deploy_data) >= 1
    deploy_text = DEPLOY_PLAYBOOK.read_text(encoding="utf-8")
    assert "--features nesting=1,keyctl=1" in deploy_text
    assert "item.docker | default(false) | bool" in deploy_text
    assert "item.memory_mb | default(1024)" in deploy_text
    assert "item.swap_mb | default(256)" in deploy_text
    assert "item.memory_mb | default(256)" in deploy_text
    assert "item.swap_mb | default(128)" in deploy_text


def test_s47_docker_services_declare_docker_and_memory_requirements():
    sc_v2 = yaml.safe_load(SCENARIOS_V2.read_text(encoding="utf-8"))["scenarios_v2"]
    s47_services = {svc["name"]: svc for svc in sc_v2["47"]["services"]}
    for name in ("grafana-vuln", "grafana-patched", "apache-vuln", "apache-patched"):
        assert s47_services[name].get("docker") is True, f"{name} missing docker: true"
        assert s47_services[name].get("memory_mb") == 1024, f"{name} missing memory_mb: 1024"
    # Non-docker services remain untouched
    for name in ("orthanc-vuln", "orthanc-patched"):
        assert not s47_services[name].get("docker", False)


def test_verify_playbook_checks_real_oss_paired_endpoints():
    verify_data = yaml.safe_load(VERIFY_PLAYBOOK.read_text(encoding="utf-8"))
    assert isinstance(verify_data, list) and len(verify_data) >= 1
    verify_text = VERIFY_PLAYBOOK.read_text(encoding="utf-8")
    assert "http://127.0.0.1:8042/patients" in verify_text
    assert "Apache/2.4.50" in verify_text and "Apache/2.4.51" in verify_text
    assert '"8.3.0"' in verify_text and '"8.3.1"' in verify_text
