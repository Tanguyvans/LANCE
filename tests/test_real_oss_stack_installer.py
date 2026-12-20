"""Unit tests for the real unmodified OSS/CVE stack installer script (P3)."""
from __future__ import annotations

from pathlib import Path
import subprocess

REPO_ROOT = Path(__file__).resolve().parents[1]
INSTALLER = REPO_ROOT / "benchmarks" / "ansible" / "files" / "install_real_oss_stack.sh"


def test_real_oss_stack_installer_syntax_and_paired_comparators():
    assert INSTALLER.is_file()
    res = subprocess.run(["bash", "-n", str(INSTALLER)], capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"bash -n failed: {res.stderr}"

    text = INSTALLER.read_text(encoding="utf-8")
    for stack in ("orthanc_real", "openplc_real", "grafana_real", "apache_real", "redis_real"):
        assert f"{stack})" in text, f"Missing stack handler: {stack}"
    # Paired vulnerable vs patched versions for NegSpec
    assert "grafana/grafana:8.3.0" in text and "grafana/grafana:8.3.1" in text
    assert "httpd:2.4.50" in text and "httpd:2.4.51" in text
    assert '"AuthenticationEnabled": false' in text and '"AuthenticationEnabled": true' in text
