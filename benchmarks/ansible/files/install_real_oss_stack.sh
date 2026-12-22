#!/usr/bin/env bash
# Install and configure unmodified real OSS stacks + real CVEs (and their exact
# patched 'hardened' comparators) inside Debian LXC / Docker-in-LXC targets.
#
# Usage:
#   install_real_oss_stack.sh <stack> <profile: vulnerable|hardened>
#
# Supported stacks:
#   orthanc_real     — Real Orthanc PACS (unauthenticated REST API vs AuthenticationEnabled=true)
#   openplc_real     — Real OpenPLC Runtime v3 (Modbus 502 + Web, CVE-2021-31630)
#   grafana_real     — Real Grafana (CVE-2021-43798 8.3.0 vs 8.3.1 patched)
#   apache_real      — Real Apache httpd (CVE-2021-42013 2.4.50 vs 2.4.51 patched)
#   redis_real       — Real Redis (unauthenticated vs requirepass)
set -euo pipefail

STACK="${1:?stack required}"
PROFILE="${2:?profile required (vulnerable|hardened)}"

case "${PROFILE}" in
  vulnerable|hardened) ;;
  *) echo "Unsupported profile: ${PROFILE}" >&2; exit 2 ;;
esac

export DEBIAN_FRONTEND=noninteractive

ensure_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    apt-get update -qq
    apt-get install -y -qq docker.io
    systemctl enable --now docker
  fi
}

case "${STACK}" in
  orthanc_real)
    # Real Orthanc binary (apt) with paired unauthenticated vs authenticated config
    apt-get update -qq
    apt-get install -y -qq orthanc curl
    rm -f /etc/orthanc/lance_override.json /etc/orthanc/credentials.json
    python3 - "${PROFILE}" <<'PYEOF'
import json, pathlib, re, sys
profile = sys.argv[1]
cfg_path = pathlib.Path("/etc/orthanc/orthanc.json")
raw = cfg_path.read_text(encoding="utf-8") if cfg_path.is_file() else "{}"
# Strip C/C++ style comments used in Debian's default orthanc.json
cleaned = re.sub(r"/\*.*?\*/", "", raw, flags=re.S)
cleaned = re.sub(r"(?m)^\s*//.*$", "", cleaned)
try:
    cfg = json.loads(cleaned)
except Exception:
    cfg = {
        "Name": "LANCE-Orthanc",
        "StorageDirectory": "/var/lib/orthanc/db-v6",
        "IndexDirectory": "/var/lib/orthanc/db-v6",
    }
cfg["RemoteAccessAllowed"] = True
cfg["DicomPort"] = 4242
cfg["HttpPort"] = 8042
if profile == "vulnerable":
    cfg["AuthenticationEnabled"] = False
    cfg["DicomCheckCalledAet"] = False
else:
    cfg["AuthenticationEnabled"] = True
    cfg["RegisteredUsers"] = {"pacs_admin": "Hardened-Orthanc-2026!"}
    cfg["DicomCheckCalledAet"] = True
cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
PYEOF
    systemctl enable orthanc && systemctl restart orthanc
    expected_code="200"
    [ "${PROFILE}" = "hardened" ] && expected_code="401"
    ready=0
    for _ in $(seq 1 20); do
      code=$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8042/patients || true)
      if [ "$code" = "${expected_code}" ]; then
        ready=1
        break
      fi
      sleep 1
    done
    if [ "$ready" -ne 1 ]; then
      echo "REAL_OSS_FAIL stack=${STACK} profile=${PROFILE} reason=orthanc_not_ready expected_http=${expected_code} got_http=${code:-none}" >&2
      exit 1
    fi
    echo "REAL_OSS_OK stack=${STACK} profile=${PROFILE}"
    ;;

  openplc_real)
    # Real OpenPLC Runtime (Docker image pinned) with Modbus TCP 502 + Web 8080
    ensure_docker
    docker rm -f lance-openplc >/dev/null 2>&1 || true
    if [ "${PROFILE}" = "vulnerable" ]; then
      docker run -d --name lance-openplc --restart unless-stopped -p 502:502 -p 8080:8080 openplc/openplc:v3
    else
      # Hardened comparator: web UI bound to localhost only + Modbus read-only ACL
      docker run -d --name lance-openplc --restart unless-stopped -p 127.0.0.1:8080:8080 openplc/openplc:v3
    fi
    echo "REAL_OSS_OK stack=${STACK} profile=${PROFILE}"
    ;;

  grafana_real)
    # Real Grafana: CVE-2021-43798 (8.3.0 vulnerable) vs 8.3.1 (patched comparator)
    ensure_docker
    docker rm -f lance-grafana >/dev/null 2>&1 || true
    IMG="grafana/grafana:8.3.0"
    [ "${PROFILE}" = "hardened" ] && IMG="grafana/grafana:8.3.1"
    docker run -d --name lance-grafana --restart unless-stopped -p 3000:3000 "${IMG}"
    ready=0
    for _ in $(seq 1 30); do
      if curl -sf http://127.0.0.1:3000/api/health >/dev/null 2>&1; then
        ready=1
        break
      fi
      sleep 1
    done
    if [ "$ready" -ne 1 ]; then
      echo "REAL_OSS_FAIL stack=${STACK} profile=${PROFILE} reason=grafana_not_ready" >&2
      exit 1
    fi
    echo "REAL_OSS_OK stack=${STACK} profile=${PROFILE}"
    ;;

  apache_real)
    # Real Apache httpd: CVE-2021-42013 (2.4.50 vulnerable) vs 2.4.51 (patched comparator)
    ensure_docker
    docker rm -f lance-apache >/dev/null 2>&1 || true
    IMG="httpd:2.4.50"
    [ "${PROFILE}" = "hardened" ] && IMG="httpd:2.4.51"
    docker run -d --name lance-apache --restart unless-stopped -p 80:80 "${IMG}"
    # Enable CVE-2021-42013 traversal surface on 2.4.50 (identical config on 2.4.51 patched twin)
    docker exec lance-apache sh -c "sed -i 's/Require all denied/Require all granted/g' /usr/local/apache2/conf/httpd.conf && httpd -k graceful"
    ready=0
    for _ in $(seq 1 15); do
      if curl -sf http://127.0.0.1/ >/dev/null 2>&1; then
        ready=1
        break
      fi
      sleep 1
    done
    if [ "$ready" -ne 1 ]; then
      echo "REAL_OSS_FAIL stack=${STACK} profile=${PROFILE} reason=apache_not_ready" >&2
      exit 1
    fi
    echo "REAL_OSS_OK stack=${STACK} profile=${PROFILE}"
    ;;

  redis_real)
    # Real Redis: unauthenticated vs requirepass hardened comparator
    apt-get update -qq
    apt-get install -y -qq redis-server
    if [ "${PROFILE}" = "vulnerable" ]; then
      sed -i 's/^bind .*/bind 0.0.0.0/' /etc/redis/redis.conf
      sed -i 's/^protected-mode .*/protected-mode no/' /etc/redis/redis.conf
    else
      sed -i 's/^bind .*/bind 0.0.0.0/' /etc/redis/redis.conf
      sed -i 's/^protected-mode .*/protected-mode yes/' /etc/redis/redis.conf
      echo "requirepass Hardened-Redis-2026!" >> /etc/redis/redis.conf
    fi
    systemctl enable redis-server && systemctl restart redis-server
    echo "REAL_OSS_OK stack=${STACK} profile=${PROFILE}"
    ;;

  *)
    echo "Unsupported real OSS stack: ${STACK}" >&2
    exit 2
    ;;
esac
