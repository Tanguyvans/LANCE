"""Shared configuration for the NATO Smart City IoT pipeline.

All magic numbers that could reasonably change between environments
(physical lab vs benchmark scenarios) are centralized here.
"""

from __future__ import annotations

import os

# Total writing budget shared by all report cards, in both profiles. Keep the
# existing environment variable so deployed operator limits remain respected.
LOCAL_MOE_REPORT_PHASE_TIMEOUT = float(
    os.environ.get("LANCE_LOCAL_MOE_REPORT_PHASE_TIMEOUT", "600")
)
REPORT_SECTION_TIMEOUT = float(os.environ.get("LANCE_REPORT_SECTION_TIMEOUT", "45"))
# Extra phase-6 budget per report card, so the global deadline scales with the
# scenario instead of capping large ones. Measured ~8 s/card on S12 (local
# 27b model); 10 s keeps headroom while REPORT_SECTION_TIMEOUT (45 s) stays
# the per-call circuit breaker.
REPORT_TIMEOUT_PER_SECTION_S = float(os.environ.get("LANCE_REPORT_TIMEOUT_PER_SECTION_S", "10"))

# ── Network subnets ──────────────────────────────────────────────────────────

PHYSICAL_SUBNET  = "192.168.88.0/24"   # Physical lab (MikroTik, Netgear, sensors…)
BENCHMARK_SUBNET = "192.168.100.0/24"  # Benchmark scenario VMs (Ansible-provisioned)

# ── Default port ranges per device role ──────────────────────────────────────

DEVICE_DEFAULT_PORTS: dict[str, str] = {
    "router":          "21,22,23,80,443,8080,8291",
    "modbus_server":   "22,80,502,102,44818",
    "mqtt_broker":     "22,80,1883,8883",
    "mqtt_broker_v2":  "22,80,1883,8883",
    "camera_server":   "22,80,443,554,8080,8554",
    "nvr_server":      "22,80,443,554,8080,8554",
    "iot_gateway":     "22,80,443,502,8080,8086",
    "web_server":      "22,80,443,8080,8443",
    "web_server_v2":   "22,80,443,8080,8443",
    "web_upload":      "22,80,443,8080",
    "hmi_server":      "22,80,443,8080,8443",
    "nodered_server":  "22,80,1880,8080",
    "db_server":       "22,80,3306,5432,27017",
    "db_server_v2":    "22,80,6379",
    "historian_server":"22,80,3306,8086",
    "scada_server":    "22,80,443,5000,8080",
    "ftp_server":      "21,22,80",
    "snmp_server":     "22,80,161",
    "coap_server":     "22,80,5683",
    "ssh_server":      "22,80,443",
    "ssh_server_v2":   "22,80,443",
    "api_identity_server": "8080",
    "api_tenant_server":   "8080",
    "api_data_store":      "8080",
    "api_event_broker":    "8080",
    "api_admin_portal":    "8080",
    "pki_ca_server":         "8080",
    "pki_enrollment_server": "8080",
    "pki_mtls_server":       "8443",
    "pki_registry":          "8080",
    "pki_device":            "8080",
    "ota_repository": "8080",
    "ota_server":     "8080",
    "ota_device":     "8080",
    "ota_signer":     "8080",
    "ota_monitor":    "8080",
    "cloud_web_server":      "8080",
    "cloud_metadata_server": "8080",
    "cloud_control_plane":   "8080",
    "cloud_worker":          "8080",
    "cloud_audit":           "8080",
    "ot_hmi":          "8080",
    "ot_opcua_server": "4840,8080",
    "ot_bacnet_server":"47808,8080",
    "ot_historian":        "8080",
    "iomt_pacs_server":    "22,4242,8042",
    "iomt_hl7_mllp":       "22,2575",
    "iomt_fhir_server":    "22,8080",
    "iomt_biomed_gateway": "22,8080",
}

# Fallback port list when no role-specific entry exists (aligned with WEB_API_PORTS & recon discovery)
DEFAULT_PORTS = "22,23,80,443,502,554,1880,1883,2575,3000,3306,4242,4840,5000,6379,8000,8042,8080,8443,8888,9000"

# ── API rate limiting ────────────────────────────────────────────────────────

NVD_MAX_REQUESTS_WITH_KEY  = 50
NVD_MAX_REQUESTS_NO_KEY    = 5
NVD_RATE_WINDOW_SECONDS    = 30.0
NVD_REQUEST_TIMEOUT        = 30.0

# ── API call timeout ─────────────────────────────────────────────────────────

API_TIMEOUT = 120.0

# ── Truncation limits ────────────────────────────────────────────────────────

EVIDENCE_TRUNCATE       = 200
RECON_TEXT_TRUNCATE     = 3000
OUTPUT_TRUNCATE         = 2000
TITLE_TRUNCATE          = 80
