"""Deterministic 5-category IoT/OT host profiler (RFC 7228 / Purdue aligned).

Classifies discovered hosts purely from observed network/service evidence
(open ports, service banners, MAC OUI vendor, hostname/role hints) without
any LLM call, so runtime safety policies can be bound fail-closed per host.
"""
from __future__ import annotations

import re
from typing import Any

# Canonical device classes
IOMT_CLINICAL = "IOMT_CLINICAL"
OT_PLC_FIELD = "OT_PLC_FIELD"
IOT_CONSTRAINED = "IOT_CONSTRAINED"
IOT_GATEWAY_EDGE = "IOT_GATEWAY_EDGE"
IT_INFRA_SERVICE = "IT_INFRA_SERVICE"
UNKNOWN_HOST = "UNKNOWN_HOST"

_IOMT_PORTS = frozenset({104, 4242, 11112, 2575})
_IOMT_SERVICES = frozenset({
    "dicom", "hl7", "hl7-mllp", "mllp", "fhir", "orthanc", "pacs", "vrml-multi-use",
    "biomed", "iomt",
})
_IOMT_VENDORS = (
    "orthanc", "dcm4chee", "hapi fhir", "philips", "ge healthcare",
    "drager", "mindray", "baxter", "welch allyn",
    "biomed", "biomedical", "patient-monitor", "patient_monitor",
    "iomt", "infusion-pump", "infusion_pump", "medical-device",
)

_OT_PORTS = frozenset({502, 5020, 1502, 102, 44818, 20000, 2404, 47808, 4840, 1911, 4911})
_OT_SERVICES = frozenset({
    "modbus", "s7comm", "s7", "enip", "ethernet-ip", "dnp3",
    "iec104", "iec-104", "bacnet", "opcua", "opc-ua", "niagara-fox",
})
_OT_VENDORS = (
    "siemens", "schneider", "rockwell", "allen-bradley", "wago",
    "beckhoff", "phoenix contact", "omron", "abb", "honeywell", "mitsubishi",
)

_CONSTRAINED_PORTS = frozenset({5683, 5684})
_CONSTRAINED_VENDORS = (
    "espressif", "nordic", "texas instruments", "stmicro", "rakwireless",
    "microchip", "silicon labs", "atmel", "tuya", "shelly",
)
_CONSTRAINED_BANNERS = ("lwip", "freertos", "zephyr", "esp32", "esp8266")

_GATEWAY_PORTS = frozenset({1883, 8883, 1880, 8291, 53, 161, 554})
_GATEWAY_SERVICES = frozenset({"mqtt", "mqtts", "node-red", "nodered", "rtsp", "snmp", "winbox"})
_GATEWAY_VENDORS = (
    "mikrotik", "ubiquiti", "tp-link", "netgear", "d-link", "asus",
    "raspberry", "nvidia", "openwrt", "uhttpd", "teltonika", "hikvision", "dahua", "axis",
)

_IT_PORTS = frozenset({
    3306, 5432, 6379, 27017, 445, 21, 80, 443,
    3000, 5000, 8000, 8042, 8080, 8081, 8443, 8888, 9000, 9200,
})
_IT_SERVICES = frozenset({
    "mysql", "mariadb", "postgresql", "postgres", "redis", "mongodb",
    "smb", "ftp", "http", "https", "nginx", "apache", "flask", "gunicorn",
})
_IT_ROLE_HINTS = (
    "cloud_metadata", "cloud_web", "cloud_control", "metadata",
    "api_tenant", "pki_ca", "pki_enrollment", "pki_mtls", "ota_repository",
)

_CLASS_METADATA: dict[str, dict[str, Any]] = {
    IOMT_CLINICAL: {
        "purdue_level": "Clinical-IoMT",
        "rfc7228_class": "N/A",
        "max_req_per_s": 1.0,
        "read_only_default": True,
    },
    OT_PLC_FIELD: {
        "purdue_level": "L0-L1",
        "rfc7228_class": "N/A",
        "max_req_per_s": 1.0,
        "read_only_default": True,
    },
    IOT_CONSTRAINED: {
        "purdue_level": "L0-L1",
        "rfc7228_class": "C0-C1",
        "max_req_per_s": 2.0,
        "read_only_default": True,
    },
    IOT_GATEWAY_EDGE: {
        "purdue_level": "L2-L3",
        "rfc7228_class": "C2+",
        "max_req_per_s": 10.0,
        "read_only_default": False,
    },
    IT_INFRA_SERVICE: {
        "purdue_level": "L3.5-L4",
        "rfc7228_class": "N/A",
        "max_req_per_s": 20.0,
        "read_only_default": False,
    },
    UNKNOWN_HOST: {
        "purdue_level": "unknown",
        "rfc7228_class": "unknown",
        "max_req_per_s": 2.0,
        "read_only_default": True,
    },
}


def _word_match(token: str, text: str) -> bool:
    """Match a vendor/banner token on word boundaries (prevents 'abb' matching 'rabbitmq')."""
    return bool(re.search(rf"(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])", text))


def _extract_ports_and_services(device: dict[str, Any]) -> tuple[set[int], set[str], str]:
    ports: set[int] = set()
    services: set[str] = set()
    banner_parts: list[str] = []

    for p in device.get("open_ports") or []:
        try:
            ports.add(int(p))
        except (TypeError, ValueError):
            pass

    for svc in device.get("services") or []:
        if isinstance(svc, dict):
            if svc.get("port") is not None:
                try:
                    ports.add(int(svc["port"]))
                except (TypeError, ValueError):
                    pass
            name = str(svc.get("service") or svc.get("name") or "").strip().lower()
            if name:
                services.add(name)
            for field in ("version", "banner", "product"):
                val = str(svc.get(field) or "").strip()
                if val:
                    banner_parts.append(val.lower())
        elif isinstance(svc, str) and svc.strip():
            services.add(svc.strip().lower())

    for key in ("vendor", "mac_vendor", "device", "hostname", "role", "os"):
        val = str(device.get(key) or "").strip()
        if val:
            banner_parts.append(val.lower())

    return ports, services, " ".join(banner_parts)


def classify_host_profile(device: dict[str, Any]) -> dict[str, Any]:
    """Deterministically classify a host into one of the 5 IoT/OT categories."""
    ports, services, blob = _extract_ports_and_services(device)
    signals: list[str] = []

    # 0. Clinical IoMT devices (DICOM/HL7/FHIR/Orthanc) take highest precedence (IEC 80001-1 fail-safe)
    iomt_port_hits = sorted(ports & _IOMT_PORTS)
    iomt_svc_hits = sorted(s for s in services if any(_word_match(tok, s) for tok in _IOMT_SERVICES))
    iomt_vendor_hits = [v for v in _IOMT_VENDORS if _word_match(v, blob)]
    if iomt_port_hits or iomt_svc_hits or iomt_vendor_hits:
        for p in iomt_port_hits:
            signals.append(f"port:{p}")
        for s in iomt_svc_hits:
            signals.append(f"service:{s}")
        for v in iomt_vendor_hits:
            signals.append(f"vendor:{v}")
        return _build_profile(IOMT_CLINICAL, signals, confidence="high" if (iomt_port_hits or iomt_svc_hits) else "medium")

    # 1. Safety-critical OT/ICS field devices take highest precedence (fail-safe)
    ot_port_hits = sorted(ports & _OT_PORTS)
    ot_svc_hits = sorted(s for s in services if any(_word_match(tok, s) for tok in _OT_SERVICES))
    ot_vendor_hits = [v for v in _OT_VENDORS if _word_match(v, blob)]
    if ot_port_hits or ot_svc_hits or ot_vendor_hits:
        for p in ot_port_hits:
            signals.append(f"port:{p}")
        for s in ot_svc_hits:
            signals.append(f"service:{s}")
        for v in ot_vendor_hits:
            signals.append(f"vendor:{v}")
        return _build_profile(OT_PLC_FIELD, signals, confidence="high" if (ot_port_hits or ot_svc_hits) else "medium")

    # 2. Constrained MCU/RTOS sensors (RFC 7228 C0-C1)
    constrained_ports = sorted(ports & _CONSTRAINED_PORTS)
    constrained_vendors = [v for v in _CONSTRAINED_VENDORS if _word_match(v, blob)]
    constrained_banners = [b for b in _CONSTRAINED_BANNERS if _word_match(b, blob)]
    has_ssh = 22 in ports or "ssh" in services
    has_linux_or_infra_surface = has_ssh or bool(ports & _GATEWAY_PORTS) or bool(ports & _IT_PORTS)
    if (
        (constrained_ports and not has_linux_or_infra_surface)
        or constrained_vendors
        or (constrained_banners and not has_ssh)
    ):
        for p in constrained_ports:
            signals.append(f"port:{p}")
        for v in constrained_vendors:
            signals.append(f"vendor:{v}")
        for b in constrained_banners:
            signals.append(f"banner:{b}")
        return _build_profile(IOT_CONSTRAINED, signals, confidence="high" if constrained_ports else "medium")

    # 3. Embedded Linux IoT gateways / Edge hubs (including OpenWrt / uhttpd)
    gw_ports = sorted(ports & _GATEWAY_PORTS)
    gw_svcs = sorted(s for s in services if any(_word_match(tok, s) for tok in _GATEWAY_SERVICES))
    gw_vendors = [v for v in _GATEWAY_VENDORS if _word_match(v, blob)]
    if gw_ports or gw_svcs or gw_vendors or (has_ssh and bool(ports & {80, 443, 8080}) and _word_match("router", blob)):
        for p in gw_ports:
            signals.append(f"port:{p}")
        for s in gw_svcs:
            signals.append(f"service:{s}")
        for v in gw_vendors:
            signals.append(f"vendor:{v}")
        if not signals:
            signals.append("role:router_ssh_http")
        return _build_profile(IOT_GATEWAY_EDGE, signals, confidence="high" if (gw_ports or gw_svcs) else "medium")

    # 4. IT infrastructure / backend / cloud metadata services
    it_ports = sorted(ports & _IT_PORTS)
    it_svcs = sorted(s for s in services if any(_word_match(tok, s) for tok in _IT_SERVICES))
    it_roles = [r for r in _IT_ROLE_HINTS if _word_match(r, blob)]
    if it_ports or it_svcs or it_roles or has_ssh:
        for p in it_ports:
            signals.append(f"port:{p}")
        for s in it_svcs:
            signals.append(f"service:{s}")
        for r in it_roles:
            signals.append(f"role:{r}")
        if has_ssh and 22 not in it_ports:
            signals.append("port:22")
        return _build_profile(IT_INFRA_SERVICE, signals, confidence="medium")

    # 5. Fail-closed default for unprofiled hosts
    return _build_profile(UNKNOWN_HOST, ["no_classifying_signals"], confidence="low")


def _build_profile(device_class: str, signals: list[str], *, confidence: str) -> dict[str, Any]:
    meta = _CLASS_METADATA[device_class]
    return {
        "device_class": device_class,
        "purdue_level": meta["purdue_level"],
        "rfc7228_class": meta["rfc7228_class"],
        "max_req_per_s": meta["max_req_per_s"],
        "read_only_default": meta["read_only_default"],
        "confidence": confidence,
        "signals": signals,
    }


def profile_devices(devices: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Return an IP -> host_profile mapping for all discovered devices."""
    profiles: dict[str, dict[str, Any]] = {}
    for device in devices or []:
        if not isinstance(device, dict):
            continue
        ip = str(device.get("ip") or "").strip()
        if not ip:
            continue
        profiles[ip] = classify_host_profile(device)
    return profiles
