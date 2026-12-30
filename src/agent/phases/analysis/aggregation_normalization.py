"""Normalize candidate copies, assess CVEs and record explicit exclusions."""
from __future__ import annotations

from copy import deepcopy
import json
import logging
import re
from urllib.parse import urlsplit

from src.agent.finding_policy import finding_semantic_issue, normalise_full_finding_semantics
from src.agent.vuln_taxonomy import canonicalize, is_noise
from src.benchmark.strict_v3 import OFFLINE_CVE_CATALOG, cve_is_allowed
from src.agent.phases.analysis.aggregation_context import AggregationContext, AggregationInputs
from src.agent.phases.analysis.compact import apply_compact_finding_policy
from src.agent.phases.analysis.evidence import _enrich_finding_structure, _sanitize_suggested_tools

log = logging.getLogger(__name__)


def validate_cve_claim(finding: dict, cve_search_evidence: dict, *, benchmark_split: str) -> None:
    """Annotate scoring compatibility; unknown compatibility remains schedulable."""
    validation = finding.get("cve_validation")
    validation = validation if isinstance(validation, dict) else {}
    query = str(validation.get("query", "")).strip().casefold()
    claimed_ids = [
        str(cve_id).upper()
        for cve_id in finding.get("cve_ids", [])
        if re.fullmatch(r"CVE-\d{4}-\d{4,}", str(cve_id).upper())
    ]
    assessments = {
        cve_id: cve_search_evidence.get((query, cve_id))
        for cve_id in claimed_ids
    }
    compatible_ids = [
        cve_id for cve_id, assessment in assessments.items()
        if assessment and assessment.get("status") == "compatible"
    ]
    observed_statuses = {
        assessment.get("status")
        for assessment in assessments.values()
        if assessment
    }
    catalog_compatible_ids = []
    validation_product = str(validation.get("observed_product") or finding.get("product") or "")
    validation_version = str(validation.get("observed_version") or finding.get("version") or "")
    if not claimed_ids:
        finding["_cve_structural_issue"] = (
            "CVE claim lacks a valid CVE identifier"
        )
    product_text = validation_product.casefold()
    fallback_product_text = " ".join(
        str(val or "")
        for val in (
            validation_product,
            query,
            finding.get("service_raw"),
            finding.get("service"),
            finding.get("title"),
        )
    ).casefold()
    catalog_products = {
        str(prod).casefold()
        for rec in OFFLINE_CVE_CATALOG.values()
        if isinstance(rec, dict)
        for prod in (rec.get("products") or ())
        if str(prod).strip()
    }
    product_tokens: list[str] = []
    if "dropbear" in product_text:
        product_tokens.append("dropbear")
        # The strict contract uses the product family, while
        # scanners commonly return "Dropbear sshd". Normalize
        # only the canonical CVE projection; raw evidence keeps
        # the full observed product string.
        finding["product"] = "Dropbear"
    elif "openssh" in product_text:
        product_tokens.append("openssh")
    elif re.search(r"\bssh\b", product_text):
        product_tokens.append("ssh")

    # Generically match any reviewed offline-catalog product (e.g. grafana,
    # apache, httpd, etc.) in observed product text or fallback query/service
    # metadata so non-SSH CVEs are validated identically to SSH CVEs.
    for prod in sorted(catalog_products):
        if prod in {"dropbear", "openssh", "ssh"} and product_tokens:
            continue
        if re.search(rf"\b{re.escape(prod)}\b", product_text):
            if prod not in product_tokens:
                product_tokens.append(prod)
    if not product_tokens:
        for prod in sorted(catalog_products):
            if re.search(rf"\b{re.escape(prod)}\b", fallback_product_text):
                if prod not in product_tokens:
                    product_tokens.append(prod)
    if not product_tokens and product_text.strip():
        first_tok = re.findall(r"[a-z][a-z0-9_-]{1,30}", product_text)
        if first_tok:
            product_tokens.append(first_tok[0])
    finding_text = " ".join(
        str(finding.get(key) or "")
        for key in ("title", "details", "evidence")
    )
    for claimed_id in claimed_ids:
        if (
            re.search(rf"(?i)\b{re.escape(claimed_id)}\b", finding_text)
            and product_tokens
            and validation_version
            and any(
                cve_is_allowed(claimed_id, [product], [validation_version])
                for product in product_tokens
            )
        ):
            catalog_compatible_ids.append(claimed_id)
    if (
        compatible_ids
        and len(compatible_ids) < len(claimed_ids)
    ):
        claim_status = "partially_validated"
        finding["accepted_for_scoring"] = False
    elif (
        compatible_ids
        and not catalog_compatible_ids
        and benchmark_split != "unassigned"
    ):
        # strict-v3 is released with a reviewed offline CVE
        # catalogue. A live/NVD-compatible claim outside that
        # catalogue remains an auditable candidate, but is not
        # promoted into the scored queue.
        claim_status = "unreviewed_catalog"
        finding["accepted_for_scoring"] = False
    elif compatible_ids:
        claim_status = "validated"
        finding["cve_ids"] = claimed_ids
        finding["accepted_for_scoring"] = True
    elif catalog_compatible_ids and len(catalog_compatible_ids) < len(claimed_ids):
        claim_status = "partially_validated_catalog"
        finding["accepted_for_scoring"] = False
    elif catalog_compatible_ids:
        # The archived search can be indeterminate when NVD has no
        # CPE range for a cross-vendor CVE such as Terrapin. The
        # reviewed offline catalogue remains authoritative when
        # the model supplied explicit CVE, product, version, and
        # evidence context. This preserves recall without
        # accepting free-form or future CVE claims.
        claim_status = "validated_catalog"
        finding["cve_ids"] = claimed_ids
        finding["accepted_for_scoring"] = True
    elif "conditional" in observed_statuses:
        claim_status = "conditional"
        finding["accepted_for_scoring"] = False
    elif "indeterminate" in observed_statuses:
        claim_status = "uncertain"
        finding["accepted_for_scoring"] = False
    elif (
        claimed_ids
        and all(assessment is not None for assessment in assessments.values())
        and observed_statuses == {"incompatible"}
    ):
        claim_status = "incompatible"
        finding["accepted_for_scoring"] = False
    else:
        claim_status = "unverified"
        finding["accepted_for_scoring"] = False
    finding["cve_claim_status"] = claim_status
    finding["cve_tool_evidence"] = {
        cve_id: assessment
        for cve_id, assessment in assessments.items()
        if assessment
    }


_CANONICAL_PROTOCOL_SERVICES = frozenset({
    "http", "https", "ssh", "mqtt", "mqtts", "mqtt-ws", "mqtt_websocket",
    "dicom", "hl7", "hl7-mllp", "mllp", "modbus", "opcua", "bacnet",
    "s7comm", "enip", "ethernet/ip", "snmp", "coap", "redis", "mysql",
    "mariadb", "ftp", "telnet", "dns", "smb", "tls", "rtsp",
})


def _observed_http_endpoints(context: AggregationContext) -> dict[tuple[str, int], str]:
    """Collect observed ``(ip, port) -> 'http'|'https'`` from Recon/Scanner artifacts."""
    observed: dict[tuple[str, int], str] = {}

    def _register(ip_val: object, port_val: object, svc_val: object) -> None:
        ip = str(ip_val or "").strip()
        if not ip:
            return
        try:
            port = int(port_val) if port_val not in (None, "") and not isinstance(port_val, bool) else 0
        except (TypeError, ValueError):
            port = 0
        if port <= 0:
            return
        svc = str(svc_val or "").strip().casefold()
        if svc in {"https", "ssl/http", "https-alt", "http-tls"}:
            observed[(ip, port)] = "https"
        elif svc in {"http", "http-alt", "http-proxy"}:
            observed.setdefault((ip, port), "http")

    for node in context.surface_nodes or []:
        if not isinstance(node, dict):
            continue
        ip = node.get("ip") or node.get("device_ip")
        for svc in (node.get("services") or node.get("ports") or []):
            if isinstance(svc, dict):
                _register(ip, svc.get("port"), svc.get("name") or svc.get("service"))

    recon_path = context.run_dir / "02_recon_evidence.json"
    if recon_path.is_file():
        try:
            recon = json.loads(recon_path.read_text(encoding="utf-8"))
            if isinstance(recon, dict):
                for host in (recon.get("hosts") or recon.get("devices") or []):
                    if not isinstance(host, dict):
                        continue
                    ip = host.get("ip") or host.get("device_ip")
                    for svc in (host.get("ports") or host.get("services") or []):
                        if isinstance(svc, dict):
                            _register(ip, svc.get("port"), svc.get("service") or svc.get("name"))
        except (OSError, ValueError, TypeError):
            pass

    scans_dir = context.run_dir / "03_scans"
    if scans_dir.is_dir():
        for scan_file in sorted(scans_dir.glob("*.json")):
            try:
                scan_doc = json.loads(scan_file.read_text(encoding="utf-8"))
            except (OSError, ValueError, TypeError):
                continue
            if not isinstance(scan_doc, dict):
                continue
            dev_ip = str(scan_doc.get("device_ip") or scan_doc.get("ip") or "").strip()
            scan_res = scan_doc.get("scan_results") if isinstance(scan_doc.get("scan_results"), dict) else scan_doc
            if not isinstance(scan_res, dict):
                continue
            for entries in scan_res.values():
                if not isinstance(entries, list):
                    continue
                for entry in entries:
                    if not isinstance(entry, dict):
                        continue
                    for resolved in (entry.get("resolved_services") or []):
                        if isinstance(resolved, dict) and resolved.get("identified_service") in {"http", "https"}:
                            _register(dev_ip, resolved.get("port"), resolved.get("identified_service"))
                    if entry.get("tool") == "curl_headers":
                        url = str((entry.get("kwargs") or {}).get("url") or "").strip()
                        raw_res = entry.get("result")
                        try:
                            parsed_res = json.loads(raw_res) if isinstance(raw_res, str) else (raw_res if isinstance(raw_res, dict) else {})
                        except (ValueError, TypeError):
                            parsed_res = {}
                        if not isinstance(parsed_res, dict):
                            parsed_res = {}
                        stdout = str(parsed_res.get("stdout") or "")
                        if url and re.match(r"^HTTP/[12](?:\.\d)?\s+\d{3}\b", stdout):
                            try:
                                u = urlsplit(url)
                                scheme = u.scheme.casefold()
                                port = u.port or (443 if scheme == "https" else 80)
                                _register(u.hostname or dev_ip, port, scheme)
                            except ValueError:
                                pass
    return observed


def _normalize_observed_http_service(
    finding: dict,
    observed_http: dict[tuple[str, int], str],
) -> None:
    """Separate application product names from the HTTP/HTTPS transport service.

    When Phase 3 puts an application name (e.g. ``grafana``, ``orthanc-http``,
    ``luci``) in ``service`` for a TCP port corroborated as HTTP/HTTPS by
    Recon/Scanner, canonicalize ``service`` to ``http``/``https`` while
    preserving ``service_raw`` and populating ``product`` if unset.
    Never overwrites distinct non-HTTP protocols (DICOM, HL7, MQTT-WS, SSH, ...).
    """
    raw_svc = str(finding.get("service") or "").strip()
    if not raw_svc:
        return
    svc_l = raw_svc.casefold()
    if svc_l in _CANONICAL_PROTOCOL_SERVICES:
        return
    proto = str(finding.get("protocol") or "").strip().casefold()
    if proto not in {"", "tcp"}:
        return
    ip = str(finding.get("device_ip") or "").strip()
    try:
        port = int(finding.get("port")) if finding.get("port") not in (None, "") and not isinstance(finding.get("port"), bool) else 0
    except (TypeError, ValueError):
        port = 0

    # Prefer corroborated Recon/Scanner HTTP(S) evidence first; only accept
    # compound *-http/*-https labels when corroborated on (ip, port) or when no
    # recon map was available for that host/port.
    target_svc: str | None = None
    if ip and port > 0 and (ip, port) in observed_http:
        target_svc = observed_http[(ip, port)]
    elif not observed_http:
        if svc_l.endswith(("-https", "_https")) or svc_l.startswith(("https-", "https_")):
            target_svc = "https"
        elif svc_l.endswith(("-http", "_http")) or svc_l.startswith(("http-", "http_")):
            target_svc = "http"

    if target_svc is None:
        return
    finding.setdefault("service_raw", raw_svc)
    if not str(finding.get("product") or "").strip():
        clean_prod = re.sub(r"(?i)(?:[-_](?:https?|api|rest|web))$", "", raw_svc).strip()
        if clean_prod:
            finding["product"] = clean_prod
    finding["service"] = target_svc


def normalize_candidates(context: AggregationContext, inputs: AggregationInputs) -> list[dict]:
    all_vulns = inputs.findings
    records_by_id = {record["candidate_id"]: record for record in inputs.records}
    compact_mode = context.compact_local
    surface_roles = context.surface_roles
    cve_search_evidence = inputs.cve_evidence
    catalog_tool_names = context.tool_names
    observed_http = _observed_http_endpoints(context)
    # Freeze the pre-filter identity. Later semantic normalization is an
    # operation to evaluate, not a reason to rewrite the candidate snapshot.
    for finding in all_vulns:
        candidate = deepcopy({key: value for key, value in finding.items() if not key.startswith("_")})
        candidate["type"] = canonicalize(candidate.get("type", ""))
        _enrich_finding_structure(candidate, strict_schema=not compact_mode)
        records_by_id[finding["_candidate_id"]]["candidate_finding"] = candidate
    if not compact_mode:
        # Normalize all candidates before semantic checks so related claims
        # (for example /api/devices and /api/status) can be reasoned about
        # together. Raw candidates remain untouched in the audit registry.
        for finding in all_vulns:
            finding["type"] = canonicalize(finding.get("type", ""))
            _enrich_finding_structure(finding, strict_schema=True)
            port = finding.get("port")
            if isinstance(port, str) and port.isdigit():
                finding["port"] = int(port)
        for finding in all_vulns:
            normalise_full_finding_semantics(
                finding,
                all_vulns,
                device_role=surface_roles.get(
                    str(finding.get("device_id") or ""), ""
                ),
            )

    device_id_to_ip: dict[str, str] = {}
    open_ports_by_ip: dict[str, set[int]] = {}
    for node in context.surface_nodes:
        if not isinstance(node, dict):
            continue
        nid = str(node.get("id") or "").strip()
        nip = str(node.get("ip") or "").strip()
        if nid and nip:
            device_id_to_ip[nid] = nip
        if nip:
            ports_set: set[int] = set()
            for svc in node.get("services") or []:
                if isinstance(svc, dict) and svc.get("port") is not None:
                    try:
                        p_int = int(svc["port"])
                        if p_int > 0:
                            ports_set.add(p_int)
                    except (TypeError, ValueError):
                        pass
            for raw_p in node.get("ports") or []:
                try:
                    p_int = int(raw_p)
                    if p_int > 0:
                        ports_set.add(p_int)
                except (TypeError, ValueError):
                    pass
            if ports_set:
                open_ports_by_ip[nip] = ports_set

    for udp_ip, udp_ports in (inputs.observed_udp_ports or {}).items():
        open_ports_by_ip.setdefault(udp_ip, set()).update(udp_ports)

    for finding in all_vulns:
        _sanitize_suggested_tools(finding, catalog_names=catalog_tool_names)
        finding["type"] = canonicalize(finding.get("type", ""))
        if compact_mode:
            _enrich_finding_structure(finding)
            apply_compact_finding_policy(finding)
        else:
            _enrich_finding_structure(finding, strict_schema=True)
        port = finding.get("port")
        if isinstance(port, str) and port.isdigit():
            finding["port"] = int(port)
        _normalize_observed_http_service(finding, observed_http)
        if finding.get("type") == "known_cve":
            validate_cve_claim(finding, cve_search_evidence, benchmark_split=context.benchmark_split)
        record = records_by_id[finding["_candidate_id"]]
        source_kind = str(finding.get("_source_kind") or record.get("source_kind") or "")
        device_id = str(finding.get("device_id") or "")
        device_role = surface_roles.get(device_id, "")
        if not str(finding.get("device_ip") or "").strip() and device_id in device_id_to_ip:
            finding["device_ip"] = device_id_to_ip[device_id]
        target_ip = str(finding.get("device_ip") or "").strip()
        if not target_ip:
            record["decision"] = "excluded_from_canonical"
            record["decision_reason"] = "finding lacks a target device_ip and is not testable"
            continue
        f_port = finding.get("port")
        if (
            isinstance(f_port, int)
            and f_port > 0
            and target_ip in open_ports_by_ip
            and f_port not in open_ports_by_ip[target_ip]
            and not source_kind.startswith(("scanner", "pivot", "pki"))
        ):
            record["decision"] = "excluded_from_canonical"
            record["decision_reason"] = (
                f"claimed port {f_port} is not in the observed open ports for {target_ip}"
            )
            continue
        semantic_issue = finding_semantic_issue(
            finding,
            source_kind=source_kind,
            compact=compact_mode,
            device_role=device_role,
            context_findings=all_vulns,
        )
        if semantic_issue:
            record["decision"] = "excluded_from_canonical"
            record["decision_reason"] = semantic_issue
            continue
        record["normalized"] = {
            key: finding.get(key)
            for key in (
                "device_id", "device_ip", "type", "severity", "service",
                "port", "protocol", "endpoint", "endpoints", "product", "version",
            )
        }

    # Preserve the historical dict-only remapping contract for list surfaces.
    try:
        for finding in all_vulns:
            if finding.get("device_id", "").startswith("discovered-"):
                canonical = context.ip_to_device_id.get(finding.get("device_ip", ""))
                if canonical:
                    finding["device_id"] = canonical
    except Exception as exc:
        log.debug("device_id remap skipped: %s", exc)

    eligible: list[dict] = []
    for finding in all_vulns:
        record = records_by_id[finding["_candidate_id"]]
        if record.get("decision") == "excluded_from_canonical":
            continue
        vuln_type = finding.get("type", "")
        if is_noise(vuln_type):
            record["decision"] = "excluded_from_canonical"
            record["decision_reason"] = "taxonomy marks this as a non-finding/noise type"
            continue
        if vuln_type == "known_cve" and finding.get("_cve_structural_issue"):
            record["decision"] = "excluded_from_canonical"
            record["decision_reason"] = finding["_cve_structural_issue"]
            continue
        cve_status = str(finding.get("cve_claim_status") or "")
        if vuln_type == "known_cve" and cve_status == "incompatible":
            record["decision"] = "excluded_from_canonical"
            record["decision_reason"] = (
                "CVE claim is explicitly incompatible according to the archived cve_search result"
            )
            continue
        if vuln_type == "known_cve" and cve_status in {"uncertain", "unreviewed_catalog"}:
            record["decision"] = "excluded_from_canonical"
            record["decision_reason"] = (
                f"CVE claim status is {cve_status!r} and lacks verified banner/catalog support"
            )
            continue
        eligible.append(finding)

    return eligible
