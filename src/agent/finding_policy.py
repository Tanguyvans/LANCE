"""Finding normalization and semantic rejection policy.

Independent of pipeline execution, providers and filesystem access. These
rules preserve raw observations and govern their canonical publication;
they are not a substitute for execution evidence or schema validation.
"""
from __future__ import annotations

import re

from src.agent.vuln_taxonomy import canonicalize

_WEB_SERVICES = frozenset({"http", "https", "web", "websocket", "mqtt-ws"})

def normalise_full_finding_semantics(
    finding: dict,
    context_findings: list[dict] | None = None,
    *,
    device_role: str = "",
) -> None:
    """Normalize equivalent claims before strict-v3 publication.

    This is deliberately a semantic projection, not a tool or autonomy
    restriction. The original candidate remains in the raw registry.
    """
    vuln_type = canonicalize(str(finding.get("type") or "").casefold())
    service = str(finding.get("service") or "").casefold()
    try:
        port = int(finding.get("port"))
    except (TypeError, ValueError):
        port = None
    text = " ".join(
        str(finding.get(key) or "")
        for key in ("details", "evidence", "endpoint", "endpoints")
    ).casefold()

    if (
        vuln_type == "misconfiguration"
        and service == "ssh"
        and re.search(
            r"(?i)(?:terrapin|cbc|hmac[- ]?sha-?1|sha-?1|weak\s+(?:cipher|algorithm|mac|kex))",
            text,
        )
    ):
        # Cryptographic SSH claims map to the strict-v3 weak_cipher contract.
        finding["type"] = "weak_cipher"
        finding["_semantic_origin"] = "ssh_cryptographic_misconfiguration"
        return

    if (
        vuln_type == "insecure_protocol"
        and (service == "coap" or port == 5683)
        and re.search(r"(?i)(?:dtls|cleartext|cleartext|unencrypt|plaintext)", text)
    ):
        # The benchmark contract treats CoAP without DTLS as a network
        # configuration failure, not as a generic cleartext protocol finding.
        finding["type"] = "misconfiguration"
        finding["_semantic_origin"] = "coap_without_dtls"
        return

    endpoint = str(finding.get("endpoint") or "").casefold()
    if (
        vuln_type == "info_disclosure"
        and service in {"http", "https"}
        and (endpoint.startswith("/api/") or re.search(r"(?i)/api/(?:status|devices)", text))
        and re.search(r"(?i)(?:without authentication|without auth|no auth|unauthenticated)", text)
    ):
        finding["type"] = "no_auth"
        finding["_semantic_origin"] = "unauthenticated_api"
        return

    is_overpriv_iam_role = (
        vuln_type == "privilege_escalation"
        and not re.search(r"(?i)/(?:fetch|proxy)\b", endpoint or text)
        and bool(re.search(r"(?i)(?:over[- ]?privileged|iam\s+role|admin[- ]?role|control[- ]?plane|security-credentials)", text))
    )
    if (
        vuln_type in {
            "privilege_escalation",
            "broken_access_control",
            "data_exposure",
            "misconfiguration",
            "info_disclosure",
        }
        and not is_overpriv_iam_role
        and service in {"http", "https", "web"}
        and (
            re.search(r"(?i)\bssrf\b|server[- ]side\s+request\s+forgery", text)
            or (
                re.search(r"(?i)/(?:fetch|proxy)\b", endpoint or text)
                and re.search(r"(?i)(?:url=|target=|metadata|169\.254\.169\.254)", text)
            )
        )
    ):
        # Canonical LANCE taxonomy maps SSRF to code_injection (see vuln_taxonomy.py).
        # Never reclassify IAM/metadata over-privileged role findings as SSRF.
        finding["type"] = "code_injection"
        finding["_semantic_origin"] = "ssrf_canonical_projection"

def finding_semantic_issue(
    finding: dict, *, source_kind: str = "", compact: bool = False,
    device_role: str = "",
    context_findings: list[dict] | None = None,
) -> str:
    """Return a deterministic metadata contradiction for a model finding.

    The raw candidate registry remains the source of truth for auditing model
    output. Only contradictions that make the claimed finding impossible on
    the declared endpoint are excluded from the canonical queue.
    """
    vuln_type = canonicalize(str(finding.get("type") or "").casefold())
    service = str(finding.get("service") or "").strip().casefold()
    details = " ".join(
        str(finding.get(key) or "")
        for key in ("details", "evidence", "endpoint", "endpoints", "product", "version")
    ).casefold()

    if vuln_type == "no_auth":
        # A login page, 401/403 response, or an explicit authentication
        # requirement contradicts an unauthenticated-access claim unless the
        # same evidence proves a separate unauthenticated endpoint or merely
        # contrasts the observed response against an absent 401/403 (e.g.
        # "rather than 401", "not 401").
        # Tool-observed `evidence` takes precedence over LLM prose in `details`:
        # if `evidence` itself shows an explicit auth barrier (401/403/login)
        # without an HTTP 200 success in `evidence`, prose in `details` cannot
        # override the observed barrier.
        raw_evidence = str(finding.get("evidence") or "").casefold()
        evidence_without_negated_codes = re.sub(
            r"(?i)\b(?:rather\s+than|instead\s+of|not|no|without|non[- ])\s*(?:http\s*)?(?:401|403)(?:\s*(?:/|or|and)\s*(?:401|403))*\b",
            "",
            raw_evidence,
        )
        evidence_has_barrier = bool(
            re.search(
                r"(?i)(?:\b(?:401|403)\b|authentication required|requires authentication|"
                r"requires auth|login required|unauthorized|forbidden)",
                evidence_without_negated_codes,
            )
        )
        evidence_has_200 = bool(
            re.search(
                r"(?i)(?:http/\S+\s+200\b|\b200\s+ok\b|status(?:_code)?[\"']?\s*[:=]\s*200\b|\breturns?\s+(?:http\s*)?200\b)",
                raw_evidence,
            )
        )
        if evidence_has_barrier and not evidence_has_200:
            return "authentication is required by the observed response; no_auth is contradicted"

        details_without_negated_codes = re.sub(
            r"(?i)\b(?:rather\s+than|instead\s+of|not|no|without|non[- ])\s*(?:http\s*)?(?:401|403)(?:\s*(?:/|or|and)\s*(?:401|403))*\b",
            "",
            details,
        )
        if (
            re.search(
                r"(?i)(?:\b(?:401|403)\b|authentication required|requires authentication|"
                r"requires auth|login required)",
                details_without_negated_codes,
            )
            and not re.search(
                r"(?i)(?:no\s+auth(?:entication)?\s+(?:required|enforced|enforcement|layer)|"
                r"without\s+(?:any\s+)?auth(?:entication)?|"
                r"unauthenticated\s+(?:access|request|endpoint|api)|"
                r"anonymous\s+(?:access|login|connection))",
                details,
            )
        ):
            return "authentication is required by the observed response; no_auth is contradicted"

    if vuln_type == "no_auth" and service == "redis" and re.search(
        r"(?i)(?:NOAUTH|authentication required|requirepass|password required)", details
    ) and not re.search(
        r"(?i)(?:PONG|without authentication|no password|no requirepass|unauthenticated)", details
    ):
        return "Redis NOAUTH response proves the authentication control, not no_auth"

    if vuln_type == "weak_cipher":
        if service in {"http", "web"}:
            # OTA update endpoints (e.g. ota_device role) legitimately report
            # weak_cipher for shared/reused update signing keys or weak signature
            # algorithms over HTTP, provided cryptographic/signature evidence is cited.
            has_crypto_signal = bool(
                re.search(
                    r"(?i)(?:shared\s+(?:update|signing)\s+key|key\s+reuse|reused\s+key|"
                    r"identical\s+(?:signing|update)\s+key|weak\s+(?:signature|hmac|signing\s+algorithm|kdf)|"
                    r"derived\s+(?:signing\s+)?key|key\s+derivation|deterministic\s+(?:hmac|key|signature)|"
                    r"hardcoded\s+salt|predictable\s+(?:key|hmac|signature)|"
                    r"md5\s+signature|sha-?1\s+signature)",
                    details,
                )
            )
            ota_with_crypto_context = (
                str(device_role or "").casefold() == "ota_device"
                and bool(re.search(r"(?i)\b(?:key|keys|signature|signing|hmac|hash|cipher|digest|cert|certificate)\b", details))
            )
            if not (has_crypto_signal or ota_with_crypto_context):
                return "weak_cipher requires SSH/TLS evidence, not plain HTTP"

    if vuln_type == "insecure_protocol":
        if service in {"ssh", "https"}:
            return "insecure_protocol requires a cleartext/insecure transport, not SSH or HTTPS"

    if vuln_type in {"default_credentials", "default_creds", "weak_credentials"}:
        if (
            re.search(
                r"(?i)(?:invalid credentials|login failed|authentication failed|"
                r"wrong password|\b401\b|\b403\b|permission denied)",
                details,
            )
            and not re.search(
                r"(?i)(?:\blogin succeeded\b|\blogged in\b|\bauthenticated as\b|\baccess granted\b|"
                r"\bshell obtained\b|\bvalid credentials\b|\b200\s+ok\b)",
                details,
            )
        ):
            return "failed authentication response contradicts default_credentials claim"

    if vuln_type in {"missing_header", "directory_listing"}:
        if service and service not in _WEB_SERVICES:
            return f"{vuln_type} requires an HTTP/WebSocket service, got {service}"

    if not compact and vuln_type == "info_disclosure" and service == "ssh":
        has_secret_leak = bool(re.search(
            r"(?i)(?:private\s+key|id_rsa|authorized_keys|/etc/shadow|password\s*[:=]|secret|credential)",
            details,
        ))
        if not has_secret_leak and re.search(
            r"(?i)(?:banner|version|openssh|dropbear|ssh-2\.0|ssh-1\.)",
            details,
        ):
            return "plain SSH version banner is informational, not an info_disclosure vulnerability"
    return ""
