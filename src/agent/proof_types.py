"""Typed proof classes, structured failure codes, and template endpoint helpers.

Shared across Phase 3/4 verification, proof_gate, hybrid_router, and
offline_replay so that runtime verdicts and offline re-evaluation use one
single authoritative vocabulary without circular imports.
"""
from __future__ import annotations

from enum import Enum
import re
from typing import Any, Mapping


class ProofClass(str, Enum):
    NONE = "none"
    VERSION_IDENTITY = "version_identity"
    CONFIG_OBSERVATION = "config_observation"
    ACTIVE_SCANNER_MATCH = "active_scanner_match"
    UNAUTHENTICATED_ACCESS = "unauthenticated_access"
    AUTHENTICATED_AUTHZ_BYPASS = "authenticated_authz_bypass"
    DIRECT_EXTRACTED_IMPACT = "direct_extracted_impact"


class FailureCode(str, Enum):
    AUTH_REQUIRED = "auth_required"
    THROTTLED = "throttled"
    REDIRECTED = "redirected"
    TEMPLATE_MISMATCH = "template_mismatch"
    HOST_MISMATCH = "host_mismatch"
    PORT_MISMATCH = "port_mismatch"
    SCHEME_MISMATCH = "scheme_mismatch"
    PATH_MISMATCH = "path_mismatch"
    QUERY_MISMATCH = "query_mismatch"
    NORMALIZATION_STRIPPED = "normalization_stripped"
    ACL_DENIED = "acl_denied"
    EMPTY_QUIET_CHANNEL = "empty_quiet_channel"
    FIREWALL_DENIED = "firewall_denied"
    PROOF_GATE_DOWNGRADED = "proof_gate_downgraded"
    NEGATIVE_NOT_FOUND = "negative_not_found"
    TRANSPORT_ERROR = "transport_error"


_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)

# Placeholder patterns emitted by LLMs in template endpoints:
#   /public/plugins/<plugin_id>/
#   /api/v1/users/{id}
#   /files/:filename
#   /static/*
_TEMPLATE_TOKEN_RE = re.compile(
    r"<([A-Za-z0-9_.-]+)>|\{([A-Za-z0-9_.-]+)\}|(?<=/)[:]([A-Za-z_][A-Za-z0-9_.-]*)|(\*)"
)


def valid_cve_ids(vuln: Mapping[str, Any]) -> list[str]:
    """Return deduplicated valid CVE-YYYY-NNNN+ identifiers on a finding."""
    raw = vuln.get("cve_ids")
    if isinstance(raw, str):
        raw = [raw]
    out: list[str] = []
    seen: set[str] = set()
    if isinstance(raw, (list, tuple, set)):
        for item in raw:
            val = str(item or "").strip().upper()
            if _CVE_ID_RE.fullmatch(val) and val not in seen:
                seen.add(val)
                out.append(val)
    single = str(vuln.get("cve") or "").strip().upper()
    if _CVE_ID_RE.fullmatch(single) and single not in seen:
        seen.add(single)
        out.append(single)
    return out


def has_endpoint_template(endpoint: str | None) -> bool:
    """Return True when an HTTP endpoint path contains a template placeholder."""
    text = str(endpoint or "").strip()
    if not text:
        return False
    path_only = text.split("?", 1)[0]
    return bool(_TEMPLATE_TOKEN_RE.search(path_only))


def has_query_template(query: str | None) -> bool:
    """Return True when an HTTP query string contains a template placeholder."""
    text = str(query or "").strip()
    return bool(text and _TEMPLATE_TOKEN_RE.search(text))


_URL_PLACEHOLDER_NAMES = frozenset({"url", "absolute-url", "absolute_url", "target-url", "target_url", "uri"})


def matches_query_template(expected_query: str | None, actual_query: str | None) -> bool:
    """Strictly match a parameterized query string with static key anchoring.

    Every expected parameter must have an explicit static key (no wildcard keys
    and no duplicate expected keys), and ``actual_query`` must match the exact
    expected key set (no unexpected extra or duplicate parameters) with
    non-whitespace values. Literal values must match verbatim; values containing
    placeholders (``<absolute-url>``, ``{id}``, ``*``) must match any static
    prefix/suffix around the placeholder, and URL-typed placeholders require an
    explicit ``http(s)://`` URL with a non-empty host.
    """
    exp = str(expected_query or "").strip()
    act = str(actual_query or "").strip()
    if not exp:
        return not act
    if not act:
        return False
    if not has_query_template(exp):
        return act == exp

    from urllib.parse import parse_qsl, urlsplit

    exp_pairs: list[tuple[str, str]] = []
    seen_keys: set[str] = set()
    for seg in exp.split("&"):
        if not seg or "=" not in seg:
            return False
        k, v = seg.split("=", 1)
        k = k.strip()
        if not k or _TEMPLATE_TOKEN_RE.search(k) or k in seen_keys:
            return False
        seen_keys.add(k)
        exp_pairs.append((k, v))

    # Parse actual query preserving blanks; reject missing, extra, or duplicate keys
    act_raw_pairs = parse_qsl(act, keep_blank_values=True)
    if not act_raw_pairs:
        return False
    act_map: dict[str, list[str]] = {}
    for k, v in act_raw_pairs:
        act_map.setdefault(k, []).append(v)

    if set(act_map.keys()) != seen_keys:
        return False

    for exp_key, exp_val in exp_pairs:
        act_vals = act_map.get(exp_key)
        if not act_vals or len(act_vals) != 1:
            return False
        act_val = act_vals[0]
        if not act_val or not act_val.strip():
            return False
        matches = list(_TEMPLATE_TOKEN_RE.finditer(exp_val))
        if not matches:
            if act_val != exp_val:
                return False
            continue
        # If the entire value is a URL-typed placeholder, enforce http(s):// URL syntax
        if len(matches) == 1 and matches[0].start() == 0 and matches[0].end() == len(exp_val):
            ph_name = (matches[0].group(1) or matches[0].group(2) or matches[0].group(3) or "").strip().casefold()
            if ph_name in _URL_PLACEHOLDER_NAMES:
                try:
                    parsed_val = urlsplit(act_val)
                except ValueError:
                    return False
                if parsed_val.scheme.casefold() not in {"http", "https"} or not parsed_val.netloc:
                    return False
        # Build anchored regex for static prefix/suffix around placeholder(s)
        parts = ["^"]
        cursor = 0
        for m in matches:
            parts.append(re.escape(exp_val[cursor : m.start()]))
            parts.append(r".+")
            cursor = m.end()
        parts.append(re.escape(exp_val[cursor:]))
        parts.append("$")
        if not re.match("".join(parts), act_val):
            return False
    return True


def compile_endpoint_template(endpoint: str | None) -> tuple[re.Pattern[str] | None, list[str]]:
    """Compile a concrete-path matcher for a template endpoint.

    Returns ``(compiled_regex, placeholder_names)``. Refuses degenerate
    root-wildcard templates (e.g. ``/<id>`` or ``/*``) by returning ``(None, names)``
    so concrete probes must still anchor on a non-trivial static prefix.
    """
    text = str(endpoint or "").strip()
    if not text:
        return None, []
    path_only = text.split("?", 1)[0]
    matches = list(_TEMPLATE_TOKEN_RE.finditer(path_only))
    if not matches:
        return None, []

    names: list[str] = []
    # Require a non-trivial static prefix (at least one literal segment before first placeholder)
    prefix = path_only[: matches[0].start()]
    static_segments = [seg for seg in prefix.split("/") if seg]
    for m in matches:
        name = m.group(1) or m.group(2) or m.group(3) or "wildcard"
        names.append(name)
    if not static_segments:
        return None, names

    parts: list[str] = ["^"]
    cursor = 0
    for m in matches:
        parts.append(re.escape(path_only[cursor : m.start()]))
        if m.group(4):  # '*'
            parts.append(r"[^?\s]+")
        else:
            parts.append(r"[^/?\s]+")
        cursor = m.end()
    parts.append(re.escape(path_only[cursor:]))
    # Allow trailing concrete subpath after a trailing slash (e.g. /public/plugins/<id>/../../../../etc/passwd)
    if path_only.endswith("/"):
        parts.append(r".*$")
    else:
        parts.append(r"(?:/.*)?$")
    return re.compile("".join(parts)), names


def infer_proof_class(
    tool: str,
    level: int,
    vuln_type: str,
    *,
    explicit: str | ProofClass | None = None,
    evidence: str = "",
) -> ProofClass:
    """Classify a confirmation entry into an explicit ``ProofClass``."""
    if isinstance(explicit, ProofClass):
        return explicit
    if isinstance(explicit, str) and explicit.strip():
        try:
            return ProofClass(explicit.strip().lower())
        except ValueError:
            pass

    t = str(tool or "").strip().lower()
    vt = str(vuln_type or "").strip().lower()
    ev_l = str(evidence or "").lower()

    if level <= 1:
        return ProofClass.NONE
    if t in {"nuclei_scan", "nuclei", "nmap_nse"}:
        return ProofClass.ACTIVE_SCANNER_MATCH
    if t == "mqtt_acl_probe":
        if "extracted" in ev_l or "received message" in ev_l or "captured" in ev_l:
            return ProofClass.DIRECT_EXTRACTED_IMPACT
        return ProofClass.AUTHENTICATED_AUTHZ_BYPASS
    if vt in {"weak_cipher", "misconfiguration", "insecure_protocol"}:
        return ProofClass.CONFIG_OBSERVATION
    if vt == "info_disclosure" and ("version" in ev_l or "banner" in ev_l or "server:" in ev_l):
        return ProofClass.VERSION_IDENTITY
    if vt == "known_cve" and t in {"ssh_audit", "curl_headers"} and level == 2 and "root:x:0:0" not in ev_l:
        return ProofClass.VERSION_IDENTITY
    if level >= 3 or vt in {"default_credentials", "code_injection", "path_traversal", "privilege_escalation"}:
        if vt in {"privilege_escalation", "broken_access_control"} and level == 2:
            return ProofClass.AUTHENTICATED_AUTHZ_BYPASS
        return ProofClass.DIRECT_EXTRACTED_IMPACT
    if vt == "broken_access_control":
        return ProofClass.AUTHENTICATED_AUTHZ_BYPASS
    if vt == "no_auth":
        return ProofClass.UNAUTHENTICATED_ACCESS
    if vt == "data_exposure":
        return ProofClass.DIRECT_EXTRACTED_IMPACT
    return ProofClass.UNAUTHENTICATED_ACCESS


_ACTIVE_PROOF_CLASSES = frozenset({
    ProofClass.ACTIVE_SCANNER_MATCH,
    ProofClass.UNAUTHENTICATED_ACCESS,
    ProofClass.AUTHENTICATED_AUTHZ_BYPASS,
    ProofClass.DIRECT_EXTRACTED_IMPACT,
})

_RAW_PATH_TRIGGERS = ("..", "%2e", "%252e", "%%32", "%2f", "%5c", "/./", ";")


def url_uses_raw_path(url: str | None, raw_path: bool = False) -> bool:
    """Single source of truth for whether ``http_request`` uses raw-path transport."""
    if bool(raw_path):
        return True
    url_lower = str(url or "").lower()
    if any(tok in url_lower for tok in _RAW_PATH_TRIGGERS):
        return True
    if "://" in url_lower:
        after_scheme = url_lower.split("://", 1)[1]
        if "/" in after_scheme and "//" in after_scheme.split("/", 1)[1]:
            return True
    return False


def resolve_device_class(device: Mapping[str, Any] | None) -> str:
    """Resolve canonical device_class from ``device_profile``, ``host_profile``, or top-level ``device_class``."""
    if not isinstance(device, Mapping):
        return ""
    for profile_key in ("device_profile", "host_profile"):
        profile = device.get(profile_key)
        if isinstance(profile, Mapping):
            cls = profile.get("device_class")
            if isinstance(cls, str) and cls.strip():
                return cls.strip().upper()
    top = device.get("device_class")
    if isinstance(top, str) and top.strip():
        return top.strip().upper()
    return ""


def is_active_proof_class(proof_class: str | ProofClass | None) -> bool:
    """Return True if proof_class represents an active verification (not version/config only)."""
    if isinstance(proof_class, ProofClass):
        return proof_class in _ACTIVE_PROOF_CLASSES
    if isinstance(proof_class, str) and proof_class.strip():
        try:
            return ProofClass(proof_class.strip().lower()) in _ACTIVE_PROOF_CLASSES
        except ValueError:
            return False
    return False
