"""Deterministic bounded read-only web surface extractor (V2-Surface).

Extracts concrete same-origin routes, static/API prefixes, JS assets, robots.txt
directives, OpenAPI paths, and product/version hints from observed HTTP responses
at 0 LLM tokens, strictly gated by O1 ``device_class`` budgets.

Controlled via ``LANCE_SURFACE_MODE`` (default ``"surface"``; set ``"v1"`` for
baseline A/B comparison without V2-Surface enrichment).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any, Mapping
from urllib.parse import urljoin, urlsplit

_HTML_ATTR_RE = re.compile(
    r"""(?i)\b(?:href|src|action)\s*=\s*["']([^"'\s<>]{1,240})["']"""
)
_HTML_TITLE_RE = re.compile(r"(?is)<title[^>]*>([^<]{1,120})</title>")
_HTML_META_GEN_RE = re.compile(
    r"""(?i)<meta[^>]+name\s*=\s*["']generator["'][^>]+content\s*=\s*["']([^"']{1,120})["']"""
)
_JS_API_PATH_RE = re.compile(
    r"""(?:fetch|axios(?:\.(?:get|post|put|delete))?|open|url\s*:|\$\.(?:ajax|get|getJSON))\s*\(?\s*["']((?:\.\./|/)[A-Za-z0-9_./-]{1,120})["']"""
)
_JS_QUOTED_PATH_RE = re.compile(
    r"""["']((?:/|\.\./)(?:api|v[0-9]+|system|patients|studies|instances|series|modalities|tools|plugins|public|static|assets|files|uploads|backup|config|admin|status|health|metrics|docs|auth|login|users|devices|flows|firmware)[A-Za-z0-9_./-]{0,80})["']"""
)
_STATIC_EXT_SKIP = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2",
    ".ttf", ".eot", ".css", ".map", ".mp4", ".webm", ".pdf",
)
_INTERESTING_PREFIXES = (
    "/api", "/v1", "/v2", "/public", "/static", "/assets", "/files",
    "/uploads", "/backup", "/config", "/admin", "/system", "/patients",
    "/studies", "/instances", "/app", "/cgi-bin", "/docs", "/plugins",
)


def surface_mode_enabled() -> bool:
    return str(os.environ.get("LANCE_SURFACE_MODE", "surface")).strip().lower() not in {
        "v1", "off", "0", "false", "disabled",
    }


def surface_crawl_budgets(device_class: str | None) -> tuple[int, int]:
    """Return ``(max_js_fetches, max_route_fetches)`` fail-closed by O1 host class.

    Missing, empty, unknown, OT, or constrained device classes ALWAYS receive
    ``(0, 0)`` (passive parsing only, zero extra crawl probes).
    """
    cls = str(device_class or "").strip().upper()
    if cls == "IT_INFRA_SERVICE":
        return (4, 8)
    if cls == "IOT_GATEWAY_EDGE":
        return (2, 6)
    if cls == "IOMT_CLINICAL":
        # Read-only bounded GET on already-discovered clinical HTTP/REST UIs
        return (2, 4)
    return (0, 0)


def _split_http_response(entry: Mapping[str, Any]) -> tuple[str, int | None, dict[str, str], str]:
    """Return ``(url, status_code, lower_headers, body)`` from a scan entry."""
    tool = str(entry.get("tool") or "")
    kwargs = entry.get("kwargs") if isinstance(entry.get("kwargs"), Mapping) else {}
    url = str(kwargs.get("url") or "").strip()
    raw_res = entry.get("result")
    if isinstance(raw_res, str):
        try:
            res = json.loads(raw_res)
        except ValueError:
            res = {"stdout": raw_res}
    elif isinstance(raw_res, Mapping):
        res = dict(raw_res)
    else:
        res = {}

    headers: dict[str, str] = {}
    status_code: int | None = None
    body = ""

    if tool == "curl_headers":
        stdout = str(res.get("stdout") or "")
        if not stdout:
            return url, None, headers, ""
        parts = re.split(r"\r?\n\r?\n", stdout, maxsplit=1)
        head = parts[0]
        body = parts[1] if len(parts) > 1 else ""
        lines = head.splitlines()
        if lines:
            m = re.match(r"^HTTP/\S+\s+(\d{3})\b", lines[0].strip())
            if m:
                status_code = int(m.group(1))
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
    else:
        sc = res.get("status_code")
        if isinstance(sc, int) and not isinstance(sc, bool):
            status_code = sc
        hdrs = res.get("headers")
        if isinstance(hdrs, Mapping):
            headers = {str(k).strip().lower(): str(v).strip() for k, v in hdrs.items()}
        body = str(res.get("body") or res.get("stdout") or "")

    return url, status_code, headers, body[:131072]


def _same_origin_join(base_url: str, ref: str, device_ip: str) -> str | None:
    """Resolve ``ref`` against ``base_url`` strictly within ``(scheme, device_ip, port)``."""
    raw = str(ref or "").strip()
    if not raw or raw.startswith(("#", "javascript:", "mailto:", "data:", "tel:")):
        return None
    try:
        base_p = urlsplit(base_url)
        if base_p.scheme not in {"http", "https"} or base_p.hostname != device_ip:
            return None
        base_port = base_p.port or (443 if base_p.scheme == "https" else 80)
        cand = urljoin(base_url, raw).split("#", 1)[0]
        cand_p = urlsplit(cand)
        cand_port = cand_p.port or (443 if cand_p.scheme == "https" else 80)
    except ValueError:
        return None
    if (
        cand_p.scheme != base_p.scheme
        or cand_p.hostname != device_ip
        or cand_port != base_port
    ):
        return None
    if any(ch in cand for ch in ("\r", "\n", "\x00", " ", "\t")):
        return None
    return cand


def _origin_key(url: str) -> str:
    try:
        p = urlsplit(url)
        port = p.port or (443 if p.scheme == "https" else 80)
        return f"{p.scheme}://{p.hostname}:{port}"
    except ValueError:
        return ""


def _parse_robots_paths(body: str) -> list[str]:
    paths: list[str] = []
    for line in body.splitlines():
        line = line.split("#", 1)[0].strip()
        m = re.match(r"(?i)^(?:Disallow|Allow|Sitemap)\s*:\s*(\S+)", line)
        if not m:
            continue
        val = m.group(1).strip()
        if val.startswith("/") and "*" not in val and len(val) <= 160:
            paths.append(val)
    return paths


def _parse_openapi_paths(body: str) -> tuple[list[str], list[str], list[str]]:
    """Return ``(concrete_paths, template_paths, product_hints)`` from OpenAPI/Swagger JSON."""
    concrete: list[str] = []
    templates: list[str] = []
    hints: list[str] = []
    txt = body.strip()
    if not txt.startswith("{"):
        return concrete, templates, hints
    try:
        doc = json.loads(txt)
    except ValueError:
        return concrete, templates, hints
    if not isinstance(doc, dict):
        return concrete, templates, hints
    info = doc.get("info")
    if isinstance(info, dict):
        title = str(info.get("title") or "").strip()
        ver = str(info.get("version") or "").strip()
        if title and ver:
            hints.append(f"{title} {ver}")
    paths = doc.get("paths")
    if isinstance(paths, dict):
        for p in paths:
            if not isinstance(p, str) or not p.startswith("/"):
                continue
            if "{" in p or "}" in p:
                templates.append(p)
            else:
                concrete.append(p)
    return concrete, templates, hints


def canonical_http_body_digest(body: str) -> str:
    """Return a deterministic SHA-256 hex digest of an HTTP response body.

    Canonicalizes JSON objects/arrays (key-sorted, compact separators) so two
    equivalent JSON fallback responses produce the identical digest regardless
    of formatting differences.
    """
    stripped = str(body or "").strip()
    if stripped and stripped[0] in "{[":
        try:
            parsed = json.loads(stripped)
            canonical = json.dumps(parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        except ValueError:
            pass
    return hashlib.sha256(stripped.encode("utf-8")).hexdigest()


def annotate_http_fallback_responses(
    results: Mapping[str, list[dict[str, Any]]],
    device_ip: str | None = None,
) -> dict[str, dict[str, Any]]:
    """Classify repeated identical HTTP 200 fallback (soft-404 / catch-all) responses.

    Preserves every raw scanner observation intact while annotating each HTTP entry
    with ``http_response_class`` (``"distinct"`` vs ``"catch_all_fallback"``) and,
    for catch-all clones, ``matches_fallback_of`` and ``fallback_body_sha256``.

    A ``(origin, status=200, body_digest)`` group is classified as a catch-all
    fallback when either:
    - ``"/"`` is in the group AND at least 3 distinct non-root paths return the
      exact same HTTP 200 body digest (total >= 4 distinct paths), OR
    - at least 5 distinct paths return the exact same non-empty HTTP 200 body digest.
    """
    groups: dict[tuple[str, str], dict[str, list[dict[str, Any]]]] = {}
    http_entries: list[tuple[dict[str, Any], str, str, int | None, str]] = []

    for entries in results.values():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            if entry.get("tool") not in {"curl_headers", "http_get", "http_request"}:
                continue
            url, status, _headers, body = _split_http_response(entry)
            if not url:
                continue
            try:
                parsed = urlsplit(url)
            except ValueError:
                continue
            if device_ip and parsed.hostname != device_ip:
                continue
            okey = _origin_key(url)
            if not okey:
                continue
            path = parsed.path or "/"
            digest = canonical_http_body_digest(body)
            http_entries.append((entry, okey, path, status, digest))
            if status == 200 and body.strip():
                groups.setdefault((okey, digest), {}).setdefault(path, []).append(entry)

    fallback_by_origin: dict[str, dict[str, Any]] = {}
    fallback_keys: dict[tuple[str, str], str] = {}
    for (okey, digest), path_map in groups.items():
        distinct_paths = sorted(path_map.keys())
        has_root = "/" in path_map
        is_catch_all = (has_root and len(distinct_paths) >= 4) or (len(distinct_paths) >= 5)
        if not is_catch_all:
            continue
        baseline_path = "/" if has_root else distinct_paths[0]
        fallback_keys[(okey, digest)] = baseline_path
        non_baseline = [p for p in distinct_paths if p != baseline_path]
        prev = fallback_by_origin.get(okey)
        if prev is None or len(non_baseline) > len(prev.get("fallback_paths") or []):
            fallback_by_origin[okey] = {
                "baseline_path": baseline_path,
                "fallback_body_sha256": digest[:16],
                "fallback_paths": non_baseline,
            }

    for entry, okey, path, status, digest in http_entries:
        baseline_path = fallback_keys.get((okey, digest))
        if status == 200 and baseline_path is not None and path != baseline_path:
            entry["http_response_class"] = "catch_all_fallback"
            entry["matches_fallback_of"] = baseline_path
            entry["fallback_body_sha256"] = digest[:16]
        else:
            entry["http_response_class"] = "distinct"

    return fallback_by_origin


def extract_web_surface(
    results: Mapping[str, list[dict[str, Any]]],
    device_ip: str,
) -> dict[str, Any]:
    """Passively build a compact, grounded web surface digest from observed HTTP entries."""
    fallback_meta = annotate_http_fallback_responses(results, device_ip)
    already_probed: set[str] = set()
    origins: dict[str, dict[str, Any]] = {}

    snapshot = [
        entry
        for entries in results.values()
        if isinstance(entries, list)
        for entry in entries
        if isinstance(entry, Mapping)
    ]

    for entry in snapshot:
        if entry.get("tool") not in {"curl_headers", "http_get", "http_request"}:
            continue
        url, status, headers, body = _split_http_response(entry)
        if not url:
            continue
        already_probed.add(url)
        okey = _origin_key(url)
        if not okey:
            continue
        try:
            parsed = urlsplit(url)
        except ValueError:
            continue
        if parsed.hostname != device_ip:
            continue

        orig = origins.setdefault(
            okey,
            {
                "origin": okey,
                "observed_routes": {},
                "js_urls": set(),
                "candidate_urls": set(),
                "static_prefixes": set(),
                "api_prefixes": set(),
                "template_routes": set(),
                "product_hints": set(),
            },
        )
        path = parsed.path or "/"
        is_catch_all_clone = entry.get("http_response_class") == "catch_all_fallback"
        ctype = headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if status is not None and not is_catch_all_clone:
            orig["observed_routes"][path] = {
                "path": path,
                "status": status,
                "content_type": ctype,
            }
            path_low = path.lower()
            if status in (200, 301, 302, 403):
                for sp in ("/static/", "/assets/", "/files/", "/public/"):
                    if path_low == sp.rstrip("/") or path_low.startswith(sp):
                        orig["static_prefixes"].add(sp)
        if is_catch_all_clone:
            continue

        # Product/version hints from headers & HTML metadata
        for hk in ("server", "x-powered-by"):
            hv = headers.get(hk, "").strip()
            if hv and len(hv) <= 80:
                orig["product_hints"].add(f"{hk}: {hv}")
        if status and 200 <= status < 400 and body:
            m_title = _HTML_TITLE_RE.search(body)
            if m_title:
                title_clean = re.sub(r"\s+", " ", m_title.group(1)).strip()
                if title_clean:
                    orig["product_hints"].add(f"title: {title_clean}")
            m_gen = _HTML_META_GEN_RE.search(body)
            if m_gen:
                orig["product_hints"].add(f"generator: {m_gen.group(1).strip()}")

            # 1. robots.txt
            if path.lower() == "/robots.txt":
                for rp in _parse_robots_paths(body):
                    joined = _same_origin_join(url, rp, device_ip)
                    if joined:
                        orig["candidate_urls"].add(joined)

            # 2. OpenAPI / Swagger JSON + generic JSON path/artifact catalogs
            if ctype == "application/json" or body.lstrip().startswith("{"):
                c_paths, t_paths, o_hints = _parse_openapi_paths(body)
                for h in o_hints:
                    orig["product_hints"].add(h)
                for tp in t_paths:
                    orig["template_routes"].add(tp)
                for cp in c_paths:
                    joined = _same_origin_join(url, cp, device_ip)
                    if joined:
                        orig["candidate_urls"].add(joined)
                try:
                    jobj = json.loads(body)
                except ValueError:
                    jobj = None
                if isinstance(jobj, dict):
                    _JSON_PATH_KEYS = (
                        "endpoints", "routes", "paths", "firmware_images",
                        "artifacts", "downloads", "files", "links", "urls",
                    )
                    extracted_jpaths: list[str] = []
                    for jk in _JSON_PATH_KEYS:
                        val = jobj.get(jk)
                        if isinstance(val, list):
                            for elem in val[:32]:
                                if isinstance(elem, str) and (elem.startswith("/") or elem.startswith("http")):
                                    extracted_jpaths.append(elem)
                                elif isinstance(elem, dict):
                                    for subk in ("url", "path", "href", "endpoint", "download_url", "file"):
                                        sv = elem.get(subk)
                                        if isinstance(sv, str) and (sv.startswith("/") or sv.startswith("http")):
                                            extracted_jpaths.append(sv)
                        elif isinstance(val, dict):
                            for subk, sv in list(val.items())[:32]:
                                if isinstance(subk, str) and subk.startswith("/"):
                                    extracted_jpaths.append(subk)
                                if isinstance(sv, str) and (sv.startswith("/") or sv.startswith("http")):
                                    extracted_jpaths.append(sv)
                    for jp_raw in extracted_jpaths:
                        if "{" in jp_raw or "<" in jp_raw:
                            orig["template_routes"].add(jp_raw)
                        else:
                            joined = _same_origin_join(url, jp_raw, device_ip)
                            if joined:
                                orig["candidate_urls"].add(joined)

            # 3. HTML attributes (href/src/action)
            is_js = path.lower().endswith(".js") or "javascript" in ctype
            if not is_js:
                for ref in _HTML_ATTR_RE.findall(body):
                    joined = _same_origin_join(url, ref, device_ip)
                    if not joined:
                        continue
                    jp = urlsplit(joined).path or "/"
                    jp_l = jp.lower()
                    # Record static asset prefixes (crucial for Nginx/proxy alias visibility)
                    segs = [s for s in jp.split("/") if s]
                    if len(segs) >= 2 and (jp_l.endswith(_STATIC_EXT_SKIP) or jp_l.endswith(".js")):
                        orig["static_prefixes"].add(f"/{segs[0]}/")
                    if jp_l.endswith(".js"):
                        # Skip minified vendor bundles (jquery/bootstrap/etc.) to save budget for app JS
                        fname = segs[-1].lower() if segs else ""
                        if not any(v in fname for v in ("jquery", "bootstrap", "fontawesome", "polyfill", "vendor")):
                            orig["js_urls"].add(joined)
                    elif not jp_l.endswith(_STATIC_EXT_SKIP):
                        orig["candidate_urls"].add(joined)

            # 4. Inline or external JS route extraction (pure static regex, zero execution)
            for pattern in (_JS_API_PATH_RE, _JS_QUOTED_PATH_RE):
                for raw_ref in pattern.findall(body):
                    if any(ch in raw_ref for ch in ("{", "}", "<", ">", "*", "$")):
                        continue
                    joined = _same_origin_join(url, raw_ref, device_ip)
                    if not joined:
                        continue
                    jp = urlsplit(joined).path or "/"
                    if jp.lower().endswith(_STATIC_EXT_SKIP) or jp.lower().endswith(".js"):
                        continue
                    orig["candidate_urls"].add(joined)
                    segs = [s for s in jp.split("/") if s]
                    if segs:
                        pref = f"/{segs[0]}"
                        if any(pref.startswith(ipref) for ipref in _INTERESTING_PREFIXES):
                            orig["api_prefixes"].add(pref)

    # Assemble clean JSON-serializable digest
    out_origins: list[dict[str, Any]] = []
    followup_js: list[str] = []
    followup_routes: list[str] = []

    for okey in sorted(origins):
        orig = origins[okey]
        new_js = sorted(u for u in orig["js_urls"] if u not in already_probed)
        new_routes = sorted(u for u in orig["candidate_urls"] if u not in already_probed)
        # Prioritize REST-looking / non-trivial paths first
        def _route_priority(u: str) -> tuple[int, str]:
            p = (urlsplit(u).path or "/").lower()
            if any(p == tok or p.startswith(tok + "/") for tok in ("/system", "/patients", "/studies", "/api", "/admin", "/config", "/backup", "/status", "/health", "/openapi.json")):
                return (0, u)
            return (1, u)
        new_routes.sort(key=_route_priority)

        followup_js.extend(new_js)
        followup_routes.extend(new_routes)

        obs_list = sorted(
            orig["observed_routes"].values(),
            key=lambda r: (0 if 200 <= r["status"] < 300 else 1, r["path"]),
        )
        fb = fallback_meta.get(okey) or {}
        out_origins.append({
            "origin": okey,
            "observed_routes": obs_list[:30],
            "static_prefixes": sorted(orig["static_prefixes"])[:12],
            "api_prefixes": sorted(orig["api_prefixes"])[:12],
            "template_routes": sorted(orig["template_routes"])[:12],
            "product_hints": sorted(orig["product_hints"])[:8],
            "catch_all_fallback_count": len(fb.get("fallback_paths") or []),
            "catch_all_fallback_baseline": fb.get("baseline_path"),
        })

    return {
        "schema_version": 1,
        "origins": out_origins,
        "followup_js_urls": list(dict.fromkeys(followup_js)),
        "followup_route_urls": list(dict.fromkeys(followup_routes)),
    }


def format_web_surface_digest(digest: Mapping[str, Any] | None, *, max_chars: int = 1800) -> str:
    """Render a compact, high-signal web surface digest for Phase 3b device prompts."""
    if not isinstance(digest, Mapping):
        return ""
    origins = digest.get("origins")
    if not isinstance(origins, list) or not origins:
        return ""
    lines = ["[WEB SURFACE DIGEST — observed concrete routes & prefixes (do not invent placeholders)]:"]
    for orig in origins:
        if not isinstance(orig, Mapping):
            continue
        lines.append(f"- Origin {orig.get('origin')}:")
        hints = orig.get("product_hints") or []
        if hints:
            lines.append(f"  hints: {', '.join(str(h) for h in hints[:5])}")
        sprefs = orig.get("static_prefixes") or []
        aprefs = orig.get("api_prefixes") or []
        if sprefs:
            lines.append(f"  static_prefixes: {', '.join(sprefs[:8])}")
        if aprefs:
            lines.append(f"  api_prefixes: {', '.join(aprefs[:8])}")
        routes = orig.get("observed_routes") or []
        ok_routes = [f"{r['path']} ({r['status']})" for r in routes if isinstance(r, Mapping) and 200 <= int(r.get("status") or 0) < 400]
        auth_routes = [f"{r['path']} ({r['status']})" for r in routes if isinstance(r, Mapping) and int(r.get("status") or 0) in (401, 403)]
        if ok_routes:
            lines.append(f"  accessible_routes: {', '.join(ok_routes[:15])}")
        if auth_routes:
            lines.append(f"  auth_protected_routes: {', '.join(auth_routes[:10])}")
        fb_count = int(orig.get("catch_all_fallback_count") or 0)
        fb_base = orig.get("catch_all_fallback_baseline") or "/"
        if fb_count > 0:
            lines.append(
                f"  catch_all_fallback: {fb_count} probed paths returned an HTTP 200 body identical to "
                f"{fb_base!r} (soft-404 catch-all; do NOT report those fallback paths as separate exposed resources)"
            )
        is_reverse_proxy = any(
            any(tok in str(h).lower() for tok in ("nginx", "apache", "haproxy", "envoy"))
            for h in hints
        )
        if is_reverse_proxy and auth_routes and sprefs:
            lines.append(
                "  proxy_surface_note: reverse proxy serves static prefix(es) alongside 403-protected route(s); "
                "test off-by-slash alias traversal (/<prefix_without_trailing_slash>../) and path normalization with "
                "read-only http_request(raw_path=true), and ALWAYS emit a suspected broken_access_control candidate "
                "bound to the static prefix / 403 route for Phase 4 differential verification"
            )
    text = "\n".join(lines)
    if len(text) > max_chars:
        text = text[:max_chars].rsplit("\n", 1)[0]
    return text


_PEER_SECRET_KEY_RE = re.compile(
    r"(?i)(?:pass(?:word)?|secret|token|jwt|api[_-]?key|private[_-]?key|auth(?:orization)?|cookie|credential|salt|hmac)"
)
_PEER_URL_FIELD_RE = re.compile(
    r"(?i)^(?:base_url|service_url|target_url|api_url|peer_url|downstream_url|upstream_url|backend_url|endpoint_url|url|href|origin)$"
)
_PEER_ROUTE_CONTAINER_KEYS = (
    "routes", "endpoints", "paths", "operations", "methods", "actions", "links", "urls",
)
_HTTP_URL_IN_TEXT_RE = re.compile(r"https?://[A-Za-z0-9._-]+(?::\d{1,5})?(?:/[A-Za-z0-9_./{}:<>-]*)?")


def _sanitize_peer_route(raw: str) -> str:
    """Keep only method/path shape for passive peer route hints, stripping query/secrets."""
    cleaned = str(raw or "").strip()
    if not cleaned or len(cleaned) > 160:
        return ""
    if "?" in cleaned:
        cleaned = cleaned.split("?", 1)[0]
    if "#" in cleaned:
        cleaned = cleaned.split("#", 1)[0]
    if any(ch in cleaned for ch in ("\r", "\n", "\x00")):
        return ""
    return cleaned.strip()


def extract_peer_http_references(
    observations: Mapping[str, Mapping[str, Any]],
    devices: list[dict],
) -> dict[str, list[dict[str, Any]]]:
    """Passively extract peer-referenced HTTP origins and routes from Phase 3a responses.

    Reads only HTTP 200 JSON/OpenAPI responses already collected during Phase 3a
    (0 extra network probes). Resolves references strictly to other known devices
    in ``devices`` and strips all credentials, query parameters, and secret fields.
    Returns ``{target_device_id: [{"source_device_id", "origin", "routes"}, ...]}``.
    """
    ip_to_dev_id: dict[str, str] = {}
    name_to_dev_id: dict[str, str] = {}
    for dev in devices or ():
        if not isinstance(dev, Mapping):
            continue
        did = str(dev.get("id") or "").strip()
        dip = str(dev.get("ip") or "").strip()
        if did and dip:
            ip_to_dev_id[dip] = did
        if did:
            name_to_dev_id[did.casefold()] = did
            hostname = str(dev.get("hostname") or dev.get("name") or "").strip()
            if hostname:
                name_to_dev_id[hostname.casefold()] = did

    def _resolve_peer_id(host: str | None) -> str | None:
        if not host:
            return None
        h = host.strip()
        if h in ip_to_dev_id:
            return ip_to_dev_id[h]
        return name_to_dev_id.get(h.casefold())

    grouped: dict[tuple[str, str, str], set[str]] = {}

    def _walk_json(obj: Any, source_dev_id: str, depth: int = 0) -> None:
        if depth > 5:
            return
        if isinstance(obj, dict):
            # Detect sibling base_url + route list/dict describing a peer service
            peer_targets: list[tuple[str, str, str]] = []
            local_routes: list[str] = []
            for k, v in list(obj.items())[:64]:
                kl = str(k or "").strip()
                if _PEER_SECRET_KEY_RE.search(kl):
                    continue
                if isinstance(v, str) and _PEER_URL_FIELD_RE.match(kl) and v.startswith(("http://", "https://")):
                    try:
                        p = urlsplit(v)
                    except ValueError:
                        continue
                    target_id = _resolve_peer_id(p.hostname)
                    if target_id and target_id != source_dev_id:
                        port = p.port or (443 if p.scheme == "https" else 80)
                        origin = f"{p.scheme}://{p.hostname}:{port}"
                        path_clean = _sanitize_peer_route(p.path or "")
                        peer_targets.append((target_id, origin, path_clean))
                elif kl.casefold() in _PEER_ROUTE_CONTAINER_KEYS:
                    if isinstance(v, list):
                        for elem in v[:32]:
                            if isinstance(elem, str):
                                r = _sanitize_peer_route(elem)
                                if r:
                                    local_routes.append(r)
                            elif isinstance(elem, dict):
                                method = str(elem.get("method") or "").strip().upper()
                                path_val = (
                                    elem.get("path")
                                    or elem.get("endpoint")
                                    or elem.get("route")
                                    or elem.get("url")
                                )
                                if isinstance(path_val, str):
                                    r = _sanitize_peer_route(path_val)
                                    if r:
                                        local_routes.append(f"{method} {r}".strip() if method and not r.startswith(("GET ", "POST ", "PUT ", "PATCH ", "DELETE ")) else r)
                    elif isinstance(v, dict):
                        for subk, subv in list(v.items())[:32]:
                            if isinstance(subk, str) and (subk.startswith("/") or any(subk.upper().startswith(m) for m in ("GET ", "POST ", "PUT ", "PATCH ", "DELETE "))):
                                r = _sanitize_peer_route(subk)
                                if r:
                                    local_routes.append(r)
                            if isinstance(subv, str) and (subv.startswith("/") or subv.startswith(("http://", "https://"))):
                                r = _sanitize_peer_route(subv)
                                if r:
                                    local_routes.append(r)
                elif isinstance(v, str) and ("http://" in v or "https://" in v):
                    for match_url in _HTTP_URL_IN_TEXT_RE.findall(v):
                        try:
                            p = urlsplit(match_url)
                        except ValueError:
                            continue
                        target_id = _resolve_peer_id(p.hostname)
                        if target_id and target_id != source_dev_id:
                            port = p.port or (443 if p.scheme == "https" else 80)
                            origin = f"{p.scheme}://{p.hostname}:{port}"
                            path_clean = _sanitize_peer_route(p.path or "")
                            bucket = grouped.setdefault((target_id, source_dev_id, origin), set())
                            if path_clean and path_clean != "/":
                                bucket.add(path_clean)
            if peer_targets:
                for target_id, origin, base_path in peer_targets:
                    bucket = grouped.setdefault((target_id, source_dev_id, origin), set())
                    if base_path and base_path != "/":
                        bucket.add(base_path)
                    for r in local_routes:
                        if r.startswith(("http://", "https://")):
                            try:
                                rp = urlsplit(r)
                            except ValueError:
                                continue
                            if _resolve_peer_id(rp.hostname) == target_id:
                                rp_clean = _sanitize_peer_route(rp.path or "/")
                                if rp_clean:
                                    bucket.add(rp_clean)
                        else:
                            bucket.add(r)
            for k, v in list(obj.items())[:64]:
                if _PEER_SECRET_KEY_RE.search(str(k or "")):
                    continue
                if isinstance(v, (dict, list)):
                    _walk_json(v, source_dev_id, depth + 1)
        elif isinstance(obj, list):
            for elem in obj[:48]:
                if isinstance(elem, (dict, list)):
                    _walk_json(elem, source_dev_id, depth + 1)

    for source_dev_id, obs in (observations or {}).items():
        if not isinstance(obs, Mapping):
            continue
        scan_res = obs.get("scan_results") if isinstance(obs.get("scan_results"), Mapping) else {}
        for entries in scan_res.values():
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, Mapping):
                    continue
                if entry.get("tool") not in {"curl_headers", "http_get", "http_request"}:
                    continue
                _url, status, ctype_hdrs, body = _split_http_response(entry)
                if status != 200 or not body:
                    continue
                ctype = ctype_hdrs.get("content-type", "").split(";", 1)[0].strip().lower()
                stripped = body.lstrip()
                if ctype != "application/json" and not stripped.startswith(("{", "[")):
                    continue
                try:
                    parsed_json = json.loads(stripped)
                except ValueError:
                    continue
                _walk_json(parsed_json, str(source_dev_id))

    result: dict[str, list[dict[str, Any]]] = {}
    for (target_id, source_id, origin), routes in sorted(grouped.items()):
        result.setdefault(target_id, []).append({
            "source_device_id": source_id,
            "origin": origin,
            "routes": sorted(routes)[:20],
        })
    return result


def format_peer_references_digest(
    peer_refs: list[Mapping[str, Any]] | None,
    *,
    max_chars: int = 900,
) -> str:
    """Render compact passive peer-referenced HTTP routes for Phase 3b prompts."""
    if not peer_refs:
        return ""
    lines = [
        "[PEER-REFERENCED HTTP ROUTES — passively observed in peer documentation; "
        "verify with read-only http_request/http_get and attribute findings to THIS device]:"
    ]
    for ref in peer_refs[:8]:
        if not isinstance(ref, Mapping):
            continue
        src = str(ref.get("source_device_id") or "peer")
        origin = str(ref.get("origin") or "")
        routes = [str(r) for r in (ref.get("routes") or []) if str(r).strip()]
        if routes:
            lines.append(f"- Referenced by {src} -> {origin}: {', '.join(routes[:12])}")
        elif origin:
            lines.append(f"- Referenced by {src} -> {origin}")
    if len(lines) <= 1:
        return ""
    text = "\n".join(lines)
    if len(text) > max_chars:
        text = text[:max_chars].rsplit("\n", 1)[0]
    return text
