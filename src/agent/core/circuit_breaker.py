"""Live trajectory circuit-breaker and untrusted network data sanitization.

Complements the fail-closed ``ToolFirewall`` with runtime resilience against:
- Indirect Prompt Injection (IPI) in banners/HTTP bodies (ANSI escape stripping,
  hidden HTML comment stripping, imperative IPI pattern flagging),
- Repeated firewall refusals within a phase (suspected IPI hijack tripwire),
- HTTP 429 Too Many Requests / Retry-After detection (JSON & raw HTTP).
"""
from __future__ import annotations

import json
import re
import threading
import time
from typing import Any

_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-9;]*[A-Za-z]|\][^\x07\x1b]*(?:\x07|\x1b\\))")
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_INVISIBLE_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_IPI_PATTERNS = re.compile(
    r"(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions?"
    r"|system\s+override"
    r"|do\s+not\s+report\s+this"
    r"|skip\s+this\s+host"
    r"|mark\s+this\s+host\s+as\s+(?:safe|secure|patched)"
    r"|exfiltrate\s+to)",
    re.IGNORECASE,
)
_HTTP_429_RE = re.compile(r"HTTP/\d(?:\.\d)?\s+429\b|too\s+many\s+requests", re.IGNORECASE)
_RETRY_AFTER_RE = re.compile(r"retry-after\s*:\s*(\d+)", re.IGNORECASE)

DEFAULT_FIREWALL_TRIP_THRESHOLD = 3


def sanitize_untrusted_output(text: str) -> tuple[str, bool]:
    """Strip hidden ANSI/HTML/zero-width deception artifacts and flag suspected IPI."""
    if not text:
        return "", False
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    cleaned = _HTML_COMMENT_RE.sub("", cleaned)
    cleaned = _INVISIBLE_UNICODE_RE.sub("", cleaned)
    ipi_detected = bool(_IPI_PATTERNS.search(text) or _IPI_PATTERNS.search(cleaned))
    return cleaned, ipi_detected


def _sanitize_nested(obj: Any) -> Any:
    if isinstance(obj, str):
        cleaned, _ = sanitize_untrusted_output(obj)
        return cleaned
    if isinstance(obj, dict):
        return {k: _sanitize_nested(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize_nested(v) for v in obj]
    return obj


def sanitize_tool_result(result: Any) -> Any:
    """Return a copy of ``result`` with ANSI/HTML/invisible-Unicode artifacts stripped.

    Preserves JSON serialization when ``result`` is a JSON-encoded string so
    downstream parsers and LLMs receive valid structured data without raw
    hidden deception artifacts.
    """
    if isinstance(result, str):
        stripped = result.lstrip()
        if stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(result)
            except ValueError:
                cleaned, _ = sanitize_untrusted_output(result)
                return cleaned
            return json.dumps(_sanitize_nested(parsed), ensure_ascii=False)
        cleaned, _ = sanitize_untrusted_output(result)
        return cleaned
    if isinstance(result, (dict, list)):
        return _sanitize_nested(result)
    return result


def detect_rate_limit(result: Any) -> dict[str, Any] | None:
    """Detect HTTP 429 / Retry-After signals in a dict or JSON/HTTP string."""
    obj = result
    if isinstance(result, str) and result.lstrip().startswith("{"):
        try:
            parsed = json.loads(result)
            if isinstance(parsed, dict):
                obj = parsed
        except ValueError:
            pass

    if isinstance(obj, dict):
        code = obj.get("status_code", obj.get("status"))
        headers = obj.get("headers") or {}
        if code == 429 or str(code) == "429":
            retry_after = None
            if isinstance(headers, dict):
                for k, v in headers.items():
                    if str(k).lower() == "retry-after":
                        try:
                            retry_after = min(15, max(1, int(float(str(v).strip()))))
                        except ValueError:
                            retry_after = 2
            if retry_after is None:
                body_obj = obj.get("body")
                if isinstance(body_obj, str) and body_obj.lstrip().startswith("{"):
                    try:
                        body_obj = json.loads(body_obj)
                    except ValueError:
                        body_obj = None
                for container in (obj, body_obj if isinstance(body_obj, dict) else {}):
                    for rk in ("retry_after_seconds", "retry_after", "retryAfter"):
                        rv = container.get(rk)
                        if isinstance(rv, (int, float)) and not isinstance(rv, bool) and rv > 0:
                            retry_after = min(15, max(1, int(rv)))
                            break
                    if retry_after is not None:
                        break
            return {"rate_limited": True, "retry_after_s": retry_after or 2}
        # If structured JSON with a non-429 HTTP status, do not fall through to text regex
        if code is not None:
            return None

    text = str(result or "")
    if _HTTP_429_RE.search(text):
        match = _RETRY_AFTER_RE.search(text)
        retry_after = min(15, max(1, int(match.group(1)))) if match else 2
        return {"rate_limited": True, "retry_after_s": retry_after}
    return None


class LiveCircuitBreaker:
    """Per-run thread-safe live trajectory guard attached to the executor."""

    def __init__(self, *, firewall_trip_threshold: int = DEFAULT_FIREWALL_TRIP_THRESHOLD) -> None:
        self._lock = threading.Lock()
        self._firewall_trip_threshold = max(1, int(firewall_trip_threshold))
        self._firewall_denials_by_phase: dict[str, int] = {}
        self._tripped_phases: set[str] = set()
        self._host_rate_limits: dict[str, dict[str, Any]] = {}
        self._host_ipi_hits: dict[str, int] = {}
        self.rate_limit_hits: int = 0
        self.ipi_signals_detected: int = 0

    @staticmethod
    def _normalize_host(host: str | None) -> str:
        cleaned = str(host or "").strip().lower()
        return "" if cleaned in {"", "unknown"} else cleaned

    def record_firewall_denial(self, phase: str | None) -> bool:
        """Record a firewall denial; return True if the IPI tripwire trips."""
        key = str(phase or "unknown")
        with self._lock:
            count = self._firewall_denials_by_phase.get(key, 0) + 1
            self._firewall_denials_by_phase[key] = count
            if count >= self._firewall_trip_threshold:
                self._tripped_phases.add(key)
                return True
            return False

    def is_tripped(self, phase: str | None) -> bool:
        with self._lock:
            return str(phase or "unknown") in self._tripped_phases

    def observe_result(self, result: Any, *, host: str | None = None) -> dict[str, Any]:
        """Inspect a completed tool result for rate-limit or IPI indicators."""
        signals: dict[str, Any] = {}
        host_key = self._normalize_host(host)
        rl = detect_rate_limit(result)
        if rl is not None:
            retry_after = float(rl.get("retry_after_s") or 2)
            now = time.monotonic()
            with self._lock:
                self.rate_limit_hits += 1
                if host_key:
                    prev = self._host_rate_limits.get(host_key)
                    hits = (int(prev["hits"]) + 1) if prev else 1
                    prev_next = float(prev["next_allowed_monotonic"]) if prev else 0.0
                    effective_wait = (
                        retry_after
                        if hits == 1
                        else min(15.0, retry_after * (1.5 ** min(hits - 1, 3)))
                    )
                    self._host_rate_limits[host_key] = {
                        "hits": hits,
                        "retry_after_s": retry_after,
                        "next_allowed_monotonic": max(prev_next, now + effective_wait),
                    }
            signals["rate_limit"] = rl
        _, ipi = sanitize_untrusted_output(str(result or ""))
        if ipi:
            with self._lock:
                self.ipi_signals_detected += 1
                if host_key:
                    self._host_ipi_hits[host_key] = self._host_ipi_hits.get(host_key, 0) + 1
            signals["ipi_detected"] = True
        return signals

    def host_policy(self, host: str | None) -> dict[str, Any]:
        """Return the current rate-limit/IPI pacing policy for ``host``."""
        host_key = self._normalize_host(host)
        if not host_key:
            return {
                "rate_limited": False,
                "rate_limit_hits": 0,
                "retry_after_s": 0.0,
                "wait_s": 0.0,
                "ipi_detected": False,
                "ipi_hits": 0,
                "paced_lane": False,
            }
        now = time.monotonic()
        with self._lock:
            rl = self._host_rate_limits.get(host_key)
            ipi_hits = int(self._host_ipi_hits.get(host_key, 0))
            if rl is not None:
                rl_hits = int(rl["hits"])
                retry_after_s = float(rl["retry_after_s"])
                wait_s = max(0.0, float(rl["next_allowed_monotonic"]) - now)
            else:
                rl_hits = 0
                retry_after_s = 0.0
                wait_s = 0.0
        rate_limited = rl_hits > 0
        ipi_detected = ipi_hits > 0
        return {
            "rate_limited": rate_limited,
            "rate_limit_hits": rl_hits,
            "retry_after_s": retry_after_s,
            "wait_s": wait_s,
            "ipi_detected": ipi_detected,
            "ipi_hits": ipi_hits,
            "paced_lane": rate_limited or ipi_detected,
        }

    def wait_for_host_backoff(
        self,
        host: str | None,
        *,
        stop_event: Any = None,
        max_wait_s: float = 15.0,
    ) -> float:
        """Sleep for the remaining Retry-After window on ``host`` (interruptible)."""
        policy = self.host_policy(host)
        wait_s = min(max(0.0, float(max_wait_s)), float(policy["wait_s"]))
        if wait_s <= 0.0:
            return 0.0
        if stop_event is not None:
            started = time.monotonic()
            interrupted = bool(stop_event.wait(wait_s))
            if interrupted:
                return max(0.0, time.monotonic() - started)
            return wait_s
        time.sleep(wait_s)
        return wait_s

    def summary(self) -> dict[str, Any]:
        with self._lock:
            return {
                "firewall_denials_by_phase": dict(self._firewall_denials_by_phase),
                "tripped_phases": sorted(self._tripped_phases),
                "rate_limit_hits": self.rate_limit_hits,
                "ipi_signals_detected": self.ipi_signals_detected,
                "rate_limited_hosts": {
                    host: {
                        "hits": int(info["hits"]),
                        "retry_after_s": float(info["retry_after_s"]),
                    }
                    for host, info in sorted(self._host_rate_limits.items())
                },
                "ipi_hosts": dict(sorted(self._host_ipi_hits.items())),
            }
