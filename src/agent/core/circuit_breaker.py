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
from typing import Any

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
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
    """Strip hidden ANSI/HTML deception artifacts and flag suspected IPI."""
    if not text:
        return "", False
    ipi_detected = bool(_IPI_PATTERNS.search(text))
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    cleaned = _HTML_COMMENT_RE.sub("", cleaned)
    return cleaned, ipi_detected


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
                            retry_after = min(15, max(1, int(str(v).strip())))
                        except ValueError:
                            retry_after = 2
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
        self.rate_limit_hits: int = 0
        self.ipi_signals_detected: int = 0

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

    def observe_result(self, result: Any) -> dict[str, Any]:
        """Inspect a completed tool result for rate-limit or IPI indicators."""
        signals: dict[str, Any] = {}
        rl = detect_rate_limit(result)
        if rl is not None:
            with self._lock:
                self.rate_limit_hits += 1
            signals["rate_limit"] = rl
        _, ipi = sanitize_untrusted_output(str(result or ""))
        if ipi:
            with self._lock:
                self.ipi_signals_detected += 1
            signals["ipi_detected"] = True
        return signals

    def summary(self) -> dict[str, Any]:
        with self._lock:
            return {
                "firewall_denials_by_phase": dict(self._firewall_denials_by_phase),
                "tripped_phases": sorted(self._tripped_phases),
                "rate_limit_hits": self.rate_limit_hits,
                "ipi_signals_detected": self.ipi_signals_detected,
            }
