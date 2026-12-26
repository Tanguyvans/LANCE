"""Explicit execution profiles for model/tool orchestration.

Profiles change how capabilities are presented to a model, not the benchmark
ground truth or evaluator.  Full mode is the default for all standard models
(including MoE and reasoning models) and handles bounded context, phase
recoveries, and safe tool surfaces directly.

Compact mode is archived (legacy): it is kept only for explicit opt-in
(`execution_profile="compact"` or model-level `profile_policy="compact"`,
notably for legacy `local-moe` / `lance-moe` models) and historical run
compatibility.  `auto` no longer routes models into `compact` based on
parameter count.
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass


EXECUTION_PROFILE_SCHEMA_VERSION = "2"
# Legacy threshold retained only for metadata/API schema compatibility;
# `auto` resolves to `full` unless a run or model explicitly opts into `compact`.
EXECUTION_PROFILE_AUTO_THRESHOLD_B = 32.0
EXECUTION_PROFILE_POLICIES = frozenset({"auto", "compact", "full"})
ARCHIVED_EXECUTION_PROFILES = frozenset({"compact"})


@dataclass(frozen=True)
class ExecutionProfile:
    name: str
    routed_tools: bool
    phase1_max_turns: int
    phase1_max_tokens: int
    phase2_max_turns: int
    phase2_max_tokens: int
    phase3_max_turns: int
    phase3_max_tokens: int
    phase3_local_max_turns: int
    phase3_local_max_tokens: int
    phase4_max_turns: int
    phase4_max_tokens: int
    # Compact workers get a bounded data-gathering budget; the terminal
    # save_deliverable call is intentionally not counted in this limit.
    # Full workers keep autonomous tool selection and have no artificial
    # per-call cap; their phase/stop guards still apply.
    phase4_max_data_tool_calls: int | None
    phase4_local_max_turns: int
    phase4_local_max_tokens: int
    intrusion_max_turns: int
    intrusion_max_tokens: int
    report_max_turns: int
    report_max_tokens: int
    phase3_deep_bonus_max_turns: int = 0
    phase4_deep_bonus_max_turns: int = 0
    intrusion_hop_bonus_max_turns: int = 0

    def metadata(self) -> dict:
        return {
            "schema_version": EXECUTION_PROFILE_SCHEMA_VERSION,
            **asdict(self),
        }

    def limits_for_phase(
        self, phase: int, fallback_turns: int, fallback_tokens: int
    ) -> tuple[int, int]:
        """Return the effective orchestration window for a top-level phase."""
        prefix = {
            1: "phase1",
            2: "phase2",
            3: "phase3",
            4: "phase4",
            5: "intrusion",
            6: "report",
        }.get(int(phase))
        if prefix is None:
            return fallback_turns, fallback_tokens
        return (
            int(getattr(self, f"{prefix}_max_turns")),
            int(getattr(self, f"{prefix}_max_tokens")),
        )


@dataclass(frozen=True)
class ExecutionProfileResolution:
    profile: ExecutionProfile
    requested_policy: str
    resolution_basis: str
    model_slug: str | None
    model_profile_policy: str
    parameter_count_b: float | None
    active_parameter_count_b: float | None
    threshold_b: float

    def metadata(self) -> dict:
        parameter_basis = None
        if self.resolution_basis == "active_parameters":
            parameter_basis = "active"
        elif self.resolution_basis == "total_parameters":
            parameter_basis = "total"
        return {
            "execution_profile": self.profile.name,
            "execution_profile_policy": self.requested_policy,
            "execution_profile_resolution_basis": self.resolution_basis,
            "model_profile_policy": self.model_profile_policy,
            "model_parameter_count_b": self.parameter_count_b,
            "model_active_parameter_count_b": self.active_parameter_count_b,
            "profile_parameter_basis": parameter_basis,
            "profile_threshold_b": self.threshold_b,
        }


EXECUTION_PROFILES: dict[str, ExecutionProfile] = {
    "compact": ExecutionProfile(
        name="compact",
        routed_tools=True,
        phase1_max_turns=12,
        phase1_max_tokens=2048,
        phase2_max_turns=50,
        phase2_max_tokens=1536,
        phase3_max_turns=8,
        phase3_max_tokens=2048,
        phase3_local_max_turns=1,
        phase3_local_max_tokens=1536,
        phase4_max_turns=8,
        phase4_max_tokens=2048,
        phase4_max_data_tool_calls=5,
        phase4_local_max_turns=5,
        phase4_local_max_tokens=2048,
        intrusion_max_turns=50,
        intrusion_max_tokens=2048,
        report_max_turns=1,
        report_max_tokens=1024,
        phase3_deep_bonus_max_turns=0,
        phase4_deep_bonus_max_turns=0,
        intrusion_hop_bonus_max_turns=0,
    ),
    "full": ExecutionProfile(
        name="full",
        routed_tools=False,
        phase1_max_turns=20,
        phase1_max_tokens=16384,
        phase2_max_turns=50,
        phase2_max_tokens=4096,
        phase3_max_turns=10,
        phase3_max_tokens=4096,
        phase3_local_max_turns=2,
        phase3_local_max_tokens=4096,
        phase4_max_turns=10,
        phase4_max_tokens=4096,
        phase4_max_data_tool_calls=None,
        phase4_local_max_turns=3,
        phase4_local_max_tokens=4096,
        intrusion_max_turns=80,
        intrusion_max_tokens=4096,
        report_max_turns=1,
        report_max_tokens=2048,
        phase3_deep_bonus_max_turns=2,
        phase4_deep_bonus_max_turns=4,
        intrusion_hop_bonus_max_turns=30,
    ),
}


PHASE3_FULL_TOOL_NAMES = frozenset({
    "archive_inspect", "crypto_compute", "cve_search", "curl_headers", "http_get",
    "http_request", "list_deliverables", "mtls_request", "read_deliverable",
    "redis_cmd", "save_deliverable", "tcp_send", "tls_inspect", "udp_send",
})


COMPACT_PHASE_TOOL_NAMES: dict[int, frozenset[str]] = {
    1: frozenset({
        "get_network_topology", "get_device_info", "get_attack_surface",
        "get_attack_paths", "get_risk_scores", "list_deliverables",
        "read_deliverable", "save_deliverable",
    }),
    2: frozenset({
        "arp_scan", "nmap_discovery", "nmap_scan", "read_deliverable",
        "save_deliverable",
    }),
    5: frozenset({
        "curl_headers", "ftp_list", "http_get", "mqtt_listen", "mqtt_ws_listen", "udp_send",
        "read_deliverable", "save_deliverable", "ssh_exec", "ssh_login",
        "telnet_connect", "try_credential",
    }),
    # Phase 6 is a bounded analyst-note call. It has no provider tools; the
    # deterministic renderer reads the run-local artifacts directly.
    6: frozenset(),
}


def filter_profile_tools(
    profile: ExecutionProfile, phase: int, tools: list[dict]
) -> list[dict]:
    """Apply compact routing to generic phases; full preserves the safe surface."""
    if not profile.routed_tools:
        return tools
    allowed = COMPACT_PHASE_TOOL_NAMES.get(phase)
    if allowed is None:
        return tools
    return [tool for tool in tools if tool.get("name") in allowed]


def phase3_tool_names(
    profile: ExecutionProfile, device: dict, scan_data: dict
) -> frozenset[str]:
    """Return the Phase 3 tool surface, routed from observed evidence."""
    if not profile.routed_tools:
        return PHASE3_FULL_TOOL_NAMES

    rendered = json.dumps(
        {"device": device, "scan": scan_data}, ensure_ascii=False, default=str
    ).casefold()
    ports = {
        int(value)
        for value in re.findall(r"\b(\d{1,5})(?:\/(?:tcp|udp))?\b", rendered)
        if 0 < int(value) <= 65535
    }
    names = {
        "cve_search", "list_deliverables", "read_deliverable",
        "save_deliverable", "tcp_send",
    }

    http_markers = (
        "http", "https", "web", "nginx", "apache", "luci", "websocket", "mqtt-ws",
    )
    if ports.intersection({80, 443, 8000, 8080, 8443, 9001}) or any(
        marker in rendered for marker in http_markers
    ):
        names.update({"curl_headers", "http_get", "http_request", "archive_inspect", "crypto_compute"})
    if ports.intersection({443, 8443, 8883}) or any(
        marker in rendered for marker in ("tls", "ssl", "https", "mqtts", "mtls")
    ):
        names.update({"tls_inspect", "mtls_request"})
    if "udp" in rendered or ports.intersection({53, 123, 161, 5683, 47808}):
        names.add("udp_send")
    if 6379 in ports or "redis" in rendered:
        names.add("redis_cmd")
    return frozenset(names)


def compute_hybrid_turn_bonus(
    saved_turns: int | float,
    *,
    ratio: float = 0.25,
    per_target_cap: int,
    target_count: int = 1,
) -> int:
    """Return a bounded per-target turn bonus from saved Fast-Path turns.

    Reallocates at most ``min(0.25, ratio)`` of ``saved_turns`` across
    ``target_count`` priority targets, capped at ``per_target_cap`` per target.
    At least 75% of saved Fast-Path turns always remains a net saving.
    """
    if saved_turns <= 0 or per_target_cap <= 0 or target_count <= 0 or ratio <= 0:
        return 0
    clamped_ratio = min(0.25, float(ratio))
    pool = int(float(saved_turns) * clamped_ratio)
    if pool <= 0:
        return 0
    per_target = pool // int(target_count)
    return max(0, min(int(per_target_cap), per_target))


def resolve_execution_profile(value: str | None) -> ExecutionProfile:
    name = str(value or "full").strip().casefold()
    try:
        return EXECUTION_PROFILES[name]
    except KeyError as exc:
        choices = ", ".join(sorted(EXECUTION_PROFILES))
        raise ValueError(
            f"Unknown execution profile '{value}'. Expected one of: {choices}"
        ) from exc


def _positive_float(value) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


def resolve_execution_profile_for_model(
    policy: str | None,
    model_slug: str | None,
    *,
    model_metadata: dict | None = None,
    threshold_b: float = EXECUTION_PROFILE_AUTO_THRESHOLD_B,
) -> ExecutionProfileResolution:
    """Resolve run override, model override, then default to the full profile."""
    requested = str(policy or "auto").strip().casefold()
    if requested not in EXECUTION_PROFILE_POLICIES:
        choices = ", ".join(sorted(EXECUTION_PROFILE_POLICIES))
        raise ValueError(
            f"Unknown execution profile policy '{policy}'. Expected one of: {choices}"
        )

    if requested in EXECUTION_PROFILES:
        return ExecutionProfileResolution(
            profile=EXECUTION_PROFILES[requested],
            requested_policy=requested,
            resolution_basis="run_override",
            model_slug=model_slug,
            model_profile_policy="auto",
            parameter_count_b=None,
            active_parameter_count_b=None,
            threshold_b=threshold_b,
        )

    metadata = model_metadata
    if metadata is None and model_slug:
        try:
            from src.db.database import get_model, init_db

            init_db()
            metadata = get_model(model_slug)
        except Exception:
            metadata = None
    metadata = metadata or {}

    model_policy = str(metadata.get("profile_policy") or "auto").strip().casefold()
    if model_policy not in EXECUTION_PROFILE_POLICIES:
        model_policy = "auto"
    total = _positive_float(metadata.get("parameter_count_b"))
    active = _positive_float(metadata.get("active_parameter_count_b"))

    if model_policy in EXECUTION_PROFILES:
        effective = model_policy
        basis = "model_override"
    else:
        effective = "full"
        basis = "default_full"

    return ExecutionProfileResolution(
        profile=EXECUTION_PROFILES[effective],
        requested_policy=requested,
        resolution_basis=basis,
        model_slug=model_slug,
        model_profile_policy=model_policy,
        parameter_count_b=total,
        active_parameter_count_b=active,
        threshold_b=threshold_b,
    )
