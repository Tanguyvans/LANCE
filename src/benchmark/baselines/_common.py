"""Shared utilities for external baseline runners (interruptible subprocess + Phase 3 contract)."""
from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from typing import Any, Mapping, Sequence


def build_baseline_phase3_status(
    *,
    hosts_analyzed: int,
    source: str,
    hosts_total: int | None = None,
    devices_failed: Sequence[Any] | None = None,
    scanner_errors: Sequence[str] | None = None,
    executed: bool = True,
) -> dict[str, Any]:
    """Build a strict-v3 compliant ``03_phase3_status.json`` payload for baseline runners.

    ``evaluator.py`` requires ``devices_failed`` and ``scanner_errors`` to be lists,
    and forbids ``status == "completed"`` when ``scanner_errors`` is non-empty, when
    no host analysis actually ran, or when ``hosts_analyzed < hosts_total`` (incomplete
    P_0 host coverage).
    """
    failed_list = list(devices_failed or [])
    errors_list = [str(e) for e in (scanner_errors or []) if str(e).strip()]
    analyzed = max(int(hosts_analyzed), 0)
    min_total = analyzed + len(failed_list)
    total = max(int(hosts_total), min_total) if hosts_total is not None else min_total

    if not executed or errors_list:
        status = "failed"
    elif total == 0:
        status = "no_targets"
    elif failed_list or analyzed < total:
        status = "partial"
    else:
        status = "completed"

    return {
        "status": status,
        "devices_total": total,
        "devices_analyzed": analyzed,
        "devices_failed": failed_list,
        "scanner_errors": errors_list,
        "source": source,
    }


def _pgid_alive(pgid: int) -> bool:
    if not hasattr(os, "killpg"):
        return False
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _terminate_process_group(proc: subprocess.Popen[str], grace_s: float = 1.5) -> None:
    """Terminate a child process and its ENTIRE process group cleanly (SIGTERM -> SIGKILL)."""
    pgid = proc.pid
    if proc.poll() is not None and not _pgid_alive(pgid):
        return
    try:
        if hasattr(os, "killpg"):
            os.killpg(pgid, signal.SIGTERM)
        else:
            proc.terminate()
    except OSError:
        try:
            proc.terminate()
        except OSError:
            pass

    deadline = time.monotonic() + grace_s
    while time.monotonic() < deadline:
        leader_done = proc.poll() is not None
        if leader_done and not _pgid_alive(pgid):
            return
        time.sleep(0.05)

    # Escalate to SIGKILL for any surviving leader or descendant in the process group
    try:
        if hasattr(os, "killpg"):
            os.killpg(pgid, signal.SIGKILL)
        else:
            proc.kill()
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        pass


def run_interruptible_subprocess(
    cmd: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
    timeout_s: float = 600.0,
    stop_event: Any = None,
    deadline: float | None = None,
    poll_interval_s: float = 0.25,
) -> tuple[int, str, str, str | None]:
    """Run ``cmd`` in its own process group while draining pipes and polling ``stop_event`` / ``deadline``.

    Drains stdout and stderr concurrently on daemon threads so large outputs (>64 KiB)
    never deadlock the pipe buffer while waiting for termination.
    """
    start = time.monotonic()
    local_deadline = start + max(float(timeout_s), 0.1)
    eff_deadline = min(local_deadline, float(deadline)) if deadline is not None else local_deadline

    if stop_event is not None and stop_event.is_set():
        return -15, "", "Stopped before launch", "stopped"
    if time.monotonic() >= eff_deadline:
        reason = "budget_exceeded" if (deadline is not None and deadline <= local_deadline) else "timeout"
        return -15, "", f"Terminated before launch ({reason})", reason

    proc = subprocess.Popen(
        list(cmd),
        env=dict(env) if env is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    out_chunks: list[str] = []
    err_chunks: list[str] = []

    def _drain(stream: Any, sink: list[str]) -> None:
        if stream is None:
            return
        try:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                sink.append(chunk)
        except Exception:
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass

    t_out = threading.Thread(target=_drain, args=(proc.stdout, out_chunks), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, err_chunks), daemon=True)
    t_out.start()
    t_err.start()

    termination_reason: str | None = None
    try:
        while proc.poll() is None:
            if stop_event is not None and stop_event.is_set():
                termination_reason = "stopped"
                _terminate_process_group(proc)
                break
            now = time.monotonic()
            if now >= eff_deadline:
                termination_reason = (
                    "budget_exceeded"
                    if (deadline is not None and deadline <= local_deadline)
                    else "timeout"
                )
                _terminate_process_group(proc)
                break
            sleep_for = min(poll_interval_s, max(0.01, eff_deadline - now))
            time.sleep(sleep_for)
    except Exception:
        _terminate_process_group(proc)
        if termination_reason is None:
            termination_reason = "stopped"
    finally:
        # Always reap any surviving descendants in the child process group (even if the
        # leader exited between polls before stop_event/deadline triggered).
        if _pgid_alive(proc.pid):
            _terminate_process_group(proc, grace_s=0.2)
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)

    rc = proc.returncode if proc.returncode is not None else -15
    return rc, "".join(out_chunks), "".join(err_chunks), termination_reason
