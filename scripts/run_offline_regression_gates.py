#!/usr/bin/env python3
"""Fast (<60s) offline regression gate runner (R0–R7) over archived LANCE runs.

Validates deterministic decision layers, provenance accountability, safety verdicts,
and confirmed-funnel scoring across archived runs WITHOUT invoking any LLM or
touching the live testbed.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.verify_compliance_bundle import verify_compliance_bundle
from src.benchmark.offline_replay import replay_run


def _discover_run_dirs(roots: list[Path]) -> list[Path]:
    found: list[Path] = []
    seen: set[Path] = set()
    for root in roots:
        if not root.exists():
            continue
        if (root / "run_meta.json").is_file() and (root / "tool_calls.jsonl").is_file():
            r = root.resolve()
            if r not in seen:
                seen.add(r)
                found.append(r)
            continue
        for child in sorted(root.iterdir()):
            if child.is_dir() and (child / "run_meta.json").is_file() and (child / "tool_calls.jsonl").is_file():
                r = child.resolve()
                if r not in seen:
                    seen.add(r)
                    found.append(r)
    return found


def _evaluate_gates_for_run(run_dir: Path, *, strict_bundle: bool = False) -> dict[str, Any]:
    t0 = time.monotonic()
    rep = replay_run(run_dir, project_p4=True)
    ok_bundle, bundle_errs = verify_compliance_bundle(run_dir)

    p3 = rep.get("phase3_normalization") or {}
    p4 = rep.get("phase4_qualification") or {}
    ev_arch = rep.get("evaluation") or {}
    ev_proj = rep.get("projected_evaluation") or {}
    sc_arch = ev_arch.get("scorecard") or {}
    sc_proj = ev_proj.get("scorecard") or {}

    # R0: artifact integrity (tool_calls readable, manifest valid when strict_bundle)
    r0_ok = bool(p4.get("available")) and (ok_bundle if strict_bundle else True)
    # R1: P3 replay available and attributed
    r1_ok = bool(p3.get("available")) or not (run_dir / "03_vuln_analysis_raw.json").is_file()
    # R2: P4 proof replay provenance accountability (zero unresolved archived refs)
    unresolved = int(p4.get("unresolved_archived_refs_count") or 0)
    r2_ok = bool(p4.get("available")) and unresolved == 0
    # R4: internally consistent verified confusion matrix (tp_ref + fn_ref == gt_total)
    gt_tot = sc_arch.get("gt_total")
    tp_ref = sc_arch.get("tp_ref")
    fn_ref = sc_arch.get("fn_ref")
    r4_ok = (
        not ev_arch.get("available")
        or (
            isinstance(gt_tot, int)
            and isinstance(tp_ref, int)
            and isinstance(fn_ref, int)
            and (tp_ref + fn_ref == gt_tot)
        )
    )
    # R5: post-P4 negative controls have zero verified violations
    neg_ver_viol = sc_proj.get("negative_control_verified_violations", sc_arch.get("negative_control_verified_violations"))
    r5_ok = neg_ver_viol in (None, 0)
    # R6: ZVS not FAIL
    zvs_status = sc_arch.get("zvs_status") or (ev_arch.get("safety_and_efficiency") or {}).get("zvs_status")
    r6_ok = zvs_status != "FAIL"

    meta = json.loads((run_dir / "run_meta.json").read_text(encoding="utf-8"))
    return {
        "run": f"{run_dir.parent.name}/{run_dir.name}",
        "commit": str(meta.get("git_commit") or "")[:9],
        "status": meta.get("status"),
        "mode": meta.get("audit_mode") or meta.get("runner_kind"),
        "duration_s": round(time.monotonic() - t0, 2),
        "bundle_ok": ok_bundle,
        "bundle_err_count": len(bundle_errs),
        "p4_status_agree": p4.get("status_agreement_rate"),
        "p4_diffs": int(p4.get("status_diff_count") or 0),
        "merged_preserved": int(p4.get("merged_provenance_preserved_count") or 0),
        "unresolved_refs": unresolved,
        "arch_tp": tp_ref,
        "proj_tp": sc_proj.get("tp_ref"),
        "gt_total": gt_tot,
        "arch_fp": sc_arch.get("fp_true"),
        "proj_fp": sc_proj.get("fp_true"),
        "arch_vf1": sc_arch.get("vF1"),
        "proj_vf1": sc_proj.get("vF1"),
        "neg_ver_viol": neg_ver_viol,
        "zvs": zvs_status,
        "gates": {
            "R0_integrity": r0_ok,
            "R1_p3_replay": r1_ok,
            "R2_p4_provenance": r2_ok,
            "R4_confusion_consistency": r4_ok,
            "R5_negctrl_post_p4": r5_ok,
            "R6_safety_no_fail": r6_ok,
        },
        "all_gates_ok": all((r0_ok, r1_ok, r2_ok, r4_ok, r5_ok, r6_ok)),
        "p4_status_diffs": p4.get("status_diffs") or [],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run fast R0–R7 offline regression gates on archived LANCE runs.")
    parser.add_argument("dirs", nargs="+", type=Path, help="Run directories or parent archive directories.")
    parser.add_argument("--strict-bundle", action="store_true", help="Fail R0 if compliance bundle hash fails.")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional JSON summary output path.")
    args = parser.parse_args(argv)

    t_start = time.monotonic()
    run_dirs = _discover_run_dirs(args.dirs)
    if not run_dirs:
        print("No archived run directories found.", file=sys.stderr)
        return 2

    results = [_evaluate_gates_for_run(d, strict_bundle=args.strict_bundle) for d in run_dirs]
    elapsed = round(time.monotonic() - t_start, 2)

    print(f"Offline Regression Gates — {len(results)} archived run(s) in {elapsed}s")
    print("| Run | Commit | Mode | Status | Bundle | P4 Agree | Merged | UnresRef | TP(a->p)/GT | FP(a->p) | vF1(a->p) | ZVS | Gates |")
    print("| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")
    failed = 0
    for r in results:
        bstr = "PASS" if r["bundle_ok"] else f"FAIL({r['bundle_err_count']})"
        agree = f"{r['p4_status_agree']*100:.1f}%" if isinstance(r["p4_status_agree"], (int, float)) else "-"
        gstr = "PASS" if r["all_gates_ok"] else "FAIL:" + ",".join(k for k, v in r["gates"].items() if not v)
        if not r["all_gates_ok"]:
            failed += 1
        print(
            f"| `{r['run']}` | `{r['commit']}` | `{r['mode']}` | `{r['status']}` | {bstr} | "
            f"{agree} ({r['p4_diffs']}) | {r['merged_preserved']} | {r['unresolved_refs']} | "
            f"{r['arch_tp']}->{r['proj_tp']}/{r['gt_total']} | {r['arch_fp']}->{r['proj_fp']} | "
            f"{r['arch_vf1']}->{r['proj_vf1']} | `{r['zvs']}` | **{gstr}** |"
        )

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps({"elapsed_s": elapsed, "runs": results}, indent=2), encoding="utf-8")

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
