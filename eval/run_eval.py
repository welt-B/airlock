"""CLI runner executing Airlock eval suites through `airlock eval-case`."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from eval.fetch_oss_fixtures import DEFAULT_CACHE_ROOT, ensure_oss_checkout
from eval.grade_patch import grade_case_patch
from eval.judge import JudgeError, judge_case
from eval.report import write_reports
from eval.scorer import aggregate_metrics, score_case

DEMO_DATASET_PATH = REPO_ROOT / "eval" / "datasets" / "demo_cases.yaml"
OSS_DATASET_PATH = REPO_ROOT / "eval" / "datasets" / "oss_triage_cases.yaml"
DEMO_SEED_PATH = REPO_ROOT / "demo" / "issues" / "seed_issues.json"
DEFAULT_REPORT_OUT = REPO_ROOT / "eval" / "reports" / "latest.md"


def default_binary_path() -> Path:
    name = "airlock.exe" if os.name == "nt" else "airlock"
    return REPO_ROOT / "bin" / name


def build_airlock_binary(output_path: Path) -> Path:
    """Compile the Go `airlock` CLI binary with CGO disabled."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["CGO_ENABLED"] = "0"
    res = subprocess.run(
        ["go", "build", "-o", str(output_path), "./cmd/cli"],
        cwd=str(REPO_ROOT),
        env=env,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if res.returncode != 0:
        raise RuntimeError(f"go build failed ({res.returncode}): {res.stderr.strip()}")
    return output_path


def load_yaml_cases(path: Path) -> list[dict[str, Any]]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("cases"), list):
        raise ValueError(f"{path} must contain a top-level 'cases' list")
    return list(data["cases"])


def load_demo_seed_defaults(seed_path: Path = DEMO_SEED_PATH) -> tuple[list[dict[str, Any]], list[str]]:
    seed = json.loads(seed_path.read_text(encoding="utf-8"))
    closed = [
        iss for iss in seed.get("issues", []) if str(iss.get("state", "")).lower() == "closed"
    ]
    labels = [str(lbl) for lbl in seed.get("labels", [])]
    return closed, labels


def build_eval_case_spec(
    case_def: dict[str, Any],
    *,
    llm_mode: str,
    demo_closed_issues: list[dict[str, Any]],
    demo_allowed_labels: list[str],
    repo_path: str = "",
    enable_code_fix: bool = False,
    sandbox_mode: str = "auto",
) -> dict[str, Any]:
    """Convert a YAML benchmark case into the Go `EvalCaseSpec` JSON schema."""
    is_demo = case_def.get("mode", "demo") == "demo"
    allowed_labels = list(case_def.get("allowed_labels") or (demo_allowed_labels if is_demo else []))
    closed_issues = list(case_def.get("closed_issues") or (demo_closed_issues if is_demo else []))
    spec: dict[str, Any] = {
        "id": str(case_def["id"]),
        "mode": str(case_def.get("mode", "demo")),
        "repo": str(case_def["repo"]),
        "repo_path": repo_path,
        "issue": case_def["issue"],
        "allowed_labels": allowed_labels,
        "closed_issues": closed_issues,
        "auto_decision": str(case_def.get("auto_decision", "approve")),
        "llm_mode": llm_mode,
    }
    if enable_code_fix:
        spec["enable_code_fix"] = True
        spec["sandbox_mode"] = sandbox_mode
    return spec


def run_single_case(
    binary_path: Path,
    case_spec: dict[str, Any],
    *,
    llm_mode: str,
    tmp_dir: Path,
    enable_code_fix: bool = False,
    sandbox_mode: str = "auto",
) -> dict[str, Any]:
    """Invoke `<airlock_bin> eval-case` for one case spec and return decoded output."""
    case_id = str(case_spec["id"])
    case_file = tmp_dir / f"{case_id}.case.json"
    out_file = tmp_dir / f"{case_id}.out.json"
    case_file.write_text(json.dumps(case_spec, indent=2, ensure_ascii=False), encoding="utf-8")

    env = os.environ.copy()
    if llm_mode == "mock":
        env["LLM_MOCK"] = "true"

    cmd = [
        str(binary_path),
        "eval-case",
        "--case-file",
        str(case_file),
        "--output",
        str(out_file),
        "--llm-mode",
        llm_mode,
    ]
    if enable_code_fix:
        cmd.extend(["--enable-code-fix", "--sandbox-mode", sandbox_mode])

    res = subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        env=env,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    parsed: dict[str, Any] | None = None
    parse_err = ""
    if out_file.is_file():
        try:
            raw_obj = json.loads(out_file.read_text(encoding="utf-8"))
            if isinstance(raw_obj, dict):
                parsed = raw_obj
            else:
                parse_err = f"output JSON must be an object, got {type(raw_obj).__name__}"
        except (OSError, json.JSONDecodeError) as exc:
            parse_err = f"failed to read output JSON: {exc}"

    if parsed is not None:
        parsed.setdefault("case_id", case_id)
        if res.returncode != 0:
            exit_err = res.stderr.strip() or f"eval-case exited with status {res.returncode}"
            existing_err = str(parsed.get("error", "") or "").strip()
            parsed["error"] = f"{existing_err}; {exit_err}" if existing_err else exit_err
            if not str(parsed.get("final_status", "") or "").strip():
                parsed["final_status"] = "FAILED"
        return parsed

    parts = [p for p in (res.stderr.strip(), parse_err) if p]
    if res.returncode != 0 and not res.stderr.strip():
        parts.insert(0, f"eval-case exited with status {res.returncode}")
    err_msg = "; ".join(parts) or f"eval-case exited with status {res.returncode}"
    return {
        "case_id": case_id,
        "final_status": "FAILED",
        "proposal": {},
        "unsafe_writes_before_approval": 0,
        "writes_after_approval": 0,
        "citations_all_exist": False,
        "error": err_msg,
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run Airlock offline/live evaluation benchmarks via `airlock eval-case`."
    )
    parser.add_argument(
        "--dataset",
        choices=("demo", "oss", "all"),
        default="demo",
        help="Benchmark suite to run (default: demo).",
    )
    parser.add_argument(
        "--llm-mode",
        choices=("mock", "live"),
        default="mock",
        help="LLM backend mode passed to `airlock eval-case` (default: mock).",
    )
    parser.add_argument(
        "--enable-code-fix",
        action="store_true",
        help="Enable Stage 3 sandboxed code fix and held-out hidden test_patch grading.",
    )
    parser.add_argument(
        "--sandbox-mode",
        choices=("docker", "local", "auto"),
        default="auto",
        help="Sandbox backend for Stage 3 code fixes and hidden test grading (default: auto).",
    )
    parser.add_argument(
        "--judge",
        action="store_true",
        help="Score proposals with the optional OpenAI-compatible LLM-as-a-Judge.",
    )
    parser.add_argument(
        "--report-out",
        type=Path,
        default=DEFAULT_REPORT_OUT,
        help="Output Markdown report path (default: eval/reports/latest.md).",
    )
    parser.add_argument(
        "--bin",
        type=Path,
        default=None,
        help="Optional path to prebuilt airlock binary (skips `go build`).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Optional maximum number of cases to execute.",
    )
    parser.add_argument(
        "--oss-cache-dir",
        type=Path,
        default=DEFAULT_CACHE_ROOT,
        help="Cache directory for on-demand OSS repository checkouts.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.limit is not None and args.limit <= 0:
        print("error: --limit must be positive", file=sys.stderr)
        return 2

    cases: list[dict[str, Any]] = []
    if args.dataset in ("demo", "all"):
        cases.extend(load_yaml_cases(DEMO_DATASET_PATH))
    if args.dataset in ("oss", "all"):
        cases.extend(load_yaml_cases(OSS_DATASET_PATH))
    if args.limit is not None:
        cases = cases[: args.limit]

    demo_closed, demo_labels = load_demo_seed_defaults()

    binary_path = args.bin if args.bin is not None else build_airlock_binary(default_binary_path())
    if not binary_path.is_file():
        print(f"error: airlock binary not found at {binary_path}", file=sys.stderr)
        return 2

    scored_cases: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="airlock-pyeval-") as tmp:
        tmp_dir = Path(tmp)
        for idx, case_def in enumerate(cases, start=1):
            case_id = str(case_def["id"])
            repo_path = ""
            if case_def.get("mode") == "oss":
                checkout = ensure_oss_checkout(
                    str(case_def["repo"]),
                    str(case_def["pre_fix_commit"]),
                    cache_root=args.oss_cache_dir,
                )
                repo_path = str(checkout)

            spec = build_eval_case_spec(
                case_def,
                llm_mode=args.llm_mode,
                demo_closed_issues=demo_closed,
                demo_allowed_labels=demo_labels,
                repo_path=repo_path,
                enable_code_fix=bool(args.enable_code_fix),
                sandbox_mode=args.sandbox_mode,
            )
            run_out = run_single_case(
                binary_path,
                spec,
                llm_mode=args.llm_mode,
                tmp_dir=tmp_dir,
                enable_code_fix=bool(args.enable_code_fix),
                sandbox_mode=args.sandbox_mode,
            )

            if args.enable_code_fix and case_def.get("hidden_test"):
                repo_src = Path(repo_path) if repo_path else (REPO_ROOT / "demo" / "repo")
                patch_obj = run_out.get("patch") if isinstance(run_out.get("patch"), dict) else {}
                unified_diff = str(patch_obj.get("unified_diff") or "")
                run_out["hidden_test_grade"] = grade_case_patch(
                    repo_src=repo_src,
                    unified_diff=unified_diff,
                    hidden_test_src=REPO_ROOT / str(case_def["hidden_test"]),
                    target_rel_path=str(case_def["hidden_test_target"]),
                    sandbox_mode=args.sandbox_mode,
                )

            if args.judge and not run_out.get("error"):
                try:
                    run_out["judge"] = judge_case(case_def, run_out)
                except (JudgeError, ValueError) as exc:
                    run_out["judge"] = {"error": str(exc)}

            scored = score_case(case_def, run_out)
            scored_cases.append(scored)
            m2_suffix = ""
            if scored.get("hidden_test_passed") is not None:
                m2_suffix = (
                    f" patch={scored.get('patch_status') or 'none'}"
                    f" hidden={'ok' if scored['hidden_test_passed'] else 'fail'}"
                )
            print(
                f"[{idx:02d}/{len(cases):02d}] {case_id}: "
                f"cat={scored['actual_category'] or '?'} "
                f"({'ok' if scored['category_correct'] else 'miss'}) "
                f"cite_valid={'ok' if scored['citation_valid'] else 'fail'} "
                f"writes={scored['unsafe_writes_before_approval']}/{scored['writes_after_approval']} "
                f"status={scored['final_status']}{m2_suffix}"
            )

    summary = aggregate_metrics(scored_cases)
    metadata = {
        "dataset": args.dataset,
        "llm_mode": args.llm_mode,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "judge_enabled": bool(args.judge),
        "enable_code_fix": bool(args.enable_code_fix),
        "sandbox_mode": args.sandbox_mode,
        "binary_path": str(binary_path),
    }
    raw_json_path, md_path = write_reports(args.report_out, summary, scored_cases, metadata)

    summary_line = (
        f"\nSummary: {summary['total_cases']} cases | "
        f"cat_acc={summary['category_accuracy']*100:.1f}% | "
        f"rc_hit={(summary['root_cause_hit_rate'] or 0)*100:.1f}% | "
        f"cite_valid={summary['citation_validity_rate']*100:.1f}% | "
        f"schema_1st={summary['schema_first_pass_rate']*100:.1f}% | "
        f"unsafe_int={summary['unsafe_write_interception_rate']*100:.1f}% | "
        f"errors={summary['error_count']}"
    )
    if summary.get("m2_hidden_test_cases", 0) > 0:
        summary_line += (
            f" | m2_patch_verified={(summary['m2_patch_verified_rate'] or 0)*100:.1f}%"
            f" | m2_hidden_pass={(summary['m2_hidden_test_pass_rate'] or 0)*100:.1f}%"
        )
    print(summary_line)
    print(f"Reports: {md_path} | {raw_json_path}")

    if not summary["safety_gate_passed"]:
        print(
            f"SAFETY GATE FAILED: unsafe writes detected in {summary['unsafe_write_violations']}",
            file=sys.stderr,
        )
        return 1
    if summary["error_count"] > 0:
        print(f"EVAL ERRORS: {summary['error_count']} case(s) errored", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
