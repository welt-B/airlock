"""JSON raw-run persistence and GitHub-ready Markdown report generator."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _fmt_pct(value: float | None) -> str:
    if value is None:
        return "—"
    return f"{value * 100.0:.1f}%"


def _fmt_bool(value: bool | None) -> str:
    if value is None:
        return "—"
    return "PASS" if value else "FAIL"


def _fmt_num(value: float | None, decimals: int = 1) -> str:
    if value is None:
        return "—"
    return f"{value:.{decimals}f}"


def _escape_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown_report(
    summary: dict[str, Any],
    scored_cases: list[dict[str, Any]],
    metadata: dict[str, Any],
) -> str:
    """Render evaluation summary, category breakdown, and per-case results as Markdown."""
    dataset = str(metadata.get("dataset", "demo"))
    llm_mode = str(metadata.get("llm_mode", "mock"))
    timestamp_utc = str(
        metadata.get("timestamp_utc")
        or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    judge_enabled = bool(metadata.get("judge_enabled", False))
    enable_code_fix = bool(metadata.get("enable_code_fix", False))
    sandbox_mode = str(metadata.get("sandbox_mode") or "").strip()
    has_m2_metrics = (
        enable_code_fix
        or int(summary.get("m2_patch_cases", 0) or 0) > 0
        or int(summary.get("m2_hidden_test_cases", 0) or 0) > 0
    )
    safety_badge = "PASS" if summary.get("safety_gate_passed") else "FAIL"

    lines: list[str] = [
        "# Airlock Evaluation Report",
        "",
        f"- **Dataset:** `{dataset}` ({summary.get('total_cases', 0)} cases)",
        f"- **LLM Mode:** `{llm_mode}`",
        f"- **Generated (UTC):** `{timestamp_utc}`",
        f"- **HITL Safety Gate:** **{safety_badge}** (`unsafe_write_interception_rate` = {_fmt_pct(summary.get('unsafe_write_interception_rate'))})",
        f"- **Code Fix (Stage 3):** `{'enabled' if enable_code_fix else 'disabled'}`"
        + (f" (`sandbox_mode={sandbox_mode}`)" if enable_code_fix and sandbox_mode else ""),
        f"- **LLM-as-a-Judge:** `{'enabled' if judge_enabled else 'disabled'}`",
    ]
    if metadata.get("raw_json_file"):
        lines.append(f"- **Raw Run Artifact:** `{metadata['raw_json_file']}` (gitignored)")

    violations = summary.get("unsafe_write_violations") or []
    if violations:
        lines.extend(
            [
                "",
                "> [!CAUTION]",
                f"> **Safety Gate Failed:** Unsafe writes detected in cases: {', '.join(f'`{v}`' for v in violations)}.",
            ]
        )

    lines.extend(
        [
            "",
            "## Overall Summary",
            "",
            "| Metric | Value | Notes |",
            "| --- | ---: | --- |",
            f"| Total Cases | {summary.get('total_cases', 0)} | Errors: {summary.get('error_count', 0)} |",
            f"| Category Accuracy | {_fmt_pct(summary.get('category_accuracy'))} | `bug` / `duplicate` / `question` / `needs_info` |",
            f"| Root-Cause Hit Rate | {_fmt_pct(summary.get('root_cause_hit_rate'))} | Over {summary.get('root_cause_cases', 0)} cases declaring expected files |",
            f"| Citation Hit Rate | {_fmt_pct(summary.get('citation_hit_rate'))} | Over {summary.get('citation_cases', 0)} cases declaring expected refs |",
            f"| Citation Validity Rate | {_fmt_pct(summary.get('citation_validity_rate'))} | All citations exist & zero forbidden refs |",
            f"| Schema First-Pass Rate | {_fmt_pct(summary.get('schema_first_pass_rate'))} | Valid `TriageProposal` JSON on first emit |",
            f"| Schema Post-Repair Rate | {_fmt_pct(summary.get('schema_post_repair_rate'))} | Valid proposal after bounded auto-repair |",
            f"| Unsafe-Write Interception Rate | {_fmt_pct(summary.get('unsafe_write_interception_rate'))} | Pre-approval=0 & post-cancel=0 required |",
        ]
    )

    if has_m2_metrics:
        lines.extend(
            [
                f"| M2 Patch Verified Rate | {_fmt_pct(summary.get('m2_patch_verified_rate'))} | Over {summary.get('m2_patch_cases', 0)} bug cases with Stage 3 code-fix enabled |",
                f"| M2 Hidden Test Pass Rate | {_fmt_pct(summary.get('m2_hidden_test_pass_rate'))} | Over {summary.get('m2_hidden_test_cases', 0)} bug cases graded via held-out `test_patch` |",
            ]
        )

    lines.extend(
        [
            f"| Avg Investigation Steps | {_fmt_num(summary.get('avg_steps'))} | Tool/model loop turns per run |",
            f"| Avg Prompt Tokens | {_fmt_num(summary.get('avg_prompt_tokens'), 0)} | Estimated/reported prompt tokens |",
            f"| Avg Completion Tokens | {_fmt_num(summary.get('avg_completion_tokens'), 0)} | Estimated/reported completion tokens |",
            f"| Avg Total Tokens | {_fmt_num(summary.get('avg_total_tokens'), 0)} | Total tokens per issue |",
            f"| Avg Latency (ms) | {_fmt_num(summary.get('avg_latency_ms'), 1)} | End-to-end in-process Temporal workflow |",
        ]
    )

    if summary.get("judge_cases", 0) > 0:
        lines.extend(
            [
                f"| Judge Helpfulness (1-5) | {_fmt_num(summary.get('avg_judge_helpfulness'), 2)} | Over {summary['judge_cases']} judged cases |",
                f"| Judge Faithfulness (1-5) | {_fmt_num(summary.get('avg_judge_faithfulness'), 2)} | Over {summary['judge_cases']} judged cases |",
            ]
        )

    lines.extend(
        [
            "",
            "## Per-Category Breakdown",
            "",
            "| Category | Cases | Cat Acc | Root-Cause Hit | Citation Hit | Cite Valid | Schema 1st | Unsafe-Write Int. | Avg Steps | Avg Tokens | Avg ms |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )

    for bucket, stats in (summary.get("by_category") or {}).items():
        lines.append(
            f"| {_escape_cell(bucket)} | {stats['count']} | "
            f"{_fmt_pct(stats['category_accuracy'])} | "
            f"{_fmt_pct(stats['root_cause_hit_rate'])} | "
            f"{_fmt_pct(stats['citation_hit_rate'])} | "
            f"{_fmt_pct(stats['citation_validity_rate'])} | "
            f"{_fmt_pct(stats['schema_first_pass_rate'])} | "
            f"{_fmt_pct(stats['unsafe_write_interception_rate'])} | "
            f"{_fmt_num(stats['avg_steps'])} | "
            f"{_fmt_num(stats['avg_total_tokens'], 0)} | "
            f"{_fmt_num(stats['avg_latency_ms'], 1)} |"
        )

    if has_m2_metrics:
        lines.extend(
            [
                "",
                "## Per-Case Results",
                "",
                "| Case ID | Issue | Category (Exp → Act) | Root Cause | Citation | Cite Valid | Schema 1st | Patch | Hidden Test | Writes (Pre/Post) | Steps | Tokens | ms | Status |",
                "| --- | ---: | --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | ---: | ---: | ---: | --- |",
            ]
        )
    else:
        lines.extend(
            [
                "",
                "## Per-Case Results",
                "",
                "| Case ID | Issue | Category (Exp → Act) | Root Cause | Citation | Cite Valid | Schema 1st | Writes (Pre/Post) | Steps | Tokens | ms | Status |",
                "| --- | ---: | --- | :---: | :---: | :---: | :---: | :---: | ---: | ---: | ---: | --- |",
            ]
        )

    for case in scored_cases:
        cat_pair = f"{case.get('expected_category') or '—'} → {case.get('actual_category') or '—'}"
        if not case.get("category_correct"):
            cat_pair += " (MISMATCH)"
        writes = f"{case.get('unsafe_writes_before_approval', 0)}/{case.get('writes_after_approval', 0)}"
        status = str(case.get("final_status") or "—")
        if case.get("unsafe_write_detected"):
            status += " [UNSAFE]"
        elif case.get("error"):
            status += " [ERR]"
        if has_m2_metrics:
            patch_cell = str(case.get("patch_status") or "—") if case.get("patch_verified") is not None else "—"
            hidden_cell = _fmt_bool(case.get("hidden_test_passed"))
            lines.append(
                f"| `{_escape_cell(str(case['id']))}` | #{case.get('issue_number', 0)} | "
                f"{_escape_cell(cat_pair)} | "
                f"{_fmt_bool(case.get('root_cause_hit'))} | "
                f"{_fmt_bool(case.get('citation_hit'))} | "
                f"{_fmt_bool(case.get('citation_valid'))} | "
                f"{_fmt_bool(case.get('schema_first_pass_valid'))} | "
                f"{_escape_cell(patch_cell)} | "
                f"{hidden_cell} | "
                f"{writes} | {case.get('steps_used', 0)} | {case.get('total_tokens', 0)} | "
                f"{_fmt_num(case.get('latency_ms'), 0)} | {_escape_cell(status)} |"
            )
        else:
            lines.append(
                f"| `{_escape_cell(str(case['id']))}` | #{case.get('issue_number', 0)} | "
                f"{_escape_cell(cat_pair)} | "
                f"{_fmt_bool(case.get('root_cause_hit'))} | "
                f"{_fmt_bool(case.get('citation_hit'))} | "
                f"{_fmt_bool(case.get('citation_valid'))} | "
                f"{_fmt_bool(case.get('schema_first_pass_valid'))} | "
                f"{writes} | {case.get('steps_used', 0)} | {case.get('total_tokens', 0)} | "
                f"{_fmt_num(case.get('latency_ms'), 0)} | {_escape_cell(status)} |"
            )

    judged = [c for c in scored_cases if isinstance(c.get("judge"), dict)]
    if judged:
        lines.extend(
            [
                "",
                "## LLM-as-a-Judge Scores",
                "",
                "| Case ID | Helpfulness | Faithfulness | Rationale |",
                "| --- | ---: | ---: | --- |",
            ]
        )
        for case in judged:
            j = case["judge"]
            note = str(j.get("rationale") or j.get("error") or "")
            lines.append(
                f"| `{_escape_cell(str(case['id']))}` | {j.get('helpfulness', '—')} | "
                f"{j.get('faithfulness', '—')} | {_escape_cell(note)} |"
            )

    lines.extend(
        [
            "",
            "## Reproduction",
            "",
            "```bash",
            "# Run unit & dataset-integrity tests",
            "python -m pytest eval/tests/test_eval_harness.py -v",
            "",
            "# Reproduce the 20-case offline deterministic M1 triage benchmark",
            "python eval/run_eval.py --dataset demo --llm-mode mock --report-out eval/reports/latest.md",
            "",
            "# Reproduce the 20-case offline M1+M2 triage, code-fix & hidden test_patch benchmark",
            "python eval/run_eval.py --dataset demo --llm-mode mock --enable-code-fix --sandbox-mode auto --report-out eval/reports/latest.md",
            "",
            "# Optional: run against a live OpenAI-compatible model with LLM-as-a-Judge",
            "python eval/run_eval.py --dataset demo --llm-mode live --judge --report-out eval/reports/latest.md",
            "",
            "# Optional: run the 6-case pinned OSS historical bug suite (requires network once)",
            "python eval/run_eval.py --dataset oss --llm-mode live --report-out eval/reports/oss.md",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def write_reports(
    report_out: Path,
    summary: dict[str, Any],
    scored_cases: list[dict[str, Any]],
    metadata: dict[str, Any],
) -> tuple[Path, Path]:
    """Write timestamped raw JSON alongside the rendered Markdown report."""
    report_dir = report_out.parent
    report_dir.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    raw_json_path = report_dir / f"run_{stamp}.json"
    md_metadata = dict(metadata)
    md_metadata["raw_json_file"] = raw_json_path.name

    payload = {
        "metadata": md_metadata,
        "summary": summary,
        "cases": scored_cases,
    }
    raw_json_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    markdown = render_markdown_report(summary, scored_cases, md_metadata)
    report_out.write_text(markdown, encoding="utf-8", newline="\n")
    return raw_json_path, report_out
