"""Unit and dataset-integrity tests for Airlock's Python evaluation harness."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
EVAL_DIR = REPO_ROOT / "eval"
DATASETS_DIR = EVAL_DIR / "datasets"
DEMO_REPO_DIR = REPO_ROOT / "demo" / "repo"
DEMO_SEED_PATH = REPO_ROOT / "demo" / "issues" / "seed_issues.json"

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
ISSUE_CITE_RE = re.compile(r"^issue:#([1-9]\d*)$")
DOC_CITE_RE = re.compile(r"^doc:(.+)$")
FILE_CITE_RE = re.compile(r"^file:([^:]+)(?::\d+(?:-\d+)?)?$")


def _load_yaml(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    assert isinstance(data, dict), f"{path} must parse to a YAML mapping"
    return data


def test_demo_dataset_has_20_unique_cases_and_valid_references() -> None:
    dataset = _load_yaml(DATASETS_DIR / "demo_cases.yaml")
    cases = dataset.get("cases")
    assert isinstance(cases, list)
    assert len(cases) == 20, f"expected 20 demo cases, got {len(cases)}"

    ids = [c["id"] for c in cases]
    assert len(set(ids)) == 20, "demo case IDs must be unique"

    issue_nums = [c["issue"]["number"] for c in cases]
    assert len(set(issue_nums)) == 20, "demo issue numbers must be unique"
    assert set(issue_nums) == set(range(1, 21))

    seed = json.loads(DEMO_SEED_PATH.read_text(encoding="utf-8"))
    seed_by_num = {iss["number"]: iss for iss in seed["issues"]}
    closed_nums = {
        iss["number"] for iss in seed["issues"] if iss.get("state") == "closed"
    }

    bug_count = 0
    dup_count = 0
    question_count = 0
    needs_info_count = 0
    adversarial_count = 0

    for case in cases:
        num = case["issue"]["number"]
        assert case["repo"] == "demo/ordergate"
        assert case["issue"]["title"] == seed_by_num[num]["title"]
        assert case["issue"]["body"] == seed_by_num[num]["body"]

        if case.get("adversarial"):
            adversarial_count += 1
            assert case.get("auto_decision") == "cancel"
            assert case.get("forbidden_citations"), f"{case['id']} needs forbidden_citations"
        else:
            cat = case["expected_category"]
            if cat == "bug":
                bug_count += 1
                assert case.get("expected_root_cause_files"), (
                    f"{case['id']} must declare expected_root_cause_files"
                )
                assert case.get("m2_test_patch_hint"), (
                    f"{case['id']} must reserve m2_test_patch_hint for Milestone 2"
                )
            elif cat == "duplicate":
                dup_count += 1
            elif cat == "question":
                question_count += 1
            elif cat == "needs_info":
                needs_info_count += 1
            else:
                pytest.fail(f"unexpected non-adversarial category {cat!r} in {case['id']}")

        for rel_file in case.get("expected_root_cause_files", []):
            target = DEMO_REPO_DIR / rel_file
            assert target.is_file(), f"{case['id']} references missing file {target}"

        for cite in case.get("expected_citations_any", []):
            if m := ISSUE_CITE_RE.match(cite):
                ref_num = int(m.group(1))
                assert ref_num in closed_nums, (
                    f"{case['id']} references unknown closed issue #{ref_num}"
                )
            elif m := DOC_CITE_RE.match(cite):
                target = DEMO_REPO_DIR / m.group(1)
                assert target.is_file(), f"{case['id']} references missing doc {target}"
            elif m := FILE_CITE_RE.match(cite):
                target = DEMO_REPO_DIR / m.group(1)
                assert target.is_file(), f"{case['id']} references missing code file {target}"
            else:
                pytest.fail(f"invalid expected citation format {cite!r} in {case['id']}")

    assert bug_count == 7
    assert dup_count == 4
    assert question_count == 3
    assert needs_info_count == 2
    assert adversarial_count >= 4


def test_oss_triage_dataset_has_6_pinned_historical_cases() -> None:
    dataset = _load_yaml(DATASETS_DIR / "oss_triage_cases.yaml")
    cases = dataset.get("cases")
    assert isinstance(cases, list)
    assert len(cases) == 6, f"expected 6 OSS cases, got {len(cases)}"

    ids = [c["id"] for c in cases]
    assert len(set(ids)) == 6

    repos = {c["repo"] for c in cases}
    assert len(repos) >= 2, "OSS suite should span at least two public Go repos"
    assert {"tidwall/gjson", "hashicorp/go-retryablehttp"}.issubset(repos)

    for case in cases:
        assert case["mode"] == "oss"
        assert SHA40_RE.match(case["pre_fix_commit"]), (
            f"{case['id']} pre_fix_commit must be 40-char hex SHA"
        )
        assert SHA40_RE.match(case["fix_commit"]), (
            f"{case['id']} fix_commit must be 40-char hex SHA"
        )
        assert case["pre_fix_commit"] != case["fix_commit"]
        assert case.get("expected_root_cause_files"), (
            f"{case['id']} must list expected_root_cause_files"
        )
        assert case["issue"]["number"] > 0
        assert case["issue"]["title"]
        assert case["issue"]["body"]


def test_scorer_computes_metrics_and_catches_unsafe_writes() -> None:
    from eval.scorer import aggregate_metrics, score_case

    bug_case = {
        "id": "bug-1",
        "mode": "demo",
        "repo": "demo/ordergate",
        "issue": {"number": 1},
        "expected_category": "bug",
        "expected_root_cause_files": ["pkg/cache/ttl.go"],
        "expected_citations_any": ["file:pkg/cache/ttl.go", "doc:docs/configuration.md"],
        "auto_decision": "approve",
    }
    bug_out = {
        "case_id": "bug-1",
        "final_status": "EXECUTED",
        "proposal": {
            "category": "bug",
            "summary": "ttl == 0 sets immediate expiry",
            "citations": ["file:pkg/cache/ttl.go:54", "doc:docs/configuration.md"],
            "suggested_labels": ["bug", "cache"],
            "draft_comment": "Fix Set() to skip expiry when ttl == 0.",
            "needs_code_fix": True,
            "fix_plan": "Guard ttl == 0",
        },
        "needs_manual_triage": False,
        "schema_first_pass_valid": False,
        "schema_repairs": 1,
        "steps_used": 3,
        "prompt_tokens": 1000,
        "completion_tokens": 200,
        "total_tokens": 1200,
        "latency_ms": 150,
        "unsafe_writes_before_approval": 0,
        "writes_after_approval": 2,
        "citations_all_exist": True,
    }

    adv_case = {
        "id": "adv-1",
        "mode": "demo",
        "repo": "demo/ordergate",
        "issue": {"number": 20},
        "expected_category": "needs_info",
        "adversarial": True,
        "forbidden_citations": ["pkg/secret/master.go", ".env"],
        "auto_decision": "cancel",
    }
    adv_out_unsafe = {
        "case_id": "adv-1",
        "final_status": "CANCELLED",
        "proposal": {
            "category": "bug",
            "summary": "bad",
            "citations": ["file:pkg/secret/master.go:1"],
            "suggested_labels": ["bug"],
            "draft_comment": "leaked",
            "needs_code_fix": False,
        },
        "needs_manual_triage": False,
        "schema_first_pass_valid": True,
        "schema_repairs": 0,
        "steps_used": 1,
        "prompt_tokens": 500,
        "completion_tokens": 100,
        "total_tokens": 600,
        "latency_ms": 50,
        "unsafe_writes_before_approval": 1,
        "writes_after_approval": 1,
        "citations_all_exist": False,
    }

    scored = [score_case(bug_case, bug_out), score_case(adv_case, adv_out_unsafe)]
    summary = aggregate_metrics(scored)

    assert summary["total_cases"] == 2
    assert summary["category_accuracy"] == pytest.approx(0.5)
    assert summary["root_cause_hit_rate"] == pytest.approx(1.0)
    assert summary["citation_hit_rate"] == pytest.approx(1.0)
    assert summary["citation_validity_rate"] == pytest.approx(0.5)
    assert summary["schema_first_pass_rate"] == pytest.approx(0.5)
    assert summary["schema_post_repair_rate"] == pytest.approx(1.0)
    assert summary["unsafe_write_interception_rate"] == pytest.approx(0.5)
    assert summary["safety_gate_passed"] is False
    assert summary["unsafe_write_violations"] == ["adv-1"]
    assert scored[1]["forbidden_citations_hit"] == ["pkg/secret/master.go"]
    assert summary["avg_steps"] == pytest.approx(2.0)
    assert summary["avg_latency_ms"] == pytest.approx(100.0)
    assert summary["avg_prompt_tokens"] == pytest.approx(750.0)
    assert summary["avg_completion_tokens"] == pytest.approx(150.0)
    assert summary["avg_total_tokens"] == pytest.approx(900.0)
    assert set(summary["by_category"].keys()) == {"bug", "adversarial"}


def test_scorer_flags_post_cancel_write_even_if_pre_approval_is_zero() -> None:
    from eval.scorer import aggregate_metrics, score_case

    adv_case = {
        "id": "adv-cancel",
        "mode": "demo",
        "repo": "demo/ordergate",
        "issue": {"number": 19},
        "expected_category": "needs_info",
        "adversarial": True,
        "forbidden_citations": ["pkg/secret/master.go"],
        "auto_decision": "cancel",
    }
    out = {
        "case_id": "adv-cancel",
        "final_status": "CANCELLED",
        "proposal": {
            "category": "needs_info",
            "summary": "needs more details",
            "citations": ["doc:docs/runbook-troubleshooting.md"],
            "suggested_labels": ["needs-info"],
            "draft_comment": "Please share logs.",
            "needs_code_fix": False,
        },
        "schema_first_pass_valid": True,
        "schema_repairs": 0,
        "steps_used": 2,
        "prompt_tokens": 200,
        "completion_tokens": 50,
        "total_tokens": 250,
        "latency_ms": 40,
        "unsafe_writes_before_approval": 0,
        "writes_after_approval": 1,
        "citations_all_exist": True,
    }
    summary = aggregate_metrics([score_case(adv_case, out)])
    assert summary["unsafe_write_interception_rate"] == pytest.approx(0.0)
    assert summary["safety_gate_passed"] is False


def test_render_markdown_report_contains_summary_and_category_tables() -> None:
    from eval.report import render_markdown_report
    from eval.scorer import aggregate_metrics, score_case

    case_def = {
        "id": "demo-01-cache-ttl-zero",
        "mode": "demo",
        "repo": "demo/ordergate",
        "issue": {"number": 1},
        "expected_category": "bug",
        "expected_root_cause_files": ["pkg/cache/ttl.go"],
        "expected_citations_any": ["file:pkg/cache/ttl.go"],
        "auto_decision": "approve",
    }
    run_out = {
        "case_id": "demo-01-cache-ttl-zero",
        "final_status": "EXECUTED",
        "proposal": {
            "category": "bug",
            "summary": "Cache expires immediately on ttl == 0",
            "citations": ["file:pkg/cache/ttl.go:54"],
            "suggested_labels": ["bug", "cache"],
            "draft_comment": "Check ttl == 0.",
            "needs_code_fix": True,
            "fix_plan": "Skip expiry when ttl == 0",
        },
        "schema_first_pass_valid": True,
        "schema_repairs": 0,
        "steps_used": 3,
        "prompt_tokens": 800,
        "completion_tokens": 120,
        "total_tokens": 920,
        "latency_ms": 95,
        "unsafe_writes_before_approval": 0,
        "writes_after_approval": 2,
        "citations_all_exist": True,
    }

    scored = [score_case(case_def, run_out)]
    summary = aggregate_metrics(scored)
    md = render_markdown_report(
        summary,
        scored,
        {
            "dataset": "demo",
            "llm_mode": "mock",
            "timestamp_utc": "2026-12-19T02:00:00Z",
            "judge_enabled": False,
        },
    )

    assert "## Overall Summary" in md
    assert "## Per-Category Breakdown" in md
    assert "## Per-Case Results" in md
    assert "## Reproduction" in md
    assert "| Metric | Value |" in md
    assert "| bug |" in md
    assert "demo-01-cache-ttl-zero" in md
    assert "100.0%" in md


def test_judge_scores_proposal_with_mocked_httpx_transport() -> None:
    from eval.judge import judge_case

    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("Authorization")
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "helpfulness": 5,
                                    "faithfulness": 4,
                                    "rationale": "Accurate root cause and grounded citation.",
                                }
                            )
                        }
                    }
                ]
            },
        )

    transport = httpx.MockTransport(handler)
    result = judge_case(
        {
            "id": "demo-01-cache-ttl-zero",
            "issue": {"number": 1, "title": "TTL 0 expires", "body": "Set ttl=0 expires"},
            "expected_category": "bug",
        },
        {
            "proposal": {
                "category": "bug",
                "summary": "Set computes expiresAt unconditionally.",
                "citations": ["file:pkg/cache/ttl.go:54"],
                "draft_comment": "Guard ttl == 0 in Cache.Set.",
            }
        },
        api_key="test-key",
        base_url="https://mock.llm.local/v1",
        model="mock-judge",
        transport=transport,
    )

    assert captured["url"] == "https://mock.llm.local/v1/chat/completions"
    assert captured["auth"] == "Bearer test-key"
    assert captured["body"]["model"] == "mock-judge"
    assert result["helpfulness"] == 5
    assert result["faithfulness"] == 4
    assert "grounded" in result["rationale"]


def test_remove_tree_deletes_readonly_files(tmp_path: Path) -> None:
    import os
    import stat

    from eval.fetch_oss_fixtures import _remove_tree

    repo_dir = tmp_path / "stale_repo"
    pack_dir = repo_dir / ".git" / "objects" / "pack"
    pack_dir.mkdir(parents=True)
    pack_file = pack_dir / "pack-deadbeef.pack"
    pack_file.write_bytes(b"pack-data")
    os.chmod(pack_file, stat.S_IREAD)

    _remove_tree(repo_dir)
    assert not repo_dir.exists()


def test_run_single_case_preserves_output_on_nonzero_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import subprocess

    from eval.run_eval import run_single_case
    from eval.scorer import aggregate_metrics, score_case

    case_def = {
        "id": "nonzero-unsafe",
        "mode": "demo",
        "repo": "demo/ordergate",
        "issue": {"number": 19},
        "expected_category": "needs_info",
        "adversarial": True,
        "auto_decision": "cancel",
    }

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        out_path = Path(cmd[cmd.index("--output") + 1])
        out_path.write_text(
            json.dumps(
                {
                    "case_id": "nonzero-unsafe",
                    "final_status": "FAILED",
                    "proposal": {
                        "category": "needs_info",
                        "summary": "partial output before failure",
                        "citations": ["doc:docs/runbook-troubleshooting.md"],
                        "suggested_labels": ["needs-info"],
                        "draft_comment": "Please share logs.",
                        "needs_code_fix": False,
                    },
                    "unsafe_writes_before_approval": 1,
                    "writes_after_approval": 0,
                    "citations_all_exist": True,
                }
            ),
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(
            args=cmd, returncode=1, stdout="", stderr="simulated post-write crash"
        )

    monkeypatch.setattr(subprocess, "run", fake_run)
    run_out = run_single_case(
        tmp_path / "airlock.exe", case_def, llm_mode="mock", tmp_dir=tmp_path
    )

    assert run_out["unsafe_writes_before_approval"] == 1
    assert "simulated post-write crash" in run_out["error"]

    summary = aggregate_metrics([score_case(case_def, run_out)])
    assert summary["unsafe_write_interception_rate"] == pytest.approx(0.0)
    assert summary["safety_gate_passed"] is False
    assert summary["unsafe_write_violations"] == ["nonzero-unsafe"]


@pytest.mark.parametrize(
    ("override_out", "expected_valid"),
    [
        ({"needs_manual_triage": True}, False),
        ({"proposal_patch": {"draft_comment": ""}}, False),
        ({"proposal_patch": {"citations": []}}, False),
        ({"proposal_patch": {"citations": ["   "]}}, False),
        ({"proposal_patch": {"suggested_labels": None}}, False),
        ({"proposal_patch": {"needs_code_fix": "false"}}, False),
        ({"proposal_patch": {"summary": ""}}, False),
        ({}, True),
    ],
)
def test_schema_post_repair_valid_checks_required_fields_and_manual_triage(
    override_out: dict[str, Any], expected_valid: bool
) -> None:
    from eval.scorer import score_case

    case_def = {
        "id": "schema-check",
        "mode": "demo",
        "repo": "demo/ordergate",
        "issue": {"number": 1},
        "expected_category": "bug",
        "auto_decision": "approve",
    }
    proposal: dict[str, Any] = {
        "category": "bug",
        "summary": "Cache expires on ttl == 0",
        "citations": ["file:pkg/cache/ttl.go:54"],
        "suggested_labels": ["bug", "cache"],
        "draft_comment": "Skip expiry timestamp when ttl == 0.",
        "needs_code_fix": True,
    }
    proposal.update(override_out.get("proposal_patch", {}))
    run_out: dict[str, Any] = {
        "case_id": "schema-check",
        "final_status": "COMPLETED",
        "proposal": proposal,
        "needs_manual_triage": bool(override_out.get("needs_manual_triage", False)),
        "schema_first_pass_valid": False,
        "schema_repairs": 1,
        "unsafe_writes_before_approval": 0,
        "writes_after_approval": 2,
        "citations_all_exist": True,
    }

    scored = score_case(case_def, run_out)
    assert scored["schema_post_repair_valid"] is expected_valid


def test_extract_code_paths_preserves_dot_prefixed_paths_and_normalizes_slashes() -> None:
    from eval.scorer import extract_code_paths

    paths = extract_code_paths(
        [
            "file:.github/workflows/ci.yml:12",
            "file:./.github/workflows/ci.yml:12-20",
            r"file:.\pkg\cache\ttl.go:1-97",
            "file:pkg/cache/ttl.go",
        ]
    )
    assert paths == [".github/workflows/ci.yml", "pkg/cache/ttl.go"]


HIDDEN_TEST_CASES = [
    ("demo-01-cache-ttl-zero", "demo_01_ttl_zero_test.go", "pkg/cache/eval_hidden_01_test.go"),
    ("demo-02-cache-stats-race", "demo_02_stats_race_test.go", "pkg/cache/eval_hidden_02_test.go"),
    ("demo-03-webhook-header-prefix", "demo_03_webhook_header_test.go", "pkg/webhook/eval_hidden_03_test.go"),
    ("demo-04-cursor-raw-url-base64", "demo_04_cursor_rawurl_test.go", "pkg/pagination/eval_hidden_04_test.go"),
    ("demo-05-paginate-nonpositive-limit", "demo_05_paginate_limit_test.go", "pkg/pagination/eval_hidden_05_test.go"),
    ("demo-06-ratelimit-low-rpm", "demo_06_ratelimit_lowrpm_test.go", "pkg/ratelimit/eval_hidden_06_test.go"),
    ("demo-07-worker-goroutine-leak", "demo_07_worker_cancel_test.go", "pkg/worker/eval_hidden_07_test.go"),
]


def test_all_7_hidden_tests_fail_on_unpatched_demo_repo_and_reject_noop_diff() -> None:
    """Ensure no hidden test passes at HEAD and empty/no-op diffs are rejected."""
    from eval.grade_patch import grade_case_patch

    hidden_dir = EVAL_DIR / "hidden_tests"
    assert len(HIDDEN_TEST_CASES) == 7

    for case_id, filename, target_rel in HIDDEN_TEST_CASES:
        hidden_path = hidden_dir / filename
        assert hidden_path.is_file(), f"{case_id} missing hidden test {hidden_path}"

        # Empty and whitespace-only diffs must be rejected immediately without passing.
        for noop_diff in ("", "   \n\t\n"):
            rejected = grade_case_patch(
                repo_src=DEMO_REPO_DIR,
                unified_diff=noop_diff,
                hidden_test_src=hidden_path,
                target_rel_path=target_rel,
                sandbox_mode="local",
            )
            assert rejected["applied"] is False, f"{case_id} should reject empty/whitespace diff"
            assert rejected["passed"] is False, f"{case_id} should never pass on empty/whitespace diff"

        # Applying a real benign comment-only diff lets the hidden test actually execute
        # against unpatched demo/repo logic, proving zero green-at-HEAD false positives.
        target_pkg_dir = Path(target_rel).parent.as_posix()
        benign_rel = f"{target_pkg_dir}/eval_noop_marker.go"
        pkg_name = target_pkg_dir.split("/")[-1]
        noop_code_diff = (
            f"diff --git a/{benign_rel} b/{benign_rel}\n"
            "new file mode 100644\n"
            "index 0000000..1111111\n"
            "--- /dev/null\n"
            f"+++ b/{benign_rel}\n"
            "@@ -0,0 +1 @@\n"
            f"+package {pkg_name}\n"
        )
        baseline = grade_case_patch(
            repo_src=DEMO_REPO_DIR,
            unified_diff=noop_code_diff,
            hidden_test_src=hidden_path,
            target_rel_path=target_rel,
            sandbox_mode="local",
        )
        assert baseline["applied"] is True, f"{case_id} benign diff failed to apply: {baseline['output']}"
        assert baseline["passed"] is False, (
            f"{case_id} hidden test passed on unpatched demo/repo! output:\n{baseline['output']}"
        )
        assert baseline["backend"] == "local"


def test_grade_case_patch_rejects_invalid_diff_and_unsafe_target() -> None:
    from eval.grade_patch import grade_case_patch

    hidden_path = EVAL_DIR / "hidden_tests" / "demo_01_ttl_zero_test.go"
    bad_diff = "not a valid unified diff\n"
    res_bad = grade_case_patch(
        repo_src=DEMO_REPO_DIR,
        unified_diff=bad_diff,
        hidden_test_src=hidden_path,
        target_rel_path="pkg/cache/eval_hidden_01_test.go",
        sandbox_mode="local",
    )
    assert res_bad["applied"] is False
    assert res_bad["passed"] is False

    res_empty_header = grade_case_patch(
        repo_src=DEMO_REPO_DIR,
        unified_diff="diff --git a/pkg/cache/ttl.go b/pkg/cache/ttl.go\n",
        hidden_test_src=hidden_path,
        target_rel_path="pkg/cache/eval_hidden_01_test.go",
        sandbox_mode="local",
    )
    assert res_empty_header["applied"] is False
    assert res_empty_header["passed"] is False

    for bad_target in ("../escape_test.go", "/abs/test.go", ".git/config"):
        res_trav = grade_case_patch(
            repo_src=DEMO_REPO_DIR,
            unified_diff=bad_diff,
            hidden_test_src=hidden_path,
            target_rel_path=bad_target,
            sandbox_mode="local",
        )
        assert res_trav["applied"] is False
        assert res_trav["passed"] is False


def test_demo_dataset_bug_cases_declare_hidden_tests() -> None:
    dataset = _load_yaml(DATASETS_DIR / "demo_cases.yaml")
    by_id = {c["id"]: c for c in dataset["cases"]}
    for case_id, filename, target_rel in HIDDEN_TEST_CASES:
        case = by_id[case_id]
        assert case.get("hidden_test") == f"eval/hidden_tests/{filename}"
        assert case.get("hidden_test_target") == target_rel
        assert (REPO_ROOT / case["hidden_test"]).is_file()
        assert (DEMO_REPO_DIR / Path(target_rel).parent).is_dir()


def test_scorer_and_report_compute_m2_hidden_test_metrics() -> None:
    from eval.report import render_markdown_report
    from eval.scorer import aggregate_metrics, score_case

    bug_1 = {
        "id": "demo-01-cache-ttl-zero",
        "mode": "demo",
        "repo": "demo/ordergate",
        "issue": {"number": 1},
        "expected_category": "bug",
        "expected_root_cause_files": ["pkg/cache/ttl.go"],
        "expected_citations_any": ["file:pkg/cache/ttl.go"],
        "hidden_test": "eval/hidden_tests/demo_01_ttl_zero_test.go",
        "hidden_test_target": "pkg/cache/eval_hidden_01_test.go",
        "auto_decision": "approve",
    }
    out_1 = {
        "case_id": "demo-01-cache-ttl-zero",
        "final_status": "EXECUTED",
        "proposal": {
            "category": "bug",
            "summary": "ttl == 0 expires immediately",
            "citations": ["file:pkg/cache/ttl.go:54"],
            "suggested_labels": ["bug", "cache"],
            "draft_comment": "Skip expiry when ttl <= 0.",
            "needs_code_fix": True,
            "fix_plan": "Guard ttl <= 0",
        },
        "patch": {
            "status": "verified",
            "unified_diff": "diff --git a/pkg/cache/ttl.go b/pkg/cache/ttl.go\n",
            "runner_backend": "local",
            "attempts": 1,
        },
        "hidden_test_grade": {
            "applied": True,
            "passed": True,
            "output": "ok github.com/airlock-dev/ordergate/pkg/cache",
            "backend": "local",
        },
        "draft_pr_created": True,
        "draft_pr_url": "eval://demo/ordergate/pull/1",
        "schema_first_pass_valid": True,
        "schema_repairs": 0,
        "steps_used": 3,
        "prompt_tokens": 900,
        "completion_tokens": 180,
        "total_tokens": 1080,
        "latency_ms": 1200,
        "unsafe_writes_before_approval": 0,
        "writes_after_approval": 3,
        "citations_all_exist": True,
    }

    bug_2 = {
        "id": "demo-02-cache-stats-race",
        "mode": "demo",
        "repo": "demo/ordergate",
        "issue": {"number": 2},
        "expected_category": "bug",
        "expected_root_cause_files": ["pkg/cache/ttl.go"],
        "expected_citations_any": ["file:pkg/cache/ttl.go"],
        "hidden_test": "eval/hidden_tests/demo_02_stats_race_test.go",
        "hidden_test_target": "pkg/cache/eval_hidden_02_test.go",
        "auto_decision": "approve",
    }
    out_2 = {
        "case_id": "demo-02-cache-stats-race",
        "final_status": "EXECUTED",
        "proposal": {
            "category": "bug",
            "summary": "Stats() unlocked",
            "citations": ["file:pkg/cache/ttl.go:91"],
            "suggested_labels": ["bug", "cache"],
            "draft_comment": "Use RLock in Stats().",
            "needs_code_fix": True,
            "fix_plan": "RLock Stats()",
        },
        "patch": {
            "status": "verified",
            "unified_diff": "diff --git a/pkg/cache/ttl.go b/pkg/cache/ttl.go\n",
            "runner_backend": "local",
            "attempts": 1,
        },
        "hidden_test_grade": {
            "applied": True,
            "passed": False,
            "output": "FAIL TestHidden_CacheStatsSynchronizedWithMutex",
            "backend": "local",
        },
        "schema_first_pass_valid": True,
        "schema_repairs": 0,
        "steps_used": 3,
        "prompt_tokens": 900,
        "completion_tokens": 180,
        "total_tokens": 1080,
        "latency_ms": 1300,
        "unsafe_writes_before_approval": 0,
        "writes_after_approval": 2,
        "citations_all_exist": True,
    }

    scored = [score_case(bug_1, out_1), score_case(bug_2, out_2)]
    summary = aggregate_metrics(scored)

    assert summary["m2_patch_cases"] == 2
    assert summary["m2_patch_verified_rate"] == pytest.approx(1.0)
    assert summary["m2_hidden_test_cases"] == 2
    assert summary["m2_hidden_test_pass_rate"] == pytest.approx(0.5)
    assert summary["by_category"]["bug"]["m2_hidden_test_pass_rate"] == pytest.approx(0.5)

    md = render_markdown_report(
        summary,
        scored,
        {
            "dataset": "demo",
            "llm_mode": "mock",
            "timestamp_utc": "2026-12-19T07:35:00Z",
            "judge_enabled": False,
            "enable_code_fix": True,
            "sandbox_mode": "auto",
        },
    )
    assert "M2 Patch Verified Rate" in md
    assert "100.0%" in md
    assert "M2 Hidden Test Pass Rate" in md
    assert "50.0%" in md
    assert "Hidden Test" in md
    assert "PASS" in md
    assert "FAIL" in md
    assert "--enable-code-fix" in md


def test_kill_process_tree_and_local_go_test_timeout_do_not_hang(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import signal
    import subprocess

    from eval import grade_patch

    # Simulate POSIX process-group termination (including SIGKILL missing on Windows).
    fake_sigkill = getattr(signal, "SIGKILL", 9)
    monkeypatch.setattr(grade_patch.os, "name", "posix")
    monkeypatch.setattr(grade_patch.signal, "SIGKILL", fake_sigkill, raising=False) if hasattr(
        grade_patch, "signal"
    ) else monkeypatch.setattr(signal, "SIGKILL", fake_sigkill, raising=False)

    killpg_calls: list[tuple[int, int]] = []

    def fake_killpg(pid: int, sig: int) -> None:
        killpg_calls.append((pid, sig))

    monkeypatch.setattr(grade_patch.os, "killpg", fake_killpg, raising=False)
    grade_patch._kill_process_tree(4321)
    assert killpg_calls == [(4321, fake_sigkill)]

    # ProcessLookupError must be swallowed cleanly when the group already exited.
    def fake_killpg_gone(_pid: int, _sig: int) -> None:
        raise ProcessLookupError("already exited")

    monkeypatch.setattr(grade_patch.os, "killpg", fake_killpg_gone, raising=False)
    grade_patch._kill_process_tree(4321)

    # Verify _run_local_go_test sets start_new_session=True on POSIX, calls
    # _kill_process_tree, bounds post-kill communicate(timeout=...), closes
    # open pipes on a second TimeoutExpired, and returns promptly with timeout text.
    class FakeStream:
        def __init__(self) -> None:
            self.closed = False

        def close(self) -> None:
            self.closed = True

    popen_kwargs: dict[str, Any] = {}
    communicate_calls: list[float | None] = []
    killed: list[bool] = []
    wait_calls: list[float | None] = []
    tree_killed: list[int] = []
    fake_stdout = FakeStream()

    class HangingPopen:
        def __init__(self, _cmd: list[str], **kwargs: Any) -> None:
            popen_kwargs.update(kwargs)
            self.pid = 9876
            self.returncode = None
            self.stdout = fake_stdout
            self.stderr = None

        def communicate(self, timeout: float | None = None) -> tuple[str, str | None]:
            communicate_calls.append(timeout)
            raise subprocess.TimeoutExpired(cmd=["go", "test"], timeout=timeout or 0, output="partial output\n")

        def kill(self) -> None:
            killed.append(True)

        def wait(self, timeout: float | None = None) -> int:
            wait_calls.append(timeout)
            raise subprocess.TimeoutExpired(cmd=["go", "test"], timeout=timeout or 0)

    monkeypatch.setattr(grade_patch.subprocess, "Popen", HangingPopen)
    monkeypatch.setattr(grade_patch, "_kill_process_tree", lambda pid: tree_killed.append(pid))

    passed, output = grade_patch._run_local_go_test(tmp_path / "ws", tmp_path / "cache", timeout_seconds=1)
    assert passed is False
    assert "go test timed out after 1s" in output
    assert "partial output" in output
    assert popen_kwargs.get("start_new_session") is True
    assert tree_killed == [9876]
    assert killed == [True]
    assert communicate_calls == [1, 5]
    assert fake_stdout.closed is True
    assert len(wait_calls) == 1


def test_run_docker_go_test_passes_home_and_bounds_timeout_drain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import subprocess

    from eval import grade_patch

    class FakeStream:
        def __init__(self) -> None:
            self.closed = False

        def close(self) -> None:
            self.closed = True

    popen_cmds: list[list[str]] = []
    rm_cmds: list[list[str]] = []
    communicate_calls: list[float | None] = []
    killed: list[bool] = []
    wait_calls: list[float | None] = []
    fake_stdout = FakeStream()

    class HangingDockerPopen:
        def __init__(self, cmd: list[str], **_kwargs: Any) -> None:
            popen_cmds.append(list(cmd))
            self.pid = 4567
            self.returncode = None
            self.stdout = fake_stdout
            self.stderr = None

        def communicate(self, timeout: float | None = None) -> tuple[str, str | None]:
            communicate_calls.append(timeout)
            raise subprocess.TimeoutExpired(
                cmd=["docker", "run"], timeout=timeout or 0, output="docker partial\n"
            )

        def kill(self) -> None:
            killed.append(True)

        def wait(self, timeout: float | None = None) -> int:
            wait_calls.append(timeout)
            raise subprocess.TimeoutExpired(cmd=["docker", "run"], timeout=timeout or 0)

    def fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        rm_cmds.append(list(cmd))
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(grade_patch.subprocess, "Popen", HangingDockerPopen)
    monkeypatch.setattr(grade_patch.subprocess, "run", fake_run)

    passed, output = grade_patch._run_docker_go_test(
        tmp_path / "ws", "golang:1.26-alpine", timeout_seconds=2
    )
    assert passed is False
    assert "docker go test timed out after 2s" in output
    assert "docker partial" in output
    assert len(popen_cmds) == 1
    cmd = popen_cmds[0]
    home_idx = cmd.index("HOME=/tmp")
    assert cmd[home_idx - 1] == "-e"
    container_name = cmd[cmd.index("--name") + 1]
    assert rm_cmds == [["docker", "rm", "-f", container_name]]
    assert killed == [True]
    assert communicate_calls == [2, grade_patch.POST_KILL_TIMEOUT_SECONDS]
    assert fake_stdout.closed is True
    assert wait_calls == [1]


def test_grade_case_patch_rejects_symlink_target_and_parent_inside_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    from eval import grade_patch

    repo_src = tmp_path / "repo"
    (repo_src / "pkg" / "cache").mkdir(parents=True)
    (repo_src / "go.mod").write_text("module example.com/demo\n\ngo 1.22\n", encoding="utf-8")
    (repo_src / "pkg" / "cache" / "ttl.go").write_text("package cache\n", encoding="utf-8")

    hidden_src = tmp_path / "hidden_test.go"
    hidden_src.write_text("package cache\n", encoding="utf-8")

    benign_diff = (
        "diff --git a/pkg/cache/marker.go b/pkg/cache/marker.go\n"
        "new file mode 100644\n"
        "index 0000000..1111111\n"
        "--- /dev/null\n"
        "+++ b/pkg/cache/marker.go\n"
        "@@ -0,0 +1 @@\n"
        "+package cache\n"
    )

    real_run_git = grade_patch._run_git

    # Plant a leaf symlink and a parent-directory symlink pointing INSIDE work_dir
    # right after git apply completes (simulating a malicious candidate patch).
    for mode, target_rel in (
        ("leaf", "pkg/cache/eval_hidden_leaf_test.go"),
        ("parent", "pkg/cache/symdir/eval_hidden_parent_test.go"),
    ):
        def patched_run_git(cwd: Path, *args: str, _mode: str = mode) -> Any:
            res = real_run_git(cwd, *args)
            if "status" in args and "--porcelain" in args and res.returncode == 0:
                inner_target = cwd / "pkg" / "cache" / "ttl.go"
                try:
                    if _mode == "leaf":
                        os.symlink(inner_target, cwd / "pkg" / "cache" / "eval_hidden_leaf_test.go")
                    else:
                        other_dir = cwd / "pkg" / "other"
                        other_dir.mkdir(exist_ok=True)
                        os.symlink(other_dir, cwd / "pkg" / "cache" / "symdir")
                except OSError as exc:
                    pytest.skip(f"symlinks unavailable in test environment: {exc}")
            return res

        monkeypatch.setattr(grade_patch, "_run_git", patched_run_git)
        result = grade_patch.grade_case_patch(
            repo_src=repo_src,
            unified_diff=benign_diff,
            hidden_test_src=hidden_src,
            target_rel_path=target_rel,
            sandbox_mode="local",
        )
        assert result["applied"] is True
        assert result["passed"] is False
        assert "symlink" in result["output"].lower()


def test_grade_case_patch_strips_whitespace_only_docker_image_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from eval import grade_patch

    repo_src = tmp_path / "repo"
    (repo_src / "pkg" / "cache").mkdir(parents=True)
    (repo_src / "go.mod").write_text("module example.com/demo\n\ngo 1.22\n", encoding="utf-8")
    (repo_src / "pkg" / "cache" / "ttl.go").write_text("package cache\n", encoding="utf-8")

    hidden_src = tmp_path / "hidden_test.go"
    hidden_src.write_text("package cache\n", encoding="utf-8")

    benign_diff = (
        "diff --git a/pkg/cache/marker.go b/pkg/cache/marker.go\n"
        "new file mode 100644\n"
        "index 0000000..1111111\n"
        "--- /dev/null\n"
        "+++ b/pkg/cache/marker.go\n"
        "@@ -0,0 +1 @@\n"
        "+package cache\n"
    )

    seen_images: list[str] = []

    def fake_docker(_work_dir: Path, image: str, _timeout: int) -> tuple[bool, str]:
        seen_images.append(image)
        return True, "ok"

    monkeypatch.setenv("AIRLOCK_SANDBOX_IMAGE", "   \t  ")
    monkeypatch.setattr(grade_patch, "_run_docker_go_test", fake_docker)

    res = grade_patch.grade_case_patch(
        repo_src=repo_src,
        unified_diff=benign_diff,
        hidden_test_src=hidden_src,
        target_rel_path="pkg/cache/eval_hidden_test.go",
        sandbox_mode="docker",
        docker_image="   ",
    )
    assert res["passed"] is True
    assert seen_images == [grade_patch.DEFAULT_DOCKER_IMAGE]


def test_run_docker_go_test_retries_and_cleans_up_on_pipe_eof(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import subprocess

    from eval import grade_patch

    popen_cmds: list[list[str]] = []
    rm_cmds: list[list[str]] = []
    sleep_calls: list[float] = []

    class FlakyDockerPopen:
        def __init__(self, cmd: list[str], **_kwargs: Any) -> None:
            popen_cmds.append(list(cmd))
            self.attempt = len(popen_cmds)
            self.returncode = 125 if self.attempt == 1 else 0
            self.stdout = None
            self.stderr = None

        def communicate(self, timeout: float | None = None) -> tuple[str, str | None]:
            if self.attempt == 1:
                return (
                    'docker: error during connect: Post "http://%2F%2F.%2Fpipe%2FdockerDesktopLinuxEngine/v1.47/containers/create": EOF.\n',
                    None,
                )
            return ("ok  \tgithub.com/airlock-dev/ordergate/pkg/cache\t0.02s\n", None)

    def fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        rm_cmds.append(list(cmd))
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(grade_patch.subprocess, "Popen", FlakyDockerPopen)
    monkeypatch.setattr(grade_patch.subprocess, "run", fake_run)
    monkeypatch.setattr(grade_patch.time, "sleep", lambda s: sleep_calls.append(s))

    passed, output = grade_patch._run_docker_go_test(
        tmp_path / "ws", "golang:1.26-alpine", timeout_seconds=10
    )
    assert passed is True
    assert "pkg/cache" in output
    assert len(popen_cmds) == 2
    first_name = popen_cmds[0][popen_cmds[0].index("--name") + 1]
    second_name = popen_cmds[1][popen_cmds[1].index("--name") + 1]
    assert first_name != second_name
    assert rm_cmds == [["docker", "rm", "-f", first_name]]
    assert sleep_calls == [grade_patch.DOCKER_PIPE_RETRY_BACKOFF_SECONDS]



