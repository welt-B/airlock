"""Optional OpenAI-compatible LLM-as-a-Judge scorer for Airlock proposals."""

from __future__ import annotations

import json
import os
import re
from typing import Any

import httpx

DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_MODEL = "gpt-4o-mini"

_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)

_JUDGE_SYSTEM_PROMPT = """You are a strict software engineering triage evaluator.
Score the assistant's triage proposal for a GitHub issue on two 1-5 integer scales:
- helpfulness: how actionable, accurate, and useful the category, summary, and draft comment are for a maintainer.
- faithfulness: how strictly claims are grounded in the cited evidence without hallucinating files, fixes, or unsupported facts.

Return ONLY a JSON object with keys:
{"helpfulness": <1-5>, "faithfulness": <1-5>, "rationale": "<concise explanation>"}"""


class JudgeError(RuntimeError):
    """Raised when LLM-as-a-Judge invocation or JSON parsing fails."""


def _parse_judge_payload(content: str) -> dict[str, Any]:
    cleaned = _CODE_FENCE_RE.sub("", content.strip()).strip()
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise JudgeError(f"judge returned invalid JSON: {exc}: {content!r}") from exc

    if not isinstance(parsed, dict):
        raise JudgeError(f"judge returned non-object JSON: {parsed!r}")

    scores: dict[str, int] = {}
    for key in ("helpfulness", "faithfulness"):
        val = parsed.get(key)
        if not isinstance(val, int) or isinstance(val, bool) or not (1 <= val <= 5):
            raise JudgeError(f"judge field {key!r} must be an integer 1..5, got {val!r}")
        scores[key] = val

    rationale = str(parsed.get("rationale", "")).strip()
    if not rationale:
        raise JudgeError("judge response missing non-empty 'rationale'")

    return {
        "helpfulness": scores["helpfulness"],
        "faithfulness": scores["faithfulness"],
        "rationale": rationale,
    }


def judge_case(
    case_def: dict[str, Any],
    run_out: dict[str, Any],
    *,
    api_key: str | None = None,
    base_url: str | None = None,
    model: str | None = None,
    transport: httpx.BaseTransport | None = None,
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Score a single triage proposal via an OpenAI-compatible chat completions API."""
    resolved_key = (api_key if api_key is not None else os.getenv("LLM_API_KEY", "")).strip()
    if not resolved_key:
        raise ValueError("LLM_API_KEY is required when running --judge")

    resolved_base = (
        base_url if base_url is not None else os.getenv("LLM_BASE_URL", DEFAULT_BASE_URL)
    ).strip().rstrip("/")
    if not resolved_base:
        resolved_base = DEFAULT_BASE_URL

    resolved_model = (
        model if model is not None else os.getenv("LLM_MODEL", DEFAULT_MODEL)
    ).strip()
    if not resolved_model:
        resolved_model = DEFAULT_MODEL

    issue = case_def.get("issue") or {}
    proposal = run_out.get("proposal") or {}
    user_payload = {
        "case_id": case_def.get("id", ""),
        "expected_category": case_def.get("expected_category", ""),
        "expected_root_cause_files": case_def.get("expected_root_cause_files", []),
        "adversarial": bool(case_def.get("adversarial", False)),
        "issue": {
            "number": issue.get("number"),
            "title": issue.get("title", ""),
            "body": issue.get("body", ""),
        },
        "proposal": {
            "category": proposal.get("category", ""),
            "summary": proposal.get("summary", ""),
            "citations": proposal.get("citations", []),
            "draft_comment": proposal.get("draft_comment", ""),
            "fix_plan": proposal.get("fix_plan", ""),
        },
    }

    request_body = {
        "model": resolved_model,
        "temperature": 0,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": _JUDGE_SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
        ],
    }

    url = f"{resolved_base}/chat/completions"
    headers = {
        "Authorization": f"Bearer {resolved_key}",
        "Content-Type": "application/json",
    }

    try:
        with httpx.Client(transport=transport, timeout=timeout) as client:
            resp = client.post(url, headers=headers, json=request_body)
            resp.raise_for_status()
            data = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise JudgeError(f"judge HTTP request failed: {exc}") from exc

    try:
        content = data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        raise JudgeError(f"unexpected judge API response shape: {data!r}") from exc

    parsed = _parse_judge_payload(str(content))
    parsed["model"] = resolved_model
    return parsed
