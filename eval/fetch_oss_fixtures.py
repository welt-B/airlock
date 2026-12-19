"""On-demand git fixture fetcher for Airlock's optional OSS triage benchmark."""

from __future__ import annotations

import argparse
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any, Callable

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CACHE_ROOT = REPO_ROOT / ".cache" / "oss-repos"
DEFAULT_DATASET_PATH = Path(__file__).resolve().parent / "datasets" / "oss_triage_cases.yaml"

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")


def validate_repo_and_sha(repo: str, commit_sha: str) -> tuple[str, str, str]:
    """Validate `owner/name` repo slug and 40-char lowercase commit SHA."""
    cleaned_repo = repo.strip()
    cleaned_sha = commit_sha.strip().lower()
    if not _REPO_RE.match(cleaned_repo):
        raise ValueError(f"invalid repository slug {repo!r}; expected 'owner/name'")
    if not _SHA40_RE.match(cleaned_sha):
        raise ValueError(f"invalid commit SHA {commit_sha!r}; expected 40 lowercase hex chars")
    owner, name = cleaned_repo.split("/", 1)
    return owner, name, cleaned_sha


def cache_dir_for_repo(cache_root: Path, repo: str, commit_sha: str) -> Path:
    """Return the deterministic cache directory `<owner>__<repo>@<sha12>`."""
    owner, name, sha = validate_repo_and_sha(repo, commit_sha)
    return cache_root / f"{owner}__{name}@{sha[:12]}"


def _run_git(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd else None,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _remove_tree(path: Path) -> None:
    """Remove a directory tree, clearing read-only bits on Windows `.git` files."""
    if not path.exists():
        return

    def _on_exc(func: Callable[[str], Any], target: str, _exc: BaseException) -> None:
        mode = os.stat(target).st_mode
        add_bits = stat.S_IWRITE | (stat.S_IREAD | stat.S_IEXEC if os.path.isdir(target) else 0)
        os.chmod(target, mode | add_bits)
        func(target)

    shutil.rmtree(path, onexc=_on_exc)


def _head_matches(repo_dir: Path, expected_sha: str) -> bool:
    if not (repo_dir / ".git").exists():
        return False
    res = _run_git(["rev-parse", "HEAD"], cwd=repo_dir)
    return res.returncode == 0 and res.stdout.strip().lower() == expected_sha


def ensure_oss_checkout(
    repo: str,
    pre_fix_commit: str,
    cache_root: Path = DEFAULT_CACHE_ROOT,
    repo_url: str | None = None,
) -> Path:
    """Ensure `repo` is checked out cleanly at `pre_fix_commit` inside `cache_root`.

    Reuses an existing checkout when HEAD already matches `pre_fix_commit` so
    repeated evaluation runs do not hit the network.
    """
    owner, name, sha = validate_repo_and_sha(repo, pre_fix_commit)
    target_dir = cache_dir_for_repo(cache_root, repo, sha)
    if _head_matches(target_dir, sha):
        return target_dir

    if target_dir.exists():
        _remove_tree(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    url = repo_url or f"https://github.com/{owner}/{name}.git"
    init_res = _run_git(["init"], cwd=target_dir)
    if init_res.returncode != 0:
        raise RuntimeError(f"git init failed for {target_dir}: {init_res.stderr.strip()}")

    remote_res = _run_git(["remote", "add", "origin", url], cwd=target_dir)
    if remote_res.returncode != 0:
        raise RuntimeError(f"git remote add failed for {url}: {remote_res.stderr.strip()}")

    fetch_res = _run_git(["fetch", "--depth", "1", "origin", sha], cwd=target_dir)
    if fetch_res.returncode == 0:
        co_res = _run_git(["checkout", "--detach", "FETCH_HEAD"], cwd=target_dir)
    else:
        # Fallback for remotes that disallow direct shallow SHA fetch.
        fallback = _run_git(["fetch", "--filter=blob:none", "origin"], cwd=target_dir)
        if fallback.returncode != 0:
            _remove_tree(target_dir)
            raise RuntimeError(
                f"failed to fetch {repo}@{sha[:12]} from {url}: "
                f"{fetch_res.stderr.strip()} | fallback: {fallback.stderr.strip()}"
            )
        co_res = _run_git(["checkout", "--detach", sha], cwd=target_dir)

    if co_res.returncode != 0 or not _head_matches(target_dir, sha):
        _remove_tree(target_dir)
        raise RuntimeError(
            f"failed to checkout {repo}@{sha[:12]}: {co_res.stderr.strip()}"
        )
    return target_dir


def fetch_dataset_fixtures(
    dataset_path: Path = DEFAULT_DATASET_PATH,
    cache_root: Path = DEFAULT_CACHE_ROOT,
) -> dict[str, Path]:
    """Fetch all pinned repository checkouts declared in an OSS YAML dataset."""
    data: dict[str, Any] = yaml.safe_load(dataset_path.read_text(encoding="utf-8"))
    resolved: dict[str, Path] = {}
    for case in data.get("cases", []):
        case_id = str(case["id"])
        repo = str(case["repo"])
        sha = str(case["pre_fix_commit"])
        resolved[case_id] = ensure_oss_checkout(repo, sha, cache_root=cache_root)
    return resolved


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Pre-fetch pinned OSS repository checkouts for Airlock evaluation."
    )
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET_PATH)
    parser.add_argument("--cache-root", type=Path, default=DEFAULT_CACHE_ROOT)
    args = parser.parse_args()

    resolved = fetch_dataset_fixtures(args.dataset, args.cache_root)
    for case_id, path in resolved.items():
        print(f"{case_id}: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
