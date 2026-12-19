"""SWE-bench-style isolated hidden `test_patch` grader for Airlock Milestone 2.

Why hidden tests live outside the agent sandbox:
During Stage 3, the autonomous Fixer only sees the repository's existing tests
plus any reproduction test it writes itself. Evaluating the emitted
`unified_diff` by applying it to a clean copy of `demo/repo`, injecting a
held-out ground-truth Go test strictly *after* patching, and running
`go test -count=1 ./...` proves the fix genuinely resolves the bug rather than
weakening assertions or overfitting to self-authored tests.
"""

from __future__ import annotations

import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from eval.fetch_oss_fixtures import _remove_tree

DEFAULT_DOCKER_IMAGE = "golang:1.26-alpine"
DEFAULT_TIMEOUT_SECONDS = 60
DOCKER_PROBE_TIMEOUT_SECONDS = 2
DOCKER_KILL_TIMEOUT_SECONDS = 5
DOCKER_PIPE_RETRY_BACKOFF_SECONDS = 0.25
POST_KILL_TIMEOUT_SECONDS = 5
MAX_OUTPUT_BYTES = 32 * 1024

_ALLOWED_LOCAL_ENV_KEYS = frozenset(
    {
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "WINDIR",
        "COMSPEC",
        "PROCESSOR_ARCHITECTURE",
        "NUMBER_OF_PROCESSORS",
        "OS",
        "GOROOT",
        "GOPATH",
        "GOMODCACHE",
        "HOME",
        "USERPROFILE",
    }
)

_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


def _truncate_output(raw: str, max_bytes: int = MAX_OUTPUT_BYTES) -> str:
    encoded = raw.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return raw
    head_len = int(max_bytes * 0.7)
    tail_len = int(max_bytes * 0.2)
    omitted = len(encoded) - head_len - tail_len
    head = encoded[:head_len].decode("utf-8", errors="ignore")
    tail = encoded[-tail_len:].decode("utf-8", errors="ignore") if tail_len > 0 else ""
    return f"{head}\n[... truncated {omitted} bytes ...]\n{tail}"


def _is_safe_target_rel_path(rel_path: str) -> tuple[bool, str]:
    raw = str(rel_path or "")
    if not raw or raw.strip() != raw:
        return False, "target_rel_path must be non-empty without surrounding whitespace"
    if "\x00" in raw or "\\" in raw:
        return False, f"target_rel_path {raw!r} contains NUL or backslash"
    if raw.startswith("/") or _DRIVE_PREFIX_RE.match(raw):
        return False, f"target_rel_path {raw!r} must be relative"
    if ":" in raw:
        return False, f"target_rel_path {raw!r} must not contain ':'"

    parts = raw.split("/")
    for seg in parts:
        if seg in ("", ".", ".."):
            return False, f"target_rel_path {raw!r} contains invalid path segment {seg!r}"
        if seg.lower() == ".git":
            return False, f"target_rel_path {raw!r} must not reference .git"
        if seg.endswith(".") or seg.endswith(" "):
            return False, f"target_rel_path {raw!r} contains trailing dot/space segment {seg!r}"
    return True, ""


def _resolve_backend(sandbox_mode: str) -> tuple[str, str]:
    mode = str(sandbox_mode or "auto").strip().lower()
    if mode not in ("docker", "local", "auto"):
        return "", f"invalid sandbox_mode {sandbox_mode!r} (expected docker, local, or auto)"
    if mode == "local":
        return "local", ""
    if mode == "docker":
        return "docker", ""
    if _docker_available():
        return "docker", ""
    return "local", ""


def _docker_available() -> bool:
    try:
        res = subprocess.run(
            ["docker", "info"],
            check=False,
            capture_output=True,
            text=True,
            timeout=DOCKER_PROBE_TIMEOUT_SECONDS,
            encoding="utf-8",
            errors="replace",
        )
        return res.returncode == 0
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        return False


def _git_env() -> dict[str, str]:
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    return env


def _run_git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=_git_env(),
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _init_baseline_repo(work_dir: Path) -> tuple[bool, str]:
    # Mirror internal/sandbox/workspace.go: disable autocrlf/fileMode so diffs
    # captured from the Go sandbox apply byte-faithfully on Windows and Linux.
    commands = [
        ("-c", "core.autocrlf=false", "init", "-b", "main"),
        ("config", "core.autocrlf", "false"),
        ("config", "core.fileMode", "false"),
        ("config", "core.safecrlf", "false"),
        ("add", "-A"),
        (
            "-c",
            "user.name=airlock-eval",
            "-c",
            "user.email=eval@airlock.local",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--allow-empty",
            "-m",
            "baseline",
        ),
    ]
    for args in commands:
        res = _run_git(work_dir, *args)
        if res.returncode != 0:
            detail = (res.stderr or res.stdout).strip()
            return False, f"git {' '.join(args)} failed ({res.returncode}): {detail}"
    return True, ""


def _build_local_go_env(go_cache_dir: Path, go_tmp_dir: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    for key, value in os.environ.items():
        if key.upper() in _ALLOWED_LOCAL_ENV_KEYS:
            env[key] = value
    env["GOTOOLCHAIN"] = "local"
    env["CGO_ENABLED"] = "0"
    env["GOPROXY"] = "off"
    env["GOCACHE"] = str(go_cache_dir)
    env["GOTMPDIR"] = str(go_tmp_dir)
    env["TEMP"] = str(go_tmp_dir)
    env["TMP"] = str(go_tmp_dir)
    env["TMPDIR"] = str(go_tmp_dir)
    return env


def _kill_process_tree(pid: int) -> None:
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(pid)],
                check=False,
                capture_output=True,
                timeout=DOCKER_KILL_TIMEOUT_SECONDS,
            )
        except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
            pass
        return
    if hasattr(os, "killpg"):
        try:
            os.killpg(pid, getattr(signal, "SIGKILL", signal.SIGTERM))
        except (ProcessLookupError, OSError):
            pass


def _drain_after_kill(proc: subprocess.Popen[str]) -> str:
    try:
        partial, _ = proc.communicate(timeout=POST_KILL_TIMEOUT_SECONDS)
        return partial or ""
    except subprocess.TimeoutExpired:
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        try:
            proc.wait(timeout=1)
        except (subprocess.TimeoutExpired, OSError):
            pass
        return ""


def _ensure_world_readable_tree(root: Path) -> None:
    """Ensure copied workspace files/dirs are readable by uid 65532 in Docker on POSIX."""
    if not root.is_symlink():
        root_mode = stat.S_IMODE(os.lstat(root).st_mode) | 0o755
        os.chmod(root, root_mode)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        for name in dirnames:
            p = base / name
            if p.is_symlink():
                continue
            mode = stat.S_IMODE(os.lstat(p).st_mode) | 0o755
            os.chmod(p, mode)
        for name in filenames:
            p = base / name
            if p.is_symlink():
                continue
            mode = stat.S_IMODE(os.lstat(p).st_mode) | 0o644
            os.chmod(p, mode)


def _run_local_go_test(work_dir: Path, cache_root: Path, timeout_seconds: int) -> tuple[bool, str]:
    go_cache_dir = cache_root / "gocache"
    go_tmp_dir = cache_root / "gotmp"
    go_cache_dir.mkdir(parents=True, exist_ok=True)
    go_tmp_dir.mkdir(parents=True, exist_ok=True)

    proc = subprocess.Popen(
        ["go", "test", "-count=1", "./..."],
        cwd=str(work_dir),
        env=_build_local_go_env(go_cache_dir, go_tmp_dir),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        start_new_session=(os.name != "nt"),
    )
    try:
        output, _ = proc.communicate(timeout=timeout_seconds)
        return proc.returncode == 0, _truncate_output(output or "")
    except subprocess.TimeoutExpired as exc:
        _kill_process_tree(proc.pid)
        try:
            proc.kill()
        except OSError:
            pass
        partial = _drain_after_kill(proc)
        text = (exc.output or "") + partial
        return False, _truncate_output(f"go test timed out after {timeout_seconds}s\n{text}")


def _is_transient_docker_pipe_eof(output: str) -> bool:
    """Detect transient Docker Desktop named-pipe EOF errors during container creation."""
    return "error during connect" in output.lower() and "EOF" in output


def _force_remove_docker_container(container_name: str) -> None:
    try:
        subprocess.run(
            ["docker", "rm", "-f", container_name],
            check=False,
            capture_output=True,
            timeout=DOCKER_KILL_TIMEOUT_SECONDS,
        )
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        pass


def _run_docker_go_test(work_dir: Path, docker_image: str, timeout_seconds: int) -> tuple[bool, str]:
    last_output = ""
    for attempt in range(2):
        container_name = f"airlock-grade-{secrets.token_hex(6)}"
        cmd = [
            "docker",
            "run",
            "--rm",
            "--name",
            container_name,
            "--network=none",
            "--cpus=1",
            "--memory=512m",
            "--pids-limit=128",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,exec,size=256m",
            "--tmpfs",
            "/gocache:rw,size=256m",
            "--user",
            "65532:65532",
            "-e",
            "HOME=/tmp",
            "-e",
            "GOCACHE=/gocache",
            "-e",
            "GOTOOLCHAIN=local",
            "-e",
            "CGO_ENABLED=0",
            "-v",
            f"{work_dir.resolve()}:/workspace:rw",
            "-w",
            "/workspace",
            docker_image,
            "go",
            "test",
            "-count=1",
            "./...",
        ]
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
        except (FileNotFoundError, OSError) as exc:
            return False, f"failed to start docker grading container: {exc}"

        try:
            output, _ = proc.communicate(timeout=timeout_seconds)
            text = output or ""
            if proc.returncode == 0:
                return True, _truncate_output(text)
            last_output = text
            if _is_transient_docker_pipe_eof(text):
                _force_remove_docker_container(container_name)
                if attempt == 0:
                    time.sleep(DOCKER_PIPE_RETRY_BACKOFF_SECONDS)
                    continue
            return False, _truncate_output(text)
        except subprocess.TimeoutExpired as exc:
            _force_remove_docker_container(container_name)
            try:
                proc.kill()
            except OSError:
                pass
            partial = _drain_after_kill(proc)
            text = (exc.output or "") + partial
            return False, _truncate_output(f"docker go test timed out after {timeout_seconds}s\n{text}")
    return False, _truncate_output(last_output)


def grade_case_patch(
    repo_src: Path,
    unified_diff: str,
    hidden_test_src: Path,
    target_rel_path: str,
    sandbox_mode: str = "auto",
    *,
    docker_image: str | None = None,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Apply `unified_diff` to an isolated copy of `repo_src` and run a held-out Go test.

    Empty or whitespace-only diffs are rejected immediately so unpatched repos
    can never pass grading by accident.
    """
    if not isinstance(unified_diff, str) or not unified_diff.strip():
        return {
            "applied": False,
            "passed": False,
            "output": "rejected empty or whitespace-only unified diff",
            "backend": "none",
        }

    ok_target, target_err = _is_safe_target_rel_path(target_rel_path)
    if not ok_target:
        return {
            "applied": False,
            "passed": False,
            "output": target_err,
            "backend": "none",
        }

    backend, mode_err = _resolve_backend(sandbox_mode)
    if mode_err:
        return {
            "applied": False,
            "passed": False,
            "output": mode_err,
            "backend": "none",
        }

    repo_src = Path(repo_src)
    hidden_test_src = Path(hidden_test_src)
    if not repo_src.is_dir():
        return {
            "applied": False,
            "passed": False,
            "output": f"repo_src directory not found: {repo_src}",
            "backend": backend,
        }
    if not hidden_test_src.is_file():
        return {
            "applied": False,
            "passed": False,
            "output": f"hidden_test_src file not found: {hidden_test_src}",
            "backend": backend,
        }

    image = (
        (docker_image or "").strip()
        or os.environ.get("AIRLOCK_SANDBOX_IMAGE", "").strip()
        or DEFAULT_DOCKER_IMAGE
    )
    outer_tmp = Path(tempfile.mkdtemp(prefix="airlock-grade-"))
    try:
        work_dir = outer_tmp / "workspace"
        cache_root = outer_tmp / "cache"
        patch_file = outer_tmp / "candidate.patch"

        shutil.copytree(
            repo_src,
            work_dir,
            ignore=shutil.ignore_patterns(".git"),
            symlinks=False,
        )

        init_ok, init_err = _init_baseline_repo(work_dir)
        if not init_ok:
            return {
                "applied": False,
                "passed": False,
                "output": init_err,
                "backend": backend,
            }

        # Write raw UTF-8 bytes without text-mode CRLF translation so hunk line endings match verbatim.
        patch_file.write_bytes(unified_diff.encode("utf-8"))
        apply_res = _run_git(
            work_dir,
            "-c",
            "core.autocrlf=false",
            "apply",
            "--whitespace=nowarn",
            str(patch_file),
        )
        if apply_res.returncode != 0:
            detail = (apply_res.stderr or apply_res.stdout).strip()
            return {
                "applied": False,
                "passed": False,
                "output": _truncate_output(f"git apply failed ({apply_res.returncode}): {detail}"),
                "backend": backend,
            }

        # Reject degenerate diffs that exit 0 without modifying or creating any file.
        status_res = _run_git(work_dir, "status", "--porcelain")
        if status_res.returncode != 0 or not status_res.stdout.strip():
            return {
                "applied": False,
                "passed": False,
                "output": "rejected no-op patch: git apply made zero workspace changes",
                "backend": backend,
            }

        # Inject the held-out ground-truth test strictly *after* patching so candidate diffs cannot tamper with it.
        work_root = work_dir.resolve()
        cur = work_dir
        for part in target_rel_path.split("/"):
            cur = cur / part
            if cur.is_symlink():
                return {
                    "applied": True,
                    "passed": False,
                    "output": f"rejected symlink component in hidden test target: {target_rel_path}",
                    "backend": backend,
                }
        target_path = (work_dir / target_rel_path).resolve()
        if not target_path.is_relative_to(work_root):
            return {
                "applied": True,
                "passed": False,
                "output": f"resolved hidden test target escaped workspace: {target_rel_path}",
                "backend": backend,
            }
        target_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(hidden_test_src, target_path)
        _ensure_world_readable_tree(work_dir)

        if backend == "docker":
            passed, output = _run_docker_go_test(work_dir, image, timeout_seconds)
        else:
            passed, output = _run_local_go_test(work_dir, cache_root, timeout_seconds)

        return {
            "applied": True,
            "passed": bool(passed),
            "output": output,
            "backend": backend,
        }
    finally:
        _remove_tree(outer_tmp)
