"""Atheris fuzz target: target_repo() and quiet_commit() command-string parsing (cd / git -C / quoting / separators).

Only the parsing is fuzzed: `git rev-parse` is replaced by a stub that reports "not a repository", so no
process is started and the result is the directory the parser resolved, relative to a temporary cwd.
"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import atheris

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "hooks"))
with atheris.instrument_imports():
    import commit_sentry

# target_repo() must accept any command string (NUL bytes included) and return a path.
EXPECTED: tuple[type[BaseException], ...] = ()

CWD = tempfile.mkdtemp(prefix="cs-fuzz-")


def _no_git(repo: str, *args: str, **_kwargs) -> subprocess.CompletedProcess:
    if "\0" in repo:  # the real subprocess call would raise ValueError
        raise AssertionError(f"NUL byte in the directory passed to git: {repo!r}")
    return subprocess.CompletedProcess(["git", "-C", repo, *args], 128, "", "fatal: not a git repository\n")


commit_sentry._git = _no_git


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    command = fdp.ConsumeUnicodeNoSurrogates(len(data))
    try:
        repo = commit_sentry.target_repo(command, CWD)
        quiet = commit_sentry.quiet_commit(command)
    except EXPECTED:
        return
    if quiet not in (True, False):
        raise AssertionError(f"expected a bool, got {quiet!r}")
    if not isinstance(repo, str) or not repo:
        raise AssertionError(f"expected a path, got {repo!r}")
    if not os.path.isabs(repo):
        raise AssertionError(f"relative path from absolute cwd: {repo!r}")


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
