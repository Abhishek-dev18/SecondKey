from __future__ import annotations

import io
import json
import os
import subprocess

from pathlib import Path

import pytest

from secondkey import uninstall
from secondkey.hooks import claude_code


@pytest.fixture(autouse=True)
def sk_home(tmp_path, monkeypatch):
    home = tmp_path / "skhome"
    monkeypatch.setenv("SECONDKEY_HOME", str(home))
    monkeypatch.setenv("SECONDKEY_USER", "tester")
    monkeypatch.delenv("SECONDKEY_POLICY", raising=False)
    # Uninstall looks through parent folders and the user's home. Tests must never reach the real ones.
    user = tmp_path / "userhome"
    user.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: user))
    real = uninstall._with_parents
    monkeypatch.setattr(uninstall, "_with_parents",
                        lambda start: [p for p in real(start) if tmp_path.resolve() in [p, *p.parents]])
    monkeypatch.delenv("SECONDKEY_SLACK_WEBHOOK", raising=False)
    return home


@pytest.fixture
def project(tmp_path):
    p = tmp_path / "proj"
    p.mkdir()
    return p


def call_hook(command: str, cwd, tool: str = "Bash", tool_input: dict | None = None) -> dict:
    payload = {"session_id": "t", "cwd": str(cwd), "hook_event_name": "PreToolUse", "tool_name": tool,
               "tool_input": tool_input if tool_input is not None else {"command": command, "description": "x"}}
    out = io.StringIO()
    rc = claude_code.main(io.StringIO(json.dumps(payload)), out, io.StringIO())
    assert rc == 0
    text = out.getvalue()
    return json.loads(text)["hookSpecificOutput"] if text else {}


def decision_of(resp: dict) -> str:
    return resp.get("permissionDecision", "allow")


def git(cwd, *args):
    return subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True,
                          env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
                               "GIT_COMMITTER_EMAIL": "t@t"}).stdout.strip()


def fake_bin(dirpath, name, script):
    """A stand-in CLI tool written in sh. On Windows, a .cmd shim runs it with Git's bash."""
    if os.name == "nt":
        (dirpath / f"{name}.sh").write_bytes(script.encode())
        bash = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Git", "bin", "bash.exe")
        (dirpath / f"{name}.cmd").write_text(f'@"{bash}" "%~dp0{name}.sh" %*\n')
        return dirpath / f"{name}.cmd"
    p = dirpath / name
    p.write_text("#!/bin/sh\n" + script)
    p.chmod(0o755)
    return p
