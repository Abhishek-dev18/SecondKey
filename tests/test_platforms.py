"""Things that differ between Linux, macOS and Windows."""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from secondkey import audit
from secondkey.classify import classify_tool, is_secret_path, protected_path
from secondkey.cli import main as cli
from secondkey.store import Store
from secondkey.util import rel, to_native, which

from .conftest import call_hook, decision_of, git

windows = pytest.mark.skipif(os.name != "nt", reason="Windows only")


@pytest.mark.parametrize("path,expected", [
    ("/c/Users/me/x", "C:/Users/me/x"), ("/d", "D:/"), ("/cygdrive/c/x", "C:/x"),
    ("/usr/bin", "/usr/bin"), ("build", "build"), ("C:/x", "C:/x"),
])
def test_git_bash_paths(path, expected):
    assert to_native(path, windows=True) == expected
    assert to_native(path, windows=False) == path


def _bash_path(p) -> str:
    """How Git Bash spells a Windows path."""
    s = p.as_posix()
    return f"/{s[0].lower()}{s[2:]}" if os.name == "nt" else s


def test_delete_by_absolute_path_is_snapshotted_and_undone(project):
    (project / "data").mkdir()
    (project / "data" / "a.txt").write_text("alpha")
    cmd = f"rm -rf {_bash_path(project)}/data"
    assert decision_of(call_hook(cmd, project)) == "deny"
    assert cli(["approve"]) == 0
    assert decision_of(call_hook(cmd, project)) == "allow"
    [snap] = Store().list_snapshots()
    (project / "data" / "a.txt").unlink()
    (project / "data").rmdir()
    assert cli(["undo", snap.id, "--yes"]) == 0
    assert (project / "data" / "a.txt").read_text() == "alpha"


def test_absolute_project_path_is_critical(project):
    [a] = classify_tool("Bash", {"command": f"rm -rf {_bash_path(project)}"}, str(project), {})
    assert a.category == "fs.delete_critical"


def test_script_run_by_absolute_path_is_read(project):
    (project / "build").mkdir()
    (project / "clean.sh").write_text("rm -rf build\n")
    [a] = classify_tool("Bash", {"command": f"{_bash_path(project)}/clean.sh"}, str(project), {})
    assert a.category == "fs.delete_recursive"


@pytest.mark.parametrize("name", ["r\u00e9sum\u00e9.txt", "\u0939\u093f\u0928\u094d\u0926\u0940.txt", "two words.txt"])
def test_git_clean_keeps_unusual_names(tmp_path, name):
    git(tmp_path, "init", "-q")
    (tmp_path / "f.txt").write_text("x")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-qm", "init")
    (tmp_path / name).write_text("draft", encoding="utf-8")
    assert decision_of(call_hook("git clean -f", tmp_path)) == "deny"
    assert cli(["approve"]) == 0
    assert decision_of(call_hook("git clean -f", tmp_path)) == "allow"
    [snap] = Store().list_snapshots()
    (tmp_path / name).unlink()
    assert cli(["undo", snap.id, "--yes"]) == 0
    assert (tmp_path / name).read_text(encoding="utf-8") == "draft"


def test_real_hook_process_reads_utf8(project, sk_home):
    """Through a real process, so the platform's own stdin encoding is in play."""
    (project / "r\u00e9sum\u00e9.txt").write_text("cv", encoding="utf-8")
    payload = {"cwd": str(project), "hook_event_name": "PreToolUse", "tool_name": "Bash",
               "tool_input": {"command": "rm r\u00e9sum\u00e9.txt"}}
    out = subprocess.run([sys.executable, "-m", "secondkey", "hook", "claude-code"],
                         input=json.dumps(payload, ensure_ascii=False).encode("utf-8"), capture_output=True, timeout=60)
    assert out.returncode == 0, out.stderr
    [snap] = Store().list_snapshots()
    assert snap.meta["entries"][0]["path"].endswith("r\u00e9sum\u00e9.txt")


def test_init_keeps_non_english_settings(project):
    (project / ".git").mkdir()
    settings = project / ".claude" / "settings.json"
    settings.parent.mkdir()
    settings.write_text('\ufeff{"note": "caf\u00e9"}', encoding="utf-8")  # with the BOM PowerShell adds
    assert cli(["-C", str(project), "init"]) == 0
    assert json.loads(settings.read_text(encoding="utf-8"))["note"] == "caf\u00e9"


def test_parallel_writers_keep_the_audit_chain(sk_home):
    code = "from secondkey import audit\nfor i in range(15): audit.record('t', i=i)"
    procs = [subprocess.Popen([sys.executable, "-c", code]) for _ in range(4)]
    assert [p.wait(60) for p in procs] == [0] * 4
    assert len(list(audit.entries())) == 60
    assert cli(["log", "--verify"]) == 0


def test_guards_ignore_case():
    assert protected_path(".Claude/Settings.json") and protected_path(".SECONDKEY/policy.yaml")
    assert is_secret_path(".ENV") and not is_secret_path(".env.example")


@windows
def test_programs_are_never_taken_from_the_project_folder(project, monkeypatch):
    (project / "git.cmd").write_text("@echo planted\n")
    monkeypatch.chdir(project)
    assert "planted" not in subprocess.run([which("git"), "--version"], capture_output=True, text=True).stdout
    assert os.path.dirname(which("git")) != str(project)


@windows
def test_paths_on_another_drive():
    assert rel("D:\\x", "C:\\y") == "D:\\x"


@windows
def test_junction_to_home_is_caught(project):
    (project / "build").mkdir()
    subprocess.run(["cmd", "/c", "mklink", "/J", str(project / "build" / "link"), os.path.expanduser("~")], check=True)
    [a] = classify_tool("PowerShell", {"command": "Remove-Item -Recurse -Force build"}, str(project), {})
    assert a.category == "fs.delete_critical"


@windows
def test_cmd_delete_keeps_backslashes(project):
    (project / "data").mkdir()
    for cmd in (f'cmd /c "rd /s /q {project}\\data"', f"rd /s /q {project}\\data"):
        [a] = classify_tool("Bash", {"command": cmd}, str(project), {})
        assert a.category == "fs.delete_recursive" and a.target["paths"] == [str(project / "data")], cmd
