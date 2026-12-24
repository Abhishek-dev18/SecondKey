"""0.4.2: the preview before an undo, and uninstall."""
from __future__ import annotations

import gc
import json
import os
from pathlib import Path

import pytest

from secondkey import audit
from secondkey.cli import main as cli
from secondkey.store import Store
from secondkey.util import home

from .conftest import call_hook, decision_of, git


def snapshot_of(cmd, project):
    if decision_of(call_hook(cmd, project)) == "deny":
        assert cli(["approve"]) == 0
        assert decision_of(call_hook(cmd, project)) == "allow"
    return Store().list_snapshots()[0]


@pytest.fixture
def answer(monkeypatch):
    def set_answer(text):
        monkeypatch.setattr("sys.stdin", type("Tty", (), {"isatty": lambda self: True})())
        monkeypatch.setattr("builtins.input", lambda prompt="": print(prompt) or text)
    return set_answer


# ------------------------------------------------------------------ undo preview

def make_data(project):
    d = project / "data"
    d.mkdir()
    (d / "gone.txt").write_text("gone\n")
    (d / "edited.txt").write_text("one\ntwo\n")
    (d / "same.txt").write_text("same\n")
    return d


def test_preview_and_merge(project, capsys, answer):
    d = make_data(project)
    snap = snapshot_of("rm -rf data", project)
    (d / "gone.txt").unlink()
    (d / "edited.txt").write_text("one\nTWO\n")
    (d / "newer.txt").write_text("written after the snapshot")
    capsys.readouterr()

    assert cli(["-C", str(project), "undo", snap.id, "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "1 missing, will come back" in out and "gone.txt" in out
    assert "1 changed since the snapshot, will be OVERWRITTEN" in out
    assert "-TWO" in out and "+two" in out
    assert "same.txt" not in out and "newer.txt" not in out
    assert not (d / "gone.txt").exists()  # a dry run touches nothing

    answer("n")
    cli(["undo", snap.id])
    assert (d / "edited.txt").read_text() == "one\nTWO\n"

    assert cli(["undo", snap.id, "--yes"]) == 1  # unattended: an edit is never overwritten without --force
    assert not (d / "gone.txt").exists()         # and nothing is half restored

    answer("y")
    assert cli(["undo", snap.id]) == 0
    assert "overwriting the changed files above" in capsys.readouterr().out
    assert (d / "edited.txt").read_text() == "one\ntwo\n" and (d / "gone.txt").exists()
    assert (d / "newer.txt").read_text() == "written after the snapshot"  # used to be deleted


def test_overwrite_undo(project, capsys):
    (project / "notes.txt").write_text("before\n")
    snap = snapshot_of("echo after > notes.txt", project)
    (project / "notes.txt").write_text("after\n")
    capsys.readouterr()
    assert cli(["undo", snap.id, "--yes", "--force"]) == 0
    out = capsys.readouterr().out
    assert "-after" in out and "+before" in out
    assert (project / "notes.txt").read_text() == "before\n"


def test_folder_where_a_file_was_is_not_destroyed(project):
    (project / "thing").write_text("file")
    snap = snapshot_of("rm thing", project)
    (project / "thing").unlink()
    (project / "thing").mkdir()
    (project / "thing" / "new.txt").write_text("precious")
    assert cli(["undo", snap.id, "--yes", "--force"]) == 1
    assert (project / "thing" / "new.txt").read_text() == "precious"


def test_preview_hides_secrets_and_escape_codes(project, capsys):
    d = project / "conf"
    d.mkdir()
    (d / "app.env").write_text("TOKEN=old-secret\n")
    (d / "evil.txt").write_text("\x1b]0;pwned\x07hello\n")
    snap = snapshot_of("git worktree remove conf", project)
    (d / "app.env").write_text("TOKEN=new-secret\n")
    (d / "evil.txt").write_text("plain\n")
    capsys.readouterr()
    cli(["undo", snap.id, "--dry-run", "--diff"])
    out = capsys.readouterr().out
    assert "app.env" in out and "secrets file" in out and "-secret" not in out
    assert "hello" in out and "\x1b]0" not in out and "\x07" not in out


def test_long_diff_is_cut_unless_asked(project, capsys):
    (project / "big.txt").write_text("".join(f"line {i}\n" for i in range(200)))
    snap = snapshot_of("truncate -s 0 big.txt", project)
    (project / "big.txt").write_text("")
    capsys.readouterr()
    cli(["undo", snap.id, "--dry-run"])
    out = capsys.readouterr().out
    assert "more lines" in out and "line 199" not in out
    cli(["undo", snap.id, "--dry-run", "--diff"])
    assert "line 199" in capsys.readouterr().out


def test_git_reset_preview(project, capsys):
    git(project, "init", "-q")
    (project / "a.py").write_text("v1\n")
    (project / ".env").write_text("KEY=1\n")
    git(project, "add", "-A")
    git(project, "commit", "-qm", "init")
    (project / "a.py").write_text("v2 uncommitted\n")
    (project / ".env").write_text("KEY=hunter2\n")
    snap = snapshot_of("git reset --hard", project)
    git(project, "reset", "-q", "--hard")
    git(project, "commit", "-q", "--allow-empty", "-m", "later work")
    capsys.readouterr()
    assert cli(["undo", snap.id, "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "-v1" in out and "+v2 uncommitted" in out
    assert "later work" in out and "hunter2" not in out


# ------------------------------------------------------------------ uninstall

def init(project, *args):
    (project / ".git").mkdir(parents=True, exist_ok=True)
    assert cli(["-C", str(project), "init", *args]) == 0


def test_uninstall_everywhere_keeps_other_settings(tmp_path, capsys):
    one, two, three = tmp_path / "one", tmp_path / "two", tmp_path / "three"
    init(one)
    three.mkdir()
    settings = two / ".claude" / "settings.json"
    settings.parent.mkdir(parents=True)
    other = {"type": "command", "command": "prettier --write"}
    settings.write_text(json.dumps({"model": "x", "hooks": {"PreToolUse": [{"matcher": "Edit", "hooks": [other]}], "Stop": []}}))
    init(two, "--agent", "claude-code", "--agent", "cursor")
    init(one, "--scope", "user")
    capsys.readouterr()

    assert cli(["-C", str(three), "uninstall", "--dry-run"]) == 0
    assert capsys.readouterr().out.count("remove hook") == 4
    assert cli(["-C", str(three), "uninstall"]) == 1  # no terminal and no --yes
    assert (one / ".claude" / "settings.json").exists()

    assert cli(["-C", str(three), "uninstall", "--yes"]) == 0
    out = capsys.readouterr().out
    assert "no hooks left" in out and "uninstall secondkey" in out
    assert not (one / ".claude").exists() and not (two / ".cursor").exists()  # init had created these
    assert json.loads(settings.read_text()) == {"model": "x", "hooks": {"PreToolUse": [{"matcher": "Edit", "hooks": [other]}], "Stop": []}}
    assert not (Path.home() / ".claude" / "settings.json").exists()
    assert (one / ".secondkey" / "policy.yaml").exists() and (home() / "audit.jsonl").exists()
    assert list(audit.entries())[-1]["event"] == "uninstall"
    assert cli(["log", "--verify"]) == 0


def test_uninstall_finds_projects_from_the_audit_log(tmp_path):
    """Installs older than 0.4.2 have no projects.json."""
    proj = tmp_path / "old"
    (proj / "sub").mkdir(parents=True)
    init(proj)
    (home() / "projects.json").unlink()
    call_hook("rm -rf nothing", proj / "sub")
    assert cli(["-C", str(tmp_path), "uninstall", "--yes"]) == 0
    assert not (proj / ".claude" / "settings.json").exists()


def test_uninstall_here(tmp_path):
    one, two = tmp_path / "one", tmp_path / "two"
    init(one)
    init(two)
    assert cli(["-C", str(one), "uninstall", "--here", "--yes"]) == 0
    assert not (one / ".claude" / "settings.json").exists() and (two / ".claude" / "settings.json").exists()
    assert cli(["-C", str(one), "uninstall", "--here", "--purge", "--yes"]) == 2


def test_uninstall_reports_what_it_cannot_fix(project, capsys):
    f = project / ".claude" / "settings.json"
    f.parent.mkdir()
    f.write_text('{"hooks": [ secondkey hook claude-code')
    assert cli(["-C", str(project), "uninstall", "--yes"]) == 1
    out = capsys.readouterr().out
    assert "Left behind" in out and "isn't valid JSON" in out
    assert "secondkey" in f.read_text()


def test_purge_deletes_only_secondkeys_files(project, capsys):
    git(project, "init", "-q")
    (project / "a.txt").write_text("a")
    git(project, "add", "-A")
    git(project, "commit", "-qm", "init")
    init(project)
    snapshot_of("git reset --hard", project)
    assert "refs/secondkey" in git(project, "for-each-ref")
    (home() / "mine.txt").write_text("not SecondKey's")
    capsys.readouterr()
    gc.collect()  # the calls above ran in this process; Windows can't delete a database that is still open
    assert cli(["-C", str(project), "uninstall", "--purge", "--yes"]) == 1
    assert "mine.txt" in capsys.readouterr().out
    assert os.listdir(home()) == ["mine.txt"]
    assert "refs/secondkey" not in git(project, "for-each-ref")
    assert not (project / ".secondkey").exists() and (project / "a.txt").exists()


def test_agent_cannot_uninstall(project):
    assert decision_of(call_hook("secondkey uninstall --yes", project)) == "deny"
