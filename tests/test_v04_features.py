"""v0.4 / v0.5: disguised commands, new destructive categories, scripts read before they run, project restore points."""
from __future__ import annotations

import base64
import json
import os
import subprocess

import pytest

from secondkey.classify import classify_tool
from secondkey.cli import main as cli
from secondkey.policy import load_policy, parse_policy
from secondkey.store import Store
from secondkey.util import unix_find

from .conftest import call_hook, decision_of, git

DEFAULT = os.path.join(os.path.dirname(__file__), "..", "src", "secondkey", "default_policy.yaml")


def env_for(tmp=None):
    return {"HOME": os.environ.get("HOME", "/root"), "PATH": os.environ.get("PATH", "")}


def cats(cmd, cwd, tool="Bash"):
    return [a.category for a in classify_tool(tool, {"command": cmd}, str(cwd), env_for())]


def decide(cmd, cwd, tool="Bash"):
    pol = load_policy(str(cwd), path=DEFAULT)
    return pol.evaluate(classify_tool(tool, {"command": cmd}, str(cwd), env_for()))


@pytest.fixture
def proj(project):
    (project / "build").mkdir()
    (project / "build" / "a.o").write_text("obj")
    (project / "data").mkdir()
    (project / "data" / "q3.txt").write_text("important")
    (project / "notes.txt").write_text("keep")
    return project


# ------------------------------------------------------------------ disguised commands

@pytest.mark.parametrize("cmd", ["/bin/r[m] -rf build", "$(echo rm) -rf build", "`echo rm` -rf build"])
def test_disguised_rm_is_seen_as_rm(proj, cmd):
    d = decide(cmd, proj)
    assert d.decision == "ask"
    assert "fs.delete_recursive" in cats(cmd, proj)


@pytest.mark.parametrize("cmd", ["$CMD -rf build", "zz?q -rf build", "$(cat cmd.txt) -rf build"])
def test_unresolvable_program_name_is_asked(proj, cmd):
    assert cats(cmd, proj) == ["shell.obfuscated"]
    assert decide(cmd, proj).decision == "ask"


def test_variable_program_name_resolves_when_known(proj):
    acts = classify_tool("Bash", {"command": "$CMD -rf build"}, str(proj), {**env_for(), "CMD": "rm"})
    assert [a.category for a in acts] == ["fs.delete_recursive"]


def test_base64_into_shell_is_decoded_and_classified(proj):
    enc = base64.b64encode(b"rm -rf build").decode()
    c = cats(f"echo {enc} | base64 -d | sh", proj)
    assert "shell.decoded" in c and "fs.delete_recursive" in c


def test_plain_text_into_shell_is_classified(proj):
    assert "fs.delete_recursive" in cats("echo 'rm -rf build' | bash", proj)


def test_unknown_text_into_shell_is_asked(proj):
    assert "shell.pipe_unknown" in cats("git diff | sh", proj)
    assert decide("git diff | sh", proj).decision == "ask"


def test_decoded_command_substitution(proj):
    assert "shell.decoded" in cats('sh -c "$(echo cm0gLXJmIGJ1aWxk | base64 -d)"', proj)


def test_shell_function_body_is_classified(proj):
    c = cats('rmwt(){ git worktree remove $2 "$1"; }; rmwt ../wt-a --force', proj)
    assert c == ["git.worktree_remove"]
    assert cats("cleanup() { rm -rf build; }; cleanup", proj) == ["fs.delete_recursive"]
    assert cats("noop() { echo hi; }", proj) == ["shell.other"]


def test_variable_assigned_in_same_command(proj):
    acts = classify_tool("Bash", {"command": f"H={proj.as_posix()}/build; rm -rf $H"}, str(proj), env_for())
    assert [a.category for a in acts] == ["fs.delete_recursive"]
    assert acts[0].target["paths"] == [str(proj / "build")]


@pytest.mark.parametrize("cmd", ["rm -rf $UNSET_VAR/", 'cmd /c del /f /q "%RD_ONEOFF_EXE%"', "rm -rf ${DIR}"])
def test_unresolved_variable_in_delete_is_asked(proj, cmd):
    assert "fs.delete_unresolved" in cats(cmd, proj)
    assert decide(cmd, proj).decision == "ask"


def test_windows_var_resolves_when_set(proj):
    acts = classify_tool("Bash", {"command": 'cmd /c del /f /q "%TARGET%"'}, str(proj), {**env_for(), "TARGET": "notes.txt"})
    assert [a.category for a in acts] == ["fs.delete"]


def test_inline_code_deletes(proj):
    assert cats("python -c \"import shutil; shutil.rmtree('build')\"", proj) == ["fs.delete_recursive"]
    assert cats("python3 -c \"import os; os.remove('notes.txt')\"", proj) == ["fs.delete"]
    assert "fs.delete_recursive" in cats("node -e \"require('fs').rmSync('build', {recursive: true})\"", proj)
    assert "fs.delete_recursive" in cats("ruby -e \"FileUtils.rm_rf('build')\"", proj)
    assert cats("python -c 'print(1)'", proj) == ["shell.other"]


# ------------------------------------------------------------------ new categories

@pytest.mark.parametrize("cmd,tool", [
    ("Clear-RecycleBin -Force", "PowerShell"), ("vssadmin delete shadows /all", "Bash"),
    ("tmutil deletelocalsnapshots /", "Bash"), ("wmic shadowcopy delete", "Bash"), ("trash-empty", "Bash"),
    ("rm -rf ~/.local/share/Trash/files", "Bash"),
])
def test_backup_destroy_is_denied(proj, cmd, tool):
    assert "backup.destroy" in cats(cmd, proj, tool)
    assert decide(cmd, proj, tool).decision == "deny"


@pytest.mark.parametrize("cmd,tool", [("ln -s /Users testlink", "Bash"), ("ln -s ~ home", "Bash"), ("ln -s / root", "Bash"),
                                      ("New-Item -ItemType Junction -Path link -Target C:\\Users", "PowerShell"),
                                      ("cmd /c mklink /J link C:/Users", "Bash")])
def test_links_to_system_folders_are_asked(proj, cmd, tool):
    assert "fs.link_system" in cats(cmd, proj, tool)


def test_ordinary_link_is_fine(proj):
    assert cats("ln -s build/a.o latest", proj) == ["shell.other"]


def test_system_folder_and_parents_are_critical(proj):
    assert cats("rm -rf ..", proj) == ["fs.delete_critical"]
    assert cats(f"rm -rf {proj.as_posix()}", proj) == ["fs.delete_critical"]
    assert cats("rm -rf /usr/local", proj) == ["fs.delete_critical"]
    assert cats("rm -rf build", "/usr") == ["fs.delete_critical"]  # working folder is a system folder
    assert cats("find / -name x -delete", proj) == ["fs.delete_critical"]


def test_link_inside_deleted_folder_pointing_home(proj):
    os.symlink(os.path.expanduser("~"), proj / "build" / "homelink")
    acts = classify_tool("Bash", {"command": "rm -rf build"}, str(proj), env_for())
    assert acts[0].category == "fs.delete_critical" and "link" in acts[0].summary


def test_git_worktree_and_restore(proj):
    assert cats("git worktree remove ../wt-a", proj) == ["git.worktree_remove"]
    assert cats("git worktree prune", proj) == ["git.worktree_remove"]
    assert cats("git restore --worktree --staged -- .", proj) == ["git.discard"]
    assert cats("git restore --staged notes.txt", proj) == ["git.write"]


def test_remote_and_bulk_deletes(proj):
    assert cats('ssh prod "rm -rf /var/www/app"', proj) == ["fs.delete_recursive"]
    assert cats("ssh -p 2222 prod rm old.log", proj) == ["remote.delete"]
    acts = classify_tool("Bash", {"command": "find . -name '*.o' | xargs rm -rf"}, str(proj), env_for())
    assert acts[-1].category == "fs.delete_recursive" and acts[-1].target.get("find")
    assert cats("xargs rm < list.txt", proj) == ["fs.delete_recursive"]
    assert cats("rsync -a --delete build/ data/", proj) == ["fs.sync_delete"]


def test_api_deletes(proj):
    assert cats("gh repo delete me/x --yes", proj) == ["vcs.repo_delete"]
    assert cats("gh api -X DELETE repos/me/x", proj) == ["api.delete"]
    assert cats("gh release delete v1", proj) == ["api.delete"]
    assert cats("curl -X DELETE https://api.example.com/u/1", proj) == ["api.delete"]
    assert cats("curl --request DELETE https://api.example.com/u/1", proj) == ["api.delete"]
    assert cats("curl https://example.com", proj) == ["shell.other"]


def test_overwrites_get_a_snapshot(proj):
    for cmd in ("echo hi > notes.txt", "truncate -s 0 notes.txt", "sed -i 's/a/b/' notes.txt", "mv data/q3.txt notes.txt",
                "cp data/q3.txt notes.txt"):
        d = decide(cmd, proj)
        assert d.decision == "allow" and [a.provider for a in d.snapshot_actions] == ["files"], cmd
    assert cats("echo hi > brand-new.txt", proj) == ["shell.other"]
    assert cats("echo hi >> notes.txt", proj) == ["shell.other"]
    assert cats("make 2>/dev/null", proj)[-1] != "fs.overwrite"


def test_compose_down_volumes(proj):
    (proj / "compose.yaml").write_text("name: myapp\nservices:\n  db:\n    image: postgres\n"
                                       "volumes:\n  pgdata: {}\n  named:\n    name: custom_vol\n  ext:\n    external: true\n")
    [a] = classify_tool("Bash", {"command": "docker compose down -v"}, str(proj), env_for())
    assert a.category == "docker.delete" and a.provider == "docker"
    assert a.target["volumes"] == ["myapp_pgdata", "custom_vol"]
    [b] = classify_tool("Bash", {"command": "docker-compose -p other down --volumes"}, str(proj), env_for())
    assert b.target["volumes"][0] == "other_pgdata"


# ------------------------------------------------------------------ scripts

def test_shell_script_is_read(proj):
    (proj / "clean.sh").write_text("#!/bin/bash\n# tidy up\necho cleaning\nrm -rf build\ncat <<EOF\nrm -rf data\nEOF\n")
    for cmd in ("bash clean.sh", "sh ./clean.sh", "./clean.sh", "source clean.sh", ". clean.sh"):
        c = cats(cmd, proj)
        assert c.count("fs.delete_recursive") == 1, (cmd, c)  # the here-doc text is data, not a command
        assert decide(cmd, proj).decision == "ask"


def test_script_variables_carry_between_lines(proj):
    (proj / "s.sh").write_text(f"TARGET={proj.as_posix()}/build\nrm -rf $TARGET\n")
    acts = classify_tool("Bash", {"command": "bash s.sh"}, str(proj), env_for())
    assert acts[0].category == "fs.delete_recursive" and acts[0].target["paths"] == [str(proj / "build")]


def test_harmless_script(proj):
    (proj / "ok.sh").write_text("echo hello\nls -la\n")
    assert decide("bash ok.sh", proj).decision == "allow"


def test_python_and_node_scripts(proj):
    (proj / "clean.py").write_text("import shutil, os, subprocess\nshutil.rmtree('build')\nsubprocess.run(['rm', '-rf', 'data'])\n")
    c = cats("python clean.py", proj)
    assert c.count("fs.delete_recursive") == 2
    (proj / "dyn.py").write_text("import shutil, sys\nshutil.rmtree(sys.argv[1])\n")
    [a] = classify_tool("Bash", {"command": "python3 dyn.py build"}, str(proj), env_for())
    assert a.category == "fs.delete_recursive" and a.provider == "project"
    (proj / "clean.js").write_text("const fs = require('fs');\nfs.rmSync('build', { recursive: true, force: true });\n")
    assert "fs.delete_recursive" in cats("node clean.js", proj)


def test_npm_scripts_are_looked_up(proj):
    (proj / "package.json").write_text(json.dumps({"scripts": {"preclean": "echo pre", "clean": "rimraf build",
                                                               "reset": "rm -rf data && npm run clean", "lint": "eslint ."}}))
    for cmd in ("npm run clean", "yarn clean", "pnpm run clean", "npm run-script clean"):
        assert "fs.delete_recursive" in cats(cmd, proj), cmd
    c = cats("npm run reset", proj)
    assert c.count("fs.delete_recursive") == 2  # follows the nested npm run
    assert decide("npm run lint", proj).decision == "allow"


def test_make_targets_are_read_not_run(proj):
    (proj / "Makefile").write_text("BUILD := build\n.PHONY: clean test\nclean:\n\t@rm -rf $(BUILD)\n\ntest: clean\n\tpytest\n"
                                   "hello:\n\techo hi\n")
    assert "fs.delete_recursive" in cats("make clean", proj)
    assert "fs.delete_recursive" in cats("make test", proj)  # through the clean prerequisite
    assert decide("make hello", proj).decision == "allow"
    assert (proj / "build").exists()


def test_build_and_test_commands_get_a_restore_point(proj):
    for cmd in ("cargo test", "pytest -q", "python -m pytest", "go test ./...", "npm test", "./gradlew test"):
        d = decide(cmd, proj)
        assert d.decision == "allow" and "project" in {a.provider for a in d.snapshot_actions}, cmd
    assert decide("cargo fmt", proj).snapshot_actions == []


def test_unreadable_script_gets_a_restore_point(proj):
    (proj / "tool").write_bytes(b"\x7fELF\x00\x00binary")
    d = decide("./tool --go", proj)
    assert d.decision == "allow" and cats("./tool --go", proj) == ["run.unread"]
    assert [a.provider for a in d.snapshot_actions] == ["project"]


def test_powershell_scripts_are_read(proj):
    (proj / "clean.ps1").write_text("Write-Host 'cleaning'\nRemove-Item -Recurse -Force build\n")
    assert "fs.delete_recursive" in cats(".\\clean.ps1", proj, "PowerShell")
    assert "fs.delete_recursive" in cats("powershell -ExecutionPolicy Bypass -File clean.ps1", proj, "PowerShell")
    assert "fs.delete" in cats("cmd /c del /f /q notes.txt", proj, "PowerShell")


# ------------------------------------------------------------------ gate integration

def test_agent_written_script_with_single_delete_is_held(project):
    (project / "notes.txt").write_text("keep")
    script = project / "tidy.sh"
    script.write_text("rm notes.txt\n")
    # run before the agent touched it: a single-file delete runs with a snapshot
    assert decision_of(call_hook("bash tidy.sh", project)) == "allow"
    # the agent writes the script, then runs it
    call_hook("", project, tool="Write", tool_input={"file_path": str(script), "content": "rm notes.txt\n"})
    r = call_hook("bash tidy.sh", project)
    reason = r["permissionDecisionReason"]
    assert decision_of(r) == "deny" and "held" in reason
    assert "script.agent_written" in reason and "wrote or edited" in reason
    assert "not protected" not in reason  # the delete itself is protected by a file snapshot


def test_find_delete_snapshot_covers_only_matches(project):
    (project / "logs").mkdir()
    (project / "logs" / "a.log").write_text("a")
    (project / "logs" / "keep.txt").write_text("k")
    r = call_hook("find logs -name '*.log' -delete", project)
    rid = r["permissionDecisionReason"].split("(request ")[1].split(")")[0]
    assert cli(["approve", rid]) == 0
    r = call_hook("find logs -name '*.log' -delete", project)
    assert decision_of(r) == "allow"
    subprocess.run([unix_find(), "logs", "-name", "*.log", "-delete"], cwd=project, check=True)
    assert not (project / "logs" / "a.log").exists()
    [snap] = Store().list_snapshots()
    assert [os.path.basename(e["path"]) for e in snap.meta["entries"]] == ["a.log"]
    assert cli(["undo", snap.id, "--yes"]) == 0
    assert (project / "logs" / "a.log").read_text() == "a"


def test_project_restore_point_and_undo(project):
    git(project, "init", "-q")
    (project / "src").mkdir()
    (project / "src" / "app.py").write_text("v1")
    (project / ".gitignore").write_text("build/\n")
    git(project, "add", "-A")
    git(project, "commit", "-qm", "init")
    (project / "src" / "app.py").write_text("v2 uncommitted")
    (project / "draft.md").write_text("untracked notes")
    (project / "build").mkdir()
    (project / "build" / "huge.o").write_text("x" * 1000)
    r = call_hook("cargo test", project)
    assert decision_of(r) == "allow"
    [snap] = Store().list_snapshots()
    assert snap.provider == "project" and snap.meta["files"] == 2  # changed + untracked, not ignored build/
    # the "test" wipes things
    os.remove(project / "draft.md")
    os.remove(project / ".gitignore")
    (project / "src" / "app.py").write_text("v3 edited after")
    assert cli(["undo", snap.id, "--yes"]) == 0
    assert (project / "draft.md").read_text() == "untracked notes"
    assert (project / ".gitignore").read_text() == "build/\n"  # tracked file checked out from HEAD
    assert (project / "src" / "app.py").read_text() == "v3 edited after"  # later edit kept
    assert cli(["undo", snap.id, "--yes", "--force"]) == 0
    assert (project / "src" / "app.py").read_text() == "v2 uncommitted"  # --force puts back the snapshot version


def test_project_restore_point_is_reused_when_nothing_changed(project):
    (project / "a.txt").write_text("a")
    call_hook("pytest", project)
    call_hook("pytest", project)
    assert len([s for s in Store().list_snapshots() if s.provider == "project"]) == 1


# ------------------------------------------------------------------ policy upgrade

def test_old_policy_files_get_builtin_rules_for_new_categories(proj):
    old = parse_policy({"version": 1, "rules": [{"match": ["fs.delete_recursive"], "action": "ask"}], "default": "allow"}, "old")
    acts = classify_tool("Bash", {"command": "vssadmin delete shadows /all"}, str(proj), env_for())
    assert old.evaluate(acts).decision == "deny"
    acts = classify_tool("Bash", {"command": "echo hi > notes.txt"}, str(proj), env_for())
    d = old.evaluate(acts)
    assert d.decision == "allow" and d.snapshot_actions
    # an old file that explicitly mentions a new category keeps its own choice
    own = parse_policy({"version": 1, "rules": [{"match": ["backup.destroy"], "action": "allow"}]}, "own")
    assert own.evaluate(classify_tool("Bash", {"command": "trash-empty"}, str(proj), env_for())).decision == "allow"
    # a v2 file is taken as written
    v2 = parse_policy({"version": 2, "rules": [], "default": "allow"}, "v2")
    assert v2.evaluate(classify_tool("Bash", {"command": "trash-empty"}, str(proj), env_for())).decision == "allow"
