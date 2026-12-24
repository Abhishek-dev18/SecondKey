"""secondkey command-line interface."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from . import __version__, audit, gate
from . import snapshots as snapmod
from .classify import classify_tool
from .policy import PolicyError, default_policy_text, load_policy
from .store import Store
from .uninstall import cmd_uninstall, remember_project
from .snapshots.changes import printable, unified
from .util import home, rel, whoami

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def orange(t: str) -> str: return c(t, "38;5;208")
def green(t: str) -> str: return c(t, "32")
def red(t: str) -> str: return c(t, "31")
def dim(t: str) -> str: return c(t, "2")
def bold(t: str) -> str: return c(t, "1")


DECISION_COLOR = {"allow": green, "ask": orange, "deny": red}


def ago(ts: float | None) -> str:
    if not ts:
        return "-"
    s = int(dt.datetime.now().timestamp() - ts)
    if s < 60:
        return f"{s}s ago"
    if s < 3600:
        return f"{s // 60}m ago"
    if s < 86400:
        return f"{s // 3600}h ago"
    return dt.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")


def project_root(start: str) -> Path:
    d = Path(start).resolve()
    for p in [d, *d.parents]:
        if (p / ".git").exists():
            return p
    return d


# ------------------------------------------------------------------ init

HOOK_MARK = "secondkey hook claude-code"
_HOOK_RE = re.compile(r"secondkey(?:\.exe)?\\?[\"']?\s+hook\s+(claude-code|cursor)\b", re.I)


def hook_installed(path: Path, agent: str) -> bool:
    """Read an agent's hook config as JSON and look for our hook command."""
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig") or "{}")
    except (OSError, json.JSONDecodeError):
        return False
    groups = (data.get("hooks") or {}).values()
    for entries in groups:
        for e in entries or []:
            cmds = [h.get("command", "") for h in e.get("hooks", [])] if "hooks" in e else [e.get("command", "")]
            if any(is_secondkey_hook(c, agent) for c in cmds):
                return True
    return False


def is_secondkey_hook(command: str, agent: str) -> bool:
    """Recognise our hook however the path was written (secondkey, secondkey.EXE, quoted, python -m)."""
    m = _HOOK_RE.search(str(command or ""))
    return bool(m and m.group(1).lower() == agent)


def hook_command(agent: str) -> str:
    """The command an agent should run for the hook.

    On Windows, paths are written with forward slashes and double quotes, which work
    in Git Bash (what Claude Code uses on Windows), cmd.exe and PowerShell alike.
    """
    exe = shutil.which("secondkey")
    if os.name == "nt":
        if exe:
            return f'"{exe.replace(os.sep, "/")}" hook {agent}'
        return f'"{sys.executable.replace(os.sep, "/")}" -m secondkey hook {agent}'
    if exe:
        return f"{shlex.quote(exe)} hook {agent}"
    return f"{shlex.quote(sys.executable)} -m secondkey hook {agent}"


def install_claude_hook(settings_path: Path) -> str:
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    data: dict[str, Any] = {}
    if settings_path.exists():
        try:
            data = json.loads(settings_path.read_text(encoding="utf-8-sig") or "{}")
        except json.JSONDecodeError as e:
            raise SystemExit(f"{settings_path} is not valid JSON ({e}); fix it and re-run init.")
    hooks = data.setdefault("hooks", {})
    pre = hooks.setdefault("PreToolUse", [])
    command = hook_command("claude-code")
    status = None
    for group in pre:
        for h in group.get("hooks", []):
            if is_secondkey_hook(h.get("command", ""), "claude-code"):
                if h.get("command") == command:
                    status = status or "already installed"
                else:
                    h["command"] = command  # repair an old or mis-quoted path
                    status = "updated"
    if status == "already installed":
        return status
    if status is None:
        pre.append({"matcher": "*", "hooks": [{"type": "command", "command": command, "timeout": 900}]})
        status = "installed"
    tmp = settings_path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(settings_path)
    return status


CURSOR_EVENTS = ("beforeShellExecution", "beforeReadFile", "beforeMCPExecution")


def install_cursor_hook(hooks_path: Path) -> str:
    hooks_path.parent.mkdir(parents=True, exist_ok=True)
    data: dict[str, Any] = {"version": 1, "hooks": {}}
    if hooks_path.exists():
        try:
            data = json.loads(hooks_path.read_text(encoding="utf-8-sig") or "{}")
        except json.JSONDecodeError as e:
            raise SystemExit(f"{hooks_path} is not valid JSON ({e}); fix it and re-run init.")
    data.setdefault("version", 1)
    hooks = data.setdefault("hooks", {})
    command = hook_command("cursor")
    added = 0
    for ev in CURSOR_EVENTS:
        entries = hooks.setdefault(ev, [])
        mine = [e for e in entries if is_secondkey_hook(e.get("command", ""), "cursor")]
        for e in mine:
            if e.get("command") != command:
                e["command"] = command
                added += 1
        if not mine:
            entries.append({"command": command, "timeout": 900})
            added += 1
    tmp = hooks_path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(hooks_path)
    return "installed" if added else "already installed"


def cmd_init(a: argparse.Namespace) -> int:
    root = project_root(a.cwd)
    if a.scope == "user":
        policy_path, settings = home() / "policy.yaml", Path.home() / ".claude" / "settings.json"
        cursor_hooks = Path.home() / ".cursor" / "hooks.json"
    else:
        policy_path, settings = root / ".secondkey" / "policy.yaml", root / ".claude" / "settings.json"
        cursor_hooks = root / ".cursor" / "hooks.json"
    policy_path.parent.mkdir(parents=True, exist_ok=True)
    if policy_path.exists() and not a.force:
        print(f"policy     {policy_path} {dim('(kept existing; --force to overwrite)')}")
    else:
        text = default_policy_text()
        if a.via_agent:
            text = text.replace("via: secondkey", "via: agent")
        policy_path.write_text(text, encoding="utf-8")
        print(f"policy     {policy_path} {green('written')}")
    if not a.no_hook:
        agents = a.agent or ["claude-code"]
        if "claude-code" in agents:
            print(f"hook       {settings} {green(install_claude_hook(settings))}")
        if "cursor" in agents:
            print(f"hook       {cursor_hooks} {green(install_cursor_hook(cursor_hooks))}")
        remember_project(root)
    print(f"state      {home()}")
    print()
    print("Next: start Claude Code in this project. Try asking it to run")
    example = 'psql $DB -c "DROP TABLE x"'
    print(f"  {bold('rm -rf ./some-folder')}  or  {bold(example)}")
    print(f"and approve with {bold('secondkey pending')} / {bold('secondkey approve <id>')}.")
    preview = 'secondkey check "<command>"'
    print(f"Preview any command first: {bold(preview)}")
    return 0


# ------------------------------------------------------------------ check / exec / hook

def cmd_check(a: argparse.Namespace) -> int:
    command = " ".join(a.command)
    policy = load_policy(a.cwd, a.policy)
    tool_input = json.loads(command) if a.tool != "Bash" else {"command": command}
    actions = classify_tool(a.tool, tool_input, a.cwd)
    decision = policy.evaluate(actions)
    impact, problems = ([], [])
    if decision.decision != "deny" and decision.snapshot_actions and not a.no_probe:
        impact, problems = snapmod.plan(decision.snapshot_actions, policy)
    if a.json:
        print(json.dumps({"decision": decision.decision, "reason": decision.reason, "policy": policy.source,
                          "actions": [{**v.action.to_dict(), "decision": v.decision, "snapshot": v.snapshot, "rule": v.rule}
                                      for v in decision.verdicts], "impact": impact, "not_protected": problems}, indent=2))
        return 0
    color = DECISION_COLOR[decision.decision]
    print(f"{bold(color(decision.decision.upper()))}  {dim('policy: ' + policy.source)}")
    for v in decision.verdicts:
        snap = " + snapshot" if v.snapshot and v.decision != "deny" else ""
        print(f"  {DECISION_COLOR[v.decision](v.decision):>5}{snap}  {v.action.category:<24} {v.action.summary}")
    for line in impact:
        print(f"  impact   {line}")
    for p in problems:
        print(f"  {orange('not protected')}  {p}")
    return 0


def cmd_exec(a: argparse.Namespace) -> int:
    command = " ".join(a.command) if len(a.command) > 1 else (a.command[0] if a.command else "")
    if not command:
        print("usage: secondkey exec -- <command>", file=sys.stderr)
        return 2
    policy = load_policy(a.cwd, a.policy)
    wait = a.wait if a.wait is not None else max(policy.wait_seconds, 300.0)
    if wait > 0 and sys.stderr.isatty():
        print(dim(f"secondkey: checking… (waiting up to {int(wait)}s if approval is needed)"), file=sys.stderr)
    result = gate.evaluate(source="exec", tool="Bash", tool_input={"command": command}, cwd=a.cwd, policy=policy,
                           wait=wait, native_ask=False)
    if result.outcome == "deny":
        print(red(result.message), file=sys.stderr)
        return 126
    if result.outcome == "held":
        print(orange(result.message), file=sys.stderr)
        return 3
    if result.message:
        print(dim(result.message), file=sys.stderr)
    return subprocess.run(command, shell=True, cwd=a.cwd).returncode


def cmd_hook(a: argparse.Namespace) -> int:
    if a.agent == "cursor":
        from .hooks import cursor
        return cursor.main()
    from .hooks import claude_code
    return claude_code.main()


# ------------------------------------------------------------------ requests

def _print_request(r: Any, verbose: bool = False) -> None:
    status_color = {"pending": orange, "approved": green, "executed": green, "denied": red}.get(r.status, dim)
    print(f"{bold(r.id)}  {status_color(r.status)}  {dim(ago(r.created))}  {dim(r.source)}  {dim(r.cwd)}")
    print(f"  {r.command if verbose else r.command[:200]}")
    if r.reason:
        print(f"  {dim('why:')} {r.reason}")
    for i in r.impact:
        print(f"  {dim('impact:')} {i}")
    if r.decided_by:
        print(f"  {dim('decided by')} {r.decided_by} {dim(ago(r.decided_at))}")
    if r.snapshot_ids:
        print(f"  {dim('snapshots:')} {' '.join(r.snapshot_ids)}")


def cmd_pending(a: argparse.Namespace) -> int:
    store = Store()
    reqs = store.list_requests(None if a.all else "pending", a.limit)
    if not reqs:
        print("No requests waiting for approval." if not a.all else "No requests yet.")
        return 0
    for r in reqs:
        _print_request(r)
        print()
    if not a.all:
        hint = "secondkey approve" if len(reqs) == 1 else "secondkey approve <id>  (or --last)"
        print(dim(f"approve: {hint}    deny: {hint.replace('approve', 'deny')}"))
    return 0


def cmd_show(a: argparse.Namespace) -> int:
    r = Store().get_request(a.id)
    if not r:
        print(f"no request {a.id}", file=sys.stderr)
        return 1
    _print_request(r, verbose=True)
    return 0


def _pick_request(store: Store, rid: str | None, last: bool, verb: str):
    """Find the request to decide: an explicit id (with or without the req_ prefix), the newest
    pending one with --last, or the only pending one when no id is given."""
    if rid:
        r = store.get_request(rid) or (store.get_request("req_" + rid) if not rid.startswith("req_") else None)
        if not r:
            print(f"no request {rid}. See {bold('secondkey pending')}.", file=sys.stderr)
        return r
    pending = store.list_requests("pending", 50)
    if not pending:
        print("No requests waiting for approval.", file=sys.stderr)
        return None
    if last or len(pending) == 1:
        r = pending[0]
        print(f"{dim(verb)} {bold(r.id)}  {r.command[:100]}")
        return r
    print(f"{len(pending)} requests are waiting. Pick one:", file=sys.stderr)
    for r in pending[:10]:
        print(f"  {r.id}  {r.command[:80]}", file=sys.stderr)
    print(f"Run {bold(f'secondkey {verb} <id>')}, or {bold(f'secondkey {verb} --last')} for the newest.", file=sys.stderr)
    return None


def _decide(a: argparse.Namespace, approve: bool) -> int:
    store = Store()
    r = _pick_request(store, a.id, a.last, "approve" if approve else "deny")
    if not r:
        return 1
    policy = load_policy(r.cwd)
    by = a.by or whoami()
    try:
        r = store.decide(r.id, approve, by, policy.ttl_seconds, skip_snapshot=getattr(a, "no_snapshot", False))
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return 1
    audit.record("approve" if approve else "reject", request=r.id, by=by, command=r.command[:2000], cwd=r.cwd,
                 without_snapshot=r.skip_snapshot)
    if approve:
        mins = int(policy.ttl_seconds // 60)
        print(f"{green('approved')} {r.id} by {by}. The agent can now retry the exact same command (valid {mins} min).")
        if r.skip_snapshot:
            print(orange("No restore point will be taken for this one."))
    else:
        print(f"{red('denied')} {r.id} by {by}. The agent will be told not to retry.")
    return 0


# ------------------------------------------------------------------ log / snapshots / undo

def cmd_log(a: argparse.Namespace) -> int:
    if a.verify:
        ok, n, msg = audit.verify()
        print((green("OK ") if ok else red("TAMPERED ")) + msg)
        return 0 if ok else 1
    rows = list(audit.entries())[-a.limit:]
    if a.json:
        for e in rows:
            print(json.dumps(e))
        return 0
    if not rows:
        print("Audit log is empty.")
        return 0
    color = {"deny": red, "reject": red, "hold": orange, "approve": green, "run_approved": green, "restore": green,
             "allow": dim, "snapshot_failed": red, "ask_agent_prompt": orange}
    for e in rows:
        when = dt.datetime.fromtimestamp(e["ts"]).strftime("%m-%d %H:%M:%S")
        ev = color.get(e["event"], str)(f"{e['event']:<14}")
        detail = e.get("command") or e.get("snapshot") or ""
        extra = []
        if e.get("request"):
            extra.append(e["request"])
        if e.get("by") or e.get("approved_by"):
            extra.append("by " + str(e.get("by") or e.get("approved_by")))
        if e.get("snapshots"):
            extra.append("snap " + ",".join(e["snapshots"]))
        print(f"{dim(when)}  {ev} {detail[:90]}  {dim(' · '.join(extra))}")
    return 0


def cmd_snapshots(a: argparse.Namespace) -> int:
    snaps = Store().list_snapshots(a.limit)
    if not snaps:
        print("No snapshots yet.")
        return 0
    for s in snaps:
        status = green(s.status) if s.status == "ok" else dim(s.status)
        if s.status == "pruned" and not a.all:
            continue
        print(f"{bold(s.id)}  {status:<8} {dim(ago(s.created)):<10} {s.provider:<9} {s.label}"
              + (f" {dim('(' + s.request_id + ')')}" if s.request_id else ""))
    return 0


def _shown(path: str, cwd: str) -> str:
    r = rel(path, cwd)
    return printable(path if r.startswith("..") else r)


def _print_diff_lines(lines: list[str], limit: int | None) -> bool:
    """Print a coloured diff; True if it was cut short."""
    for ln in lines if limit is None else lines[:limit]:
        color = green if ln.startswith("+") else red if ln.startswith("-") else dim if ln.startswith(("@@", "diff ")) else str
        print("    " + color(ln))
    return limit is not None and len(lines) > limit


def _preview_undo(s, a: argparse.Namespace) -> bool:
    """Show how things would change. True if files edited since the snapshot would be overwritten."""
    try:
        found, extra = snapmod.changes(s), snapmod.diff_text(s)
    except Exception as e:  # noqa: BLE001 - a preview problem must not stop the undo
        print(f"  {orange('no preview')}: {printable(str(e))[:200]}")
        return False
    lines = list(extra)
    changed = [ch for ch in found or [] if ch.kind == "change"]
    asks = snapmod.PROVIDERS[s.provider].confirm_overwrites or s.meta.get("category") == "git.clean"
    if found is not None:
        added = [ch for ch in found if ch.kind == "add"]
        if not found:
            print("  nothing to change: everything is already as it was in the snapshot")
        keeps = bool(changed) and not asks and not a.force
        for title, group, color in ((f"{len(added)} missing, will come back", added, green),
                                    (f"{len(changed)} changed since the snapshot, " +
                                     ("will be KEPT as they are (--force to overwrite)" if keeps else "will be OVERWRITTEN"), changed, orange)):
            if not group:
                continue
            print(f"  {title}:")
            shown = group if a.diff else group[:10]
            for ch in shown:
                print(f"    {color('+' if ch.kind == 'add' else '~')} {_shown(ch.path, a.cwd)}" + (dim(f"  ({printable(ch.note)})") if ch.note else ""))
            if len(group) > len(shown):
                print(dim(f"    ... and {len(group) - len(shown)} more (--diff shows all)"))
        for ch in changed:
            lines += unified(ch, _shown(ch.path, a.cwd))
    if lines:
        print(f"  what changes ({red('- now')}, {green('+ after undo')}):")
        if _print_diff_lines(lines, None if a.diff else 40):
            print(dim(f"    ... {len(lines) - 40} more lines (secondkey undo {s.id} --dry-run --diff)"))
    return bool(changed) and asks


def cmd_undo(a: argparse.Namespace) -> int:
    store = Store()
    if a.id.startswith("req_"):
        snaps = store.snapshots_for(a.id)
        if not snaps:
            print(f"request {a.id} has no snapshots", file=sys.stderr)
            return 1
    else:
        s = store.get_snapshot(a.id)
        if not s:
            print(f"no snapshot {a.id}", file=sys.stderr)
            return 1
        snaps = [s]
    rc = 0
    for s in snaps:
        if s.status == "pruned":
            print(f"{s.id} was pruned (older than the retention window); its files are gone.")
            rc = 1
            continue
        if s.status == "restored" and not a.force:
            print(f"{s.id} was already restored {ago(s.restored_at)} by {s.restored_by}; use --force to restore again.")
            continue
        print(f"{bold(s.id)}  {s.provider}  {s.label}")
        try:
            plan = snapmod.describe(s, a.mode)
        except Exception as e:  # noqa: BLE001
            plan = [f"(couldn't describe: {e})"]
        for line in plan:
            print(f"  will: {line}")
        overwrites = _preview_undo(s, a)
        if a.dry_run:
            continue
        if not a.yes:
            if not sys.stdin.isatty():
                print("refusing to restore without confirmation; pass --yes", file=sys.stderr)
                return 1
            question = "Restore, overwriting the changed files above?" if overwrites and not a.force else "Restore?"
            if input(f"{question} [y/N] ").strip().lower() not in ("y", "yes"):
                print("skipped")
                continue
            force = a.force or overwrites  # they were shown and agreed to
        else:
            force = a.force
        try:
            done = snapmod.restore(s, a.mode, force)
        except snapmod.RestoreError as e:
            print(red(f"  restore failed: {e}"), file=sys.stderr)
            audit.record("restore_failed", snapshot=s.id, error=str(e)[:500], by=whoami())
            rc = 1
            continue
        except Exception as e:  # noqa: BLE001
            print(red(f"  restore failed: {e.__class__.__name__}: {e}"), file=sys.stderr)
            audit.record("restore_failed", snapshot=s.id, error=str(e)[:500], by=whoami())
            rc = 1
            continue
        by = whoami()
        store.mark_restored(s.id, by)
        audit.record("restore", snapshot=s.id, request=s.request_id, provider=s.provider, by=by, mode=a.mode)
        for line in done:
            print(f"  {green('✓')} {line}")
    return rc


def cmd_prune(a: argparse.Namespace) -> int:
    policy = load_policy(a.cwd)
    store = Store()
    max_bytes = int(a.max_mb * 1024 * 1024) if a.max_mb is not None else None
    removed = snapmod.prune(store, policy, a.older_than, max_bytes, dry_run=a.dry_run)
    live = store.live_snapshots()
    if not removed:
        print(f"Nothing to prune. {len(live)} snapshot(s) kept.")
        return 0
    from .util import human_size
    for s, reason, size in removed:
        print(f"{'would remove' if a.dry_run else red('removed')}  {s.id}  {human_size(size):>8}  {dim(reason)}  {s.label[:60]}")
    total = sum(b for _, _, b in removed)
    print(f"{'Would free' if a.dry_run else 'Freed'} {human_size(total)}.")
    if not a.dry_run:
        audit.record("prune", snapshots=[s.id for s, _, _ in removed], by=whoami(), bytes=total)
    return 0


def cmd_doctor(a: argparse.Namespace) -> int:
    import platform
    from .util import human_size, run
    ok_mark, warn_mark, bad_mark = green("✓"), orange("!"), red("✗")
    problems = 0

    def line(mark: str, label: str, detail: str) -> None:
        print(f"  {mark} {label:<26} {detail}")

    print(bold("SecondKey doctor"))
    line(ok_mark, "version", f"secondkey {__version__}, Python {platform.python_version()}, {platform.system()}")
    try:
        p = load_policy(a.cwd)
        line(ok_mark, "policy", f"{p.source} ({len(p.rules)} rules, approvals via {p.approval.get('via', 'secondkey')})")
    except PolicyError as e:
        line(bad_mark, "policy", str(e))
        problems += 1
        p = None
    h = home()
    if os.name == "nt":
        # POSIX mode bits mean nothing on Windows; the user profile's ACLs keep it private.
        line(ok_mark, "state directory", f"{h} (inside your Windows user profile)")
    else:
        mode = h.stat().st_mode & 0o777
        line(ok_mark if not mode & 0o077 else warn_mark, "state directory", f"{h} (permissions {oct(mode)[2:]})")
    root = project_root(a.cwd)
    hooks = []
    for name, path in (("Claude Code (project)", root / ".claude" / "settings.json"),
                       ("Claude Code (user)", Path.home() / ".claude" / "settings.json"),
                       ("Cursor (project)", root / ".cursor" / "hooks.json"),
                       ("Cursor (user)", Path.home() / ".cursor" / "hooks.json")):
        try:
            agent = "cursor" if "Cursor" in name else "claude-code"
            if path.exists() and hook_installed(path, agent):
                hooks.append(name)
        except OSError:
            pass
    if hooks:
        line(ok_mark, "agent hooks", ", ".join(hooks))
    else:
        line(bad_mark, "agent hooks", "none installed: run `secondkey init` (or `secondkey init --agent cursor`)")
        problems += 1
    tools = [("git", "git snapshots"), ("psql", "Postgres impact + restore"), ("pg_dump", "Postgres snapshots"),
             ("pg_restore", "Postgres undo"), ("mysqldump", "MySQL snapshots"), ("kubectl", "Kubernetes snapshots"),
             ("terraform", "Terraform state backup"), ("aws", "AWS EBS/RDS/S3 snapshots"), ("docker", "Docker volume snapshots"),
             ("neonctl", "Neon branch snapshots")]
    for tool, feature in tools:
        path = shutil.which(tool)
        if path:
            ver = ""
            if tool in ("pg_dump", "psql"):
                import re as _re
                m = _re.search(r"\d+\.\d+", run([tool, "--version"], check=False).stdout)
                ver = f" (v{m.group(0)})" if m else ""
            line(ok_mark, tool, f"{feature}{ver}")
        else:
            line(dim("·"), tool, dim(f"not found: {feature} unavailable"))
    if p is not None:
        line(ok_mark if p.slack_webhook() else dim("·"), "slack", "notifications on" if p.slack_webhook() else dim("off (set SECONDKEY_SLACK_WEBHOOK)"))
    ok, n, msg = audit.verify()
    line(ok_mark if ok else bad_mark, "audit log", msg)
    problems += 0 if ok else 1
    store = Store()
    live = store.live_snapshots()
    size = sum(snapmod.dir_size(s.path) for s in live if os.path.isdir(s.path))
    line(ok_mark, "snapshots", f"{len(live)} kept, {human_size(size)} on disk")
    pend = store.list_requests("pending")
    line(orange("!") if pend else ok_mark, "pending approvals", f"{len(pend)}" + (" (run `secondkey pending`)" if pend else ""))
    print()
    print(green("All good.") if not problems else orange(f"{problems} problem(s) found."))
    return 0 if not problems else 1


def cmd_policy(a: argparse.Namespace) -> int:
    p = load_policy(a.cwd, a.policy)
    if a.default:
        print(default_policy_text(), end="")
        return 0
    print(f"policy: {p.source}")
    for i, r in enumerate(p.rules):
        snap = " + snapshot" if r.snapshot and r.action != "deny" else ""
        print(f"  {DECISION_COLOR[r.action](r.action):>5}{snap:<11} {', '.join(r.match)}")
    print(f"  {DECISION_COLOR[p.default](p.default):>5}{'':<11} (everything else)")
    print(f"approval via {p.approval.get('via', 'secondkey')}, wait {int(p.wait_seconds)}s, approvals valid {int(p.ttl_seconds // 60)} min")
    print(f"slack notifications: {'on' if p.slack_webhook() else 'off'}")
    return 0


# ------------------------------------------------------------------ parser

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="secondkey", description="The second key for every AI agent action.")
    ap.add_argument("--version", action="version", version=f"secondkey {__version__}")
    ap.add_argument("-C", dest="cwd", default=os.getcwd(), help="run as if started in this directory")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init", help="write a policy and install the Claude Code hook")
    p.add_argument("--scope", choices=["project", "user"], default="project")
    p.add_argument("--no-hook", action="store_true", help="only write the policy")
    p.add_argument("--force", action="store_true", help="overwrite an existing policy")
    p.add_argument("--via-agent", action="store_true", help="approve in the agent's own prompt instead of `secondkey approve`")
    p.add_argument("--agent", action="append", choices=["claude-code", "cursor"],
                   help="which agent to hook (repeatable; default claude-code)")
    p.set_defaults(fn=cmd_init)

    p = sub.add_parser("uninstall", help="remove SecondKey's hooks from every project and check nothing is left")
    p.add_argument("--here", action="store_true", help="only this project")
    p.add_argument("--purge", action="store_true", help="also delete restore points, the audit log and policy files (can't be undone)")
    p.add_argument("--yes", "-y", action="store_true", help="don't ask for confirmation")
    p.add_argument("--dry-run", action="store_true", help="only show what would be removed")
    p.set_defaults(fn=cmd_uninstall)

    p = sub.add_parser("check", help="show what SecondKey would decide for a command (nothing is run)")
    p.add_argument("command", nargs="+")
    p.add_argument("--tool", default="Bash", help="tool name; for non-Bash tools pass tool_input JSON as the command")
    p.add_argument("--policy")
    p.add_argument("--json", action="store_true")
    p.add_argument("--no-probe", action="store_true", help="don't connect to databases/clusters to estimate impact")
    p.set_defaults(fn=cmd_check)

    p = sub.add_parser("exec", help="run a command through the gate (for agents without hook support)")
    p.add_argument("command", nargs=argparse.REMAINDER)
    p.add_argument("--wait", type=float, default=None, help="seconds to wait for approval (default 300)")
    p.add_argument("--policy")
    p.set_defaults(fn=cmd_exec)

    p = sub.add_parser("hook", help="agent hook entry point (used by `init`)")
    p.add_argument("agent", choices=["claude-code", "cursor"])
    p.set_defaults(fn=cmd_hook)

    p = sub.add_parser("pending", help="list commands waiting for approval")
    p.add_argument("--all", action="store_true", help="include decided requests")
    p.add_argument("-n", "--limit", type=int, default=30)
    p.set_defaults(fn=cmd_pending)

    p = sub.add_parser("show", help="show one request")
    p.add_argument("id")
    p.set_defaults(fn=cmd_show)

    p = sub.add_parser("approve", help="turn the second key for a held command")
    p.add_argument("id", nargs="?", help="request id (optional when only one is pending)")
    p.add_argument("--last", action="store_true", help="approve the newest pending request")
    p.add_argument("--by", help="approver name (default: current user)")
    p.add_argument("--no-snapshot", action="store_true", help="run without taking a restore point")
    p.set_defaults(fn=lambda a: _decide(a, True))

    p = sub.add_parser("deny", help="reject a held command")
    p.add_argument("id", nargs="?", help="request id (optional when only one is pending)")
    p.add_argument("--last", action="store_true", help="deny the newest pending request")
    p.add_argument("--by")
    p.set_defaults(fn=lambda a: _decide(a, False))

    p = sub.add_parser("log", help="show the audit log")
    p.add_argument("-n", "--limit", type=int, default=40)
    p.add_argument("--verify", action="store_true", help="check the hash chain for tampering")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_log)

    p = sub.add_parser("snapshots", help="list restore points")
    p.add_argument("-n", "--limit", type=int, default=30)
    p.add_argument("--all", action="store_true", help="include pruned ones")
    p.set_defaults(fn=cmd_snapshots)

    p = sub.add_parser("undo", help="restore a snapshot (or every snapshot of a request)")
    p.add_argument("id", help="snap_... or req_...")
    p.add_argument("--mode", choices=["full", "data", "exact"],
                   help="postgres: data = put saved rows back, keep newer ones (default when tables exist); "
                        "exact = also remove rows written since; full = drop and recreate the tables")
    p.add_argument("--force", action="store_true", help="overwrite things that exist again / restore twice")
    p.add_argument("--yes", "-y", action="store_true", help="don't ask for confirmation")
    p.add_argument("--dry-run", action="store_true", help="only show what would happen")
    p.add_argument("--diff", action="store_true", help="show the whole diff, not just the first lines")
    p.set_defaults(fn=cmd_undo)

    p = sub.add_parser("prune", help="delete old restore points (also runs automatically once a day)")
    p.add_argument("--older-than", type=float, metavar="DAYS", help="default: snapshots.retention_days")
    p.add_argument("--max-mb", type=float, help="default: snapshots.max_total_mb")
    p.add_argument("--dry-run", action="store_true")
    p.set_defaults(fn=cmd_prune)

    p = sub.add_parser("proxy", help="run a Postgres proxy that gates every query (scripts, ORMs, migrations)")
    p.add_argument("--listen", default="127.0.0.1:6543", help="host:port to listen on (default 127.0.0.1:6543)")
    p.add_argument("--upstream", required=True, help="the real database: host:port or a unix socket path")
    p.add_argument("--upstream-ssl", action="store_true", help="use TLS to the upstream database (Python 3.11+)")
    p.add_argument("--wait", type=float, default=0, help="seconds to wait for an approval before failing the query")
    p.add_argument("--snapshot-dsn", help="connection string pg_dump should use (default: upstream + client's db/user)")
    p.set_defaults(fn=lambda a: __import__("secondkey.proxy", fromlist=["run_proxy"]).run_proxy(
        __import__("secondkey.proxy", fromlist=["config_from_args"]).config_from_args(a)))

    p = sub.add_parser("doctor", help="check the installation, hooks, tools and state")
    p.set_defaults(fn=cmd_doctor)

    p = sub.add_parser("policy", help="show the effective policy")
    p.add_argument("--policy")
    p.add_argument("--default", action="store_true", help="print the built-in default policy")
    p.set_defaults(fn=cmd_policy)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if getattr(args, "command", None) and args.cmd == "exec" and args.command[:1] == ["--"]:
        args.command = args.command[1:]
    try:
        return int(args.fn(args) or 0)
    except PolicyError as e:
        print(red(f"policy error: {e}"), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:  # e.g. `secondkey log | head`
        try:
            sys.stdout = open(os.devnull, "w")
        except OSError:
            pass
        return 0
