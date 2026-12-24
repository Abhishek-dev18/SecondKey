"""`secondkey uninstall`: take the hooks out everywhere, then look again and report anything left."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any

from .util import home, human_size

_HOOK = re.compile(r"secondkey(?:\.exe)?\\?[\"']?\s+hook\s+(claude-code|cursor)\b", re.I)
CONFIGS = (".claude/settings.json", ".claude/settings.local.json", ".cursor/hooks.json")
STATE_FILES = ("state.db", "state.db-wal", "state.db-shm", "audit.jsonl", "audit.lock", ".last_prune",
               "policy.yaml", "projects.json")


# ------------------------------------------------------------------ finding things

def remember_project(root: Path) -> None:
    """Note where `init` added hooks, so uninstall can find them again."""
    f = home() / "projects.json"
    try:
        known = json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        known = []
    if str(root) not in known:
        try:
            f.write_text(json.dumps([*known, str(root)], indent=2, ensure_ascii=False), encoding="utf-8")
        except OSError:
            pass


def known_folders() -> list[Path]:
    """Projects from `init`, plus every folder that shows up in the audit log (for older installs)."""
    seen: set[str] = set()
    try:
        seen.update(str(p) for p in json.loads((home() / "projects.json").read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError):
        pass
    try:
        with open(home() / "audit.jsonl", encoding="utf-8") as fh:
            for line in fh:
                try:
                    cwd = json.loads(line).get("cwd")
                except (ValueError, AttributeError):
                    continue
                if cwd:
                    seen.add(str(cwd))
    except OSError:
        pass
    return [Path(p) for p in sorted(seen)]


def _with_parents(start: Path) -> list[Path]:
    start = start.resolve()
    return [start, *start.parents]


def _roots(cwd: str, here: bool) -> list[Path]:
    """Folders that may hold a hook config: this project and its parents, known projects, and the user's home."""
    from .cli import project_root
    if here:
        return [project_root(cwd)]
    out: dict[str, Path] = {}
    for start in [Path.home(), Path(cwd), *known_folders()]:
        try:
            for p in _with_parents(start):
                out.setdefault(os.path.normcase(str(p)), p)
        except OSError:
            continue
    return list(out.values())


def find_configs(roots: list[Path]) -> tuple[list[Path], list[tuple[Path, str]]]:
    """(config files holding our hook, files that mention it but can't be read)."""
    found, broken = [], []
    for root in roots:
        for name in CONFIGS:
            f = root / name
            try:
                if not f.is_file():
                    continue
                text = f.read_text(encoding="utf-8-sig")
            except (OSError, UnicodeDecodeError) as e:
                broken.append((f, f"couldn't be read ({e.__class__.__name__})"))
                continue
            try:
                data = json.loads(text or "{}")
                if without_hooks(data)[1]:
                    found.append(f)
            except (ValueError, AttributeError, TypeError):
                if "secondkey" in text:
                    broken.append((f, "isn't valid JSON; remove the secondkey entry by hand"))
    return found, broken


# ------------------------------------------------------------------ removing hooks

def _is_ours(entry: Any) -> bool:
    return isinstance(entry, dict) and bool(_HOOK.search(str(entry.get("command") or "")))


def without_hooks(data: dict[str, Any]) -> tuple[dict[str, Any], int]:
    """The config without our hook entries, and how many there were. Everything else is kept as it was."""
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return data, 0
    removed, new_hooks = 0, {}
    for event, entries in hooks.items():
        if not isinstance(entries, list):
            new_hooks[event] = entries
            continue
        kept, before = [], removed
        for e in entries:
            if _is_ours(e):  # Cursor: a flat list of commands
                removed += 1
            elif isinstance(e, dict) and isinstance(e.get("hooks"), list):  # Claude Code: groups of commands
                rest = [h for h in e["hooks"] if not _is_ours(h)]
                n = len(e["hooks"]) - len(rest)
                removed += n
                if rest or not n:
                    kept.append({**e, "hooks": rest})
            else:
                kept.append(e)
        if kept or removed == before:
            new_hooks[event] = kept
    if not removed:
        return data, 0
    out = {k: v for k, v in data.items() if k != "hooks"} if not new_hooks else {**data, "hooks": new_hooks}
    return out, removed


def clean_config(path: Path) -> str:
    path = path.resolve()  # write through a symlinked dotfile instead of replacing the link
    data, _ = without_hooks(json.loads(path.read_text(encoding="utf-8-sig") or "{}"))
    if not data or data == {"version": 1}:  # nothing left but what init created
        path.unlink()
        try:
            path.parent.rmdir()  # only succeeds when empty
        except OSError:
            pass
        return "removed (it held nothing else)"
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    shutil.copymode(path, tmp)
    tmp.replace(path)
    return "hook removed, your other settings kept"


# ------------------------------------------------------------------ purge

def _purge_state(live: list) -> list[str]:
    """Delete the files SecondKey created, by name. SECONDKEY_HOME could point at a shared folder."""
    from .snapshots import PROVIDERS
    problems = []
    for s in live:
        try:
            PROVIDERS[s.provider].cleanup(s)  # refs kept in git repositories
        except Exception as e:  # noqa: BLE001
            problems.append(f"{s.id}: couldn't clean up ({e})")
    base = home()
    snaps = base / "snapshots"
    if snaps.is_dir():
        for p in snaps.iterdir():
            if p.name.startswith("snap_") and p.is_dir() and not p.is_symlink():
                shutil.rmtree(p, ignore_errors=True)
            elif p.name == "project-index.json":
                p.unlink()
    for name in STATE_FILES:
        try:
            (base / name).unlink()
        except FileNotFoundError:
            pass
        except OSError as e:
            problems.append(f"{base / name}: {e.strerror or e}")
    for d in (snaps, base):
        try:
            d.rmdir()
        except OSError:
            if d.exists():
                problems.append(f"{d} is not empty: " + ", ".join(sorted(p.name for p in d.iterdir())[:5]))
    return problems


def _remote_leftovers(live: list) -> list[str]:
    """Snapshots that live in a cloud account and may cost money."""
    out = []
    for s in live:
        ident = s.meta.get("snapshot_id") or s.meta.get("db_snapshot")
        if s.provider == "aws" and ident:
            out.append(f"AWS snapshot {ident}")
    return out


def _package_command() -> str:
    where = sys.prefix.replace("\\", "/").lower()
    return "pipx uninstall secondkey" if "/pipx/" in where else f'"{sys.executable}" -m pip uninstall secondkey'


# ------------------------------------------------------------------ command

def cmd_uninstall(a: argparse.Namespace) -> int:
    from . import audit
    from .cli import bold, dim, green, orange
    from .store import Store
    if a.here and a.purge:
        print("--purge deletes the state shared by all projects, so it can't be combined with --here", file=sys.stderr)
        return 2
    roots = _roots(a.cwd, a.here)
    configs, broken = find_configs(roots)
    policies: list[Path] = []
    live: list = []
    if a.purge:
        state = os.path.normcase(str(home().resolve()))
        policies = [f for r in roots for f in [r / ".secondkey" / "policy.yaml"]
                    if f.is_file() and os.path.normcase(str(f.parent.resolve())) != state]
        store = Store()
        live = store.live_snapshots()
        store.db.close()

    for f in configs:
        print(f"  remove hook    {f}")
    for f in policies:
        print(f"  delete policy  {f}")
    remote = _remote_leftovers(live)
    if a.purge:
        size = sum(s.meta.get("disk_bytes") or 0 for s in live)
        print(f"  delete state   {home()} ({len(live)} restore point{'s' if len(live) != 1 else ''}, {human_size(size)}, audit log)")
        if live:
            print(orange("  You won't be able to undo earlier commands after this."))
    if not configs and not a.purge:
        print("  no SecondKey hooks found" + (" in this project" if a.here else ""))
    if a.dry_run:
        for f, why in broken:
            print(f"  {orange('needs a look')}   {f} {why}")
        return 0
    if (configs or a.purge) and not a.yes:
        if not sys.stdin.isatty():
            print("refusing to uninstall without confirmation; pass --yes", file=sys.stderr)
            return 1
        if input("Go ahead? [y/N] ").strip().lower() not in ("y", "yes"):
            print("nothing changed")
            return 1

    left: list[str] = []
    for f in configs:
        try:
            print(f"  {green('✓')} {f}: {clean_config(f)}")
        except OSError as e:
            left.append(f"{f}: {e.strerror or e}")
    for f in policies:
        try:
            f.unlink()
            print(f"  {green('✓')} {f} deleted")
            f.parent.rmdir()
        except OSError as e:
            if f.exists():
                left.append(f"{f}: {e.strerror or e}")
    if configs and not a.purge:
        audit.record("uninstall", configs=[str(f) for f in configs])
    if a.purge:
        problems = _purge_state(live)
        left += problems
        if not problems:
            print(f"  {green('✓')} restore points, audit log and state deleted")

    # look again instead of trusting the steps above
    again, broken = find_configs(roots)
    left += [f"{f}: the hook is still there" for f in again if not any(str(f) in x for x in left)]
    left += [f"{f} {why}" for f, why in broken]
    print()
    if left:
        print(orange("Left behind:"))
        for x in left:
            print(f"  - {x}")
    elif a.here:
        print(green("SecondKey is off in this project."))
    else:
        print(green("SecondKey is off everywhere it was found: no hooks left."))
    if remote:
        print("Still in your AWS account (delete them there if you don't need them): " + ", ".join(remote))
    if not a.here:
        if not a.purge:
            print(dim(f"Kept: restore points and the audit log in {home()}, and policy files. `secondkey undo` still works; --purge deletes them."))
        print(f"Last step, to remove the program itself: {bold(_package_command())}")
        print(dim("Restart any open Claude Code or Cursor session first; it may still be using the hook."))
    return 1 if left else 0
