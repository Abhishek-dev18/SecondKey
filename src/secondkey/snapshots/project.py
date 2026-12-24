"""Project restore points: a quick, cheap snapshot before commands SecondKey can't see into.

Used before running test, build and clean commands and scripts it can't read,
where a delete could happen inside the program (cargo test, a Kotlin
deleteRecursively(), a compiled tool). In a git repo it saves only what git
can't give back: changed tracked files and untracked files (ignored build output
is skipped), plus the HEAD commit so deleted tracked files can be checked out
again. Outside git it archives the folder, skipping dependency and build folders.

Restoring puts back files that are missing. Files that exist but changed since
the snapshot are kept unless you pass --force, so later edits aren't wiped.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any

from ..classify import Action
from ..policy import Policy
from ..store import Snapshot
from ..util import human_size, run, snapshot_root
from .changes import Change, compare
from .base import NothingToProtect, Provider, RestoreError, SnapshotUnavailable

HEAVY_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "target", ".tox", ".nox", ".mypy_cache",
              ".pytest_cache", ".ruff_cache", ".next", ".nuxt", ".gradle", ".idea", ".cache", "vendor", "Pods",
              ".terraform", "bin", "obj", "build", "dist", "out", ".dart_tool", ".parcel-cache", ".turbo"}


def _git(root: str, *args: str, check: bool = True) -> str:
    return run(["git", "-C", root, *args], check=check, timeout=60).stdout


def _git_root(cwd: str) -> str | None:
    try:
        out = run(["git", "-C", cwd, "rev-parse", "--show-toplevel"], check=False, timeout=30)
    except Exception:
        return None
    return os.path.normpath(out.stdout.strip()) if out.returncode == 0 and out.stdout.strip() else None


def _files(cwd: str) -> tuple[str, list[str], str | None]:
    """(root, relative paths to save, HEAD commit or None)."""
    root = _git_root(cwd)
    if root:
        head = None
        try:
            head = _git(root, "rev-parse", "--verify", "-q", "HEAD", check=False).strip() or None
            listing = _git(root, "ls-files", "-z", "-m", "-o", "--exclude-standard")
        except Exception as e:
            raise SnapshotUnavailable(f"git ls-files failed: {e}") from e
        rels = sorted({p for p in listing.split("\0") if p and os.path.isfile(os.path.join(root, p))})
        return root, rels, head
    root = os.path.normpath(cwd)
    rels = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in HEAVY_DIRS and not os.path.islink(os.path.join(dirpath, d))]
        for f in files:
            full = os.path.join(dirpath, f)
            if os.path.isfile(full) and not os.path.islink(full):
                rels.append(os.path.relpath(full, root))
            if len(rels) > 200_000:
                raise SnapshotUnavailable("more than 200,000 files")
    return root, sorted(rels), None


def _stat(root: str, rels: list[str]) -> tuple[int, str]:
    h, total = hashlib.sha256(), 0
    for r in rels:
        try:
            st = os.stat(os.path.join(root, r))
        except OSError:
            continue
        total += st.st_size
        h.update(f"{r}\0{st.st_size}\0{int(st.st_mtime)}\n".encode())
    return total, h.hexdigest()


def _limit(policy: Policy) -> int:
    return int(float(policy.snapshots.get("project_max_mb", 200)) * 1024 * 1024)


def _interval(policy: Policy) -> float:
    return float(policy.snapshots.get("project_reuse_minutes", 10)) * 60


def _index() -> Path:
    return snapshot_root() / "project-index.json"


def _recent(root: str, fingerprint: str, head: str | None, policy: Policy) -> str | None:
    """Id of a recent project snapshot of the same unchanged files, if there is one."""
    try:
        idx = json.loads(_index().read_text())
    except (OSError, ValueError):
        return None
    e = idx.get(root)
    if not e or e.get("fp") != fingerprint or e.get("head") != head:
        return None
    if time.time() - e.get("ts", 0) > _interval(policy) or not (snapshot_root() / e.get("sid", "")).exists():
        return None
    return e["sid"]


def _remember(root: str, fingerprint: str, head: str | None, sid: str) -> None:
    try:
        idx = json.loads(_index().read_text())
    except (OSError, ValueError):
        idx = {}
    idx[root] = {"fp": fingerprint, "head": head, "sid": sid, "ts": time.time()}
    _index().write_text(json.dumps(idx))


class ProjectProvider(Provider):
    name = "project"

    def plan(self, action: Action, policy: Policy) -> list[str]:
        root, rels, head = _files(action.target.get("cwd") or os.getcwd())
        total, _ = _stat(root, rels)
        if total > _limit(policy):
            raise SnapshotUnavailable(f"{human_size(total)} of changed/untracked files is over the "
                                      f"{human_size(_limit(policy))} project restore point limit")
        extra = f" + tracked files at {head[:8]}" if head else ""
        return [f"project restore point: {len(rels)} files, {human_size(total)}{extra}"]

    def take(self, action: Action, dest: Path, policy: Policy) -> tuple[str, dict[str, Any]]:
        root, rels, head = _files(action.target.get("cwd") or os.getcwd())
        if not rels and not head:
            raise NothingToProtect("empty project")
        total, fp = _stat(root, rels)
        if total > _limit(policy):
            raise SnapshotUnavailable(f"{human_size(total)} is over the project restore point limit")
        prior = _recent(root, fp, head, policy)
        if prior:
            raise NothingToProtect(f"nothing changed since restore point {prior}")
        with tarfile.open(dest / "project.tar.gz", "w:gz", compresslevel=1) as tar:
            for r in rels:
                try:
                    tar.add(os.path.join(root, r), arcname=r, recursive=False)
                except OSError:
                    pass
        if head:  # keep the commit reachable even if the branch is reset later
            _git(root, "update-ref", f"refs/secondkey/{dest.name}", head, check=False)
        _remember(root, fp, head, dest.name)
        label = f"project {os.path.basename(root) or root} ({len(rels)} files, {human_size(total)}" + \
                (f", HEAD {head[:8]})" if head else ")")
        return label, {"root": root, "head": head, "files": len(rels), "bytes": total,
                       "reason": action.summary[:120]}

    def changes(self, snap: Snapshot) -> list[Change] | None:
        root, head = snap.meta["root"], snap.meta.get("head")
        out = compare(Path(snap.path) / "project.tar.gz", lambda n: os.path.join(root, *n.split("/")))
        if head and _git_root(root):
            seen = {c.path for c in out}
            for p in _git(root, "ls-tree", "-r", "-z", "--name-only", head, check=False).split("\0"):
                full = os.path.join(root, *p.split("/"))
                if p and full not in seen and not os.path.lexists(full):
                    out.append(Change("add", full, note=f"from commit {head[:8]}"))
        return out

    def describe_restore(self, snap: Snapshot, mode: str | None = None) -> list[str]:
        m = snap.meta
        lines = [f"put back files under {m['root']} that were deleted since the snapshot "
                 f"(files you changed since then are kept; --force overwrites them)"]
        if m.get("head"):
            lines.append(f"check out tracked files that are missing, from commit {m['head'][:8]}")
        return lines

    def restore(self, snap: Snapshot, mode: str | None = None, force: bool = False) -> list[str]:
        m, root = snap.meta, snap.meta["root"]
        if not os.path.isdir(root):
            os.makedirs(root, exist_ok=True)
        restored, kept = [], []
        with tempfile.TemporaryDirectory(prefix="secondkey-restore-") as tmp:
            with tarfile.open(Path(snap.path) / "project.tar.gz", "r:gz") as tar:
                try:
                    tar.extractall(tmp, filter="data")
                except TypeError:  # pragma: no cover - older Python
                    tar.extractall(tmp)
            for dirpath, _dirs, files in os.walk(tmp):
                for f in files:
                    src = os.path.join(dirpath, f)
                    rel = os.path.relpath(src, tmp)
                    dst = os.path.join(root, rel)
                    if os.path.lexists(dst):
                        same = os.path.isfile(dst) and _same(src, dst)
                        if same:
                            continue
                        if not force:
                            kept.append(rel)
                            continue
                        if os.path.isdir(dst) and not os.path.islink(dst):
                            shutil.rmtree(dst)
                        else:
                            os.remove(dst)
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    shutil.copy2(src, dst)
                    restored.append(rel)
        tracked = []
        if m.get("head") and _git_root(root):
            try:
                listing = _git(root, "ls-tree", "-r", "-z", "--name-only", m["head"])
                missing = [p for p in listing.split("\0") if p and not os.path.lexists(os.path.join(root, p))]
                for i in range(0, len(missing), 200):
                    _git(root, "checkout", m["head"], "--", *missing[i:i + 200])
                tracked = missing
            except Exception as e:
                raise RestoreError(f"put back {len(restored)} files, but checking out tracked files failed: {e}") from e
        out = [f"put back {len(restored)} file{'s' if len(restored) != 1 else ''}"]
        if tracked:
            out.append(f"checked out {len(tracked)} deleted tracked file{'s' if len(tracked) != 1 else ''} from {m['head'][:8]}")
        if kept:
            out.append(f"kept {len(kept)} file{'s' if len(kept) != 1 else ''} that changed since the snapshot "
                       f"(use --force to overwrite): " + ", ".join(kept[:5]) + (" ..." if len(kept) > 5 else ""))
        return out

    def cleanup(self, snap: Snapshot) -> None:
        root = snap.meta.get("root")
        if root and snap.meta.get("head") and os.path.isdir(root):
            try:
                _git(root, "update-ref", "-d", f"refs/secondkey/{snap.id}", check=False)
            except Exception:
                pass


def _same(a: str, b: str) -> bool:
    try:
        if os.path.getsize(a) != os.path.getsize(b):
            return False
        with open(a, "rb") as fa, open(b, "rb") as fb:
            while True:
                x, y = fa.read(65536), fb.read(65536)
                if x != y:
                    return False
                if not x:
                    return True
    except OSError:
        return False
