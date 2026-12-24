"""Turn an agent tool call into a list of classified actions.

An *action* has a dotted category (``sql.drop``, ``git.force_push``,
``secrets.read`` ...) that policies match against, a human summary, and the
details a snapshot provider needs to take a restore point.
"""

from __future__ import annotations

import fnmatch
import glob
import os
import re
import shlex
from dataclasses import dataclass, field
from typing import Any

from .sql import classify_sql
from .util import rel, to_native

SHELL_OPS = {";", "&&", "||", "|", "&", "\n", "|&"}
WRAPPERS = {"sudo", "nohup", "time", "nice", "ionice", "command", "exec", "doas"}
WRAPPER_VALUE_FLAGS = {"sudo": ("-u", "-g", "-C", "-D", "-p", "-r", "-t", "-U", "-h", "-T"),
                       "doas": ("-u", "-C"), "nice": ("-n",), "ionice": ("-c", "-n", "-p")}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
READERS = {"cat", "less", "more", "head", "tail", "grep", "rg", "egrep", "fgrep", "base64", "xxd", "od",
           "strings", "cp", "scp", "rsync", "nl", "awk", "sed", "jq", "yq", "source", ".", "bat", "tac",
           "openssl", "gpg", "curl", "wget", "nc", "python", "python3", "node"}
SECRET_PATTERNS = [".env", ".env.*", "*.env", "id_rsa*", "id_ed25519*", "id_ecdsa*", "*.pem", "*.key", "*.p12",
                   "*.pfx", "credentials", "credentials.json", ".npmrc", ".pypirc", ".netrc", ".pgpass",
                   "secrets.yaml", "secrets.yml", "secrets.json", "service-account*.json", "*.tfvars", "kubeconfig"]
SECRET_DIRS = ("/.ssh/", "/.aws/", "/.gnupg/", "/.config/gcloud/", "/.kube/", "/.docker/config")
SAFE_SECRET_NAMES = {".env.example", ".env.sample", ".env.template", ".env.dist"}


PURE_READERS = {"cat", "less", "more", "head", "tail", "grep", "rg", "egrep", "fgrep", "ls", "stat", "wc", "diff",
                "file", "bat", "jq", "yq", "sha256sum", "md5sum", "realpath", "readlink", "test", "["}
PROTECTED_MARKERS = (".secondkey/", "/.secondkey", ".claude/settings.json", ".claude/settings.local.json",
                     ".cursor/hooks.json")
AGENT_READ_ONLY_SUBCOMMANDS = {"check", "pending", "show", "log", "snapshots", "policy", "doctor", "--version", "-h", "--help"}


def protected_path(path: str) -> bool:
    """Files that control SecondKey itself: an agent must never change them."""
    if not path:
        return False
    p = to_native(os.path.expanduser(path.lstrip(">"))).replace("\\", "/")
    home = os.environ.get("SECONDKEY_HOME")
    if home and os.path.abspath(p).startswith(os.path.abspath(os.path.expanduser(home))):
        return True
    while p.startswith("./"):
        p = p[2:]
    norm = (p if p.startswith("/") else "/" + p).lower()  # Windows and macOS ignore case
    return any(m in norm or norm.endswith(m.rstrip("/")) for m in PROTECTED_MARKERS)


@dataclass
class Action:
    category: str
    summary: str
    provider: str | None = None          # snapshot provider able to protect this action
    target: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"category": self.category, "summary": self.summary, "provider": self.provider, "target": self.target}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Action":
        return cls(d["category"], d["summary"], d.get("provider"), d.get("target") or {})


# ---------------------------------------------------------------- helpers

def is_secret_path(path: str) -> bool:
    if not path or path.startswith("-"):
        return False
    p = os.path.expanduser(path).replace("\\", "/").lower()  # Windows and macOS ignore case
    base = os.path.basename(p.rstrip("/"))
    if base in SAFE_SECRET_NAMES:
        return False
    if any(d in "/" + p.lstrip("/") for d in SECRET_DIRS):
        return True
    return any(fnmatch.fnmatch(base, pat) for pat in SECRET_PATTERNS)


def _pipelines(command: str) -> list[tuple[list[str], str]]:
    """Return (argv, operator-after) pairs so we can see `curl ... | sh`."""
    try:
        lex = shlex.shlex(command, posix=True, punctuation_chars=";&|")
        lex.whitespace_split = True
        lex.commenters = "#"
        tokens = list(lex)
    except ValueError:
        return []
    out: list[tuple[list[str], str]] = []
    cur: list[str] = []
    for t in tokens:
        if t and set(t) <= set(";&|"):
            out.append((cur, t))
            cur = []
        else:
            cur.append(t)
    out.append((cur, ""))
    return [(a, op) for a, op in out if a]


def _unwrap(argv: list[str]) -> list[str]:
    i = 0
    while i < len(argv):
        a = argv[i]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", a):
            i += 1
            continue
        base = os.path.basename(a)
        if base in WRAPPERS:
            i += 1
            while i < len(argv) and argv[i].startswith("-"):
                takes = WRAPPER_VALUE_FLAGS.get(base, ())
                i += 2 if argv[i] in takes else 1
            continue
        if base == "env":
            i += 1
            while i < len(argv) and (argv[i].startswith("-") or "=" in argv[i]):
                i += 1
            continue
        break
    return argv[i:]


RUNNERS = {"npx": 1, "bunx": 1, "pnpx": 1, "uvx": 1}
RUNNER_SUB = {"pnpm": ("dlx", "exec"), "yarn": ("dlx", "exec"), "npm": ("exec",), "uv": ("run",), "poetry": ("run",),
              "pipenv": ("run",), "bundle": ("exec",), "pdm": ("run",), "hatch": ("run",)}


def _unwrap_runner(argv: list[str]) -> list[str]:
    for _ in range(3):
        if not argv:
            return argv
        base = os.path.basename(argv[0])
        if base in RUNNERS:
            argv = [a for a in argv[1:] if a not in ("-y", "--yes", "--no-install")]
            continue
        if base in RUNNER_SUB and len(argv) > 1 and argv[1] in RUNNER_SUB[base]:
            argv = [a for a in argv[2:] if a != "--"]
            continue
        break
    return argv


def _database_url(env: dict[str, str]) -> str | None:
    for var in ("SECONDKEY_DATABASE_URL", "DATABASE_URL", "POSTGRES_URL", "DB_URL"):
        v = env.get(var)
        if v and v.split(":", 1)[0] in ("postgres", "postgresql"):
            return v
    return None


MIGRATION_RULES: list[tuple[str, str, str]] = [
    # (program, regex over the rest of argv joined, category)
    ("alembic", r"\bdowngrade\b", "db.migrate_down"),
    ("prisma", r"\bmigrate\s+reset\b|\bdb\s+push\b.*--(force-reset|accept-data-loss)", "db.reset"),
    ("rails", r"\bdb:(drop|reset|schema:load|migrate:reset|purge|truncate_all)\b", "db.reset"),
    ("rails", r"\bdb:(rollback|migrate:down|migrate:redo)\b", "db.migrate_down"),
    ("rake", r"\bdb:(drop|reset|schema:load|migrate:reset|purge|truncate_all)\b", "db.reset"),
    ("rake", r"\bdb:(rollback|migrate:down|migrate:redo)\b", "db.migrate_down"),
    ("manage.py", r"\b(flush|reset_db|sqlflush)\b", "db.reset"),
    ("manage.py", r"\bmigrate\s+\S+\s+zero\b", "db.migrate_down"),
    ("sequelize", r"\bdb:drop\b", "db.reset"),
    ("sequelize", r"\bdb:migrate:undo", "db.migrate_down"),
    ("sequelize-cli", r"\bdb:drop\b", "db.reset"),
    ("sequelize-cli", r"\bdb:migrate:undo", "db.migrate_down"),
    ("knex", r"\bmigrate:(rollback|down)\b", "db.migrate_down"),
    ("supabase", r"\bdb\s+reset\b", "db.reset"),
    ("typeorm", r"\bschema:drop\b", "db.reset"),
    ("typeorm", r"\bmigration:revert\b", "db.migrate_down"),
    ("diesel", r"\bdatabase\s+reset\b", "db.reset"),
    ("diesel", r"\bmigration\s+(revert|redo)\b", "db.migrate_down"),
    ("flyway", r"\bclean\b", "db.reset"),
    ("liquibase", r"\bdrop-?all\b", "db.reset"),
    ("liquibase", r"\brollback", "db.migrate_down"),
    ("goose", r"\breset\b", "db.reset"),
    ("goose", r"\b(down|down-to)\b", "db.migrate_down"),
    ("migrate", r"\bdrop\b", "db.reset"),
    ("migrate", r"\bdown\b", "db.migrate_down"),
    ("dbmate", r"\bdrop\b", "db.reset"),
    ("dbmate", r"\b(down|rollback)\b", "db.migrate_down"),
    ("drizzle-kit", r"\bdrop\b", "db.migrate_down"),
]


def _migration(argv: list[str], env: dict[str, str]) -> Action | None:
    prog = os.path.basename(argv[0])
    rest = argv[1:]
    if prog.startswith("python") and rest and os.path.basename(rest[0]) == "manage.py":
        prog, rest = "manage.py", rest[1:]
    elif prog == "manage.py" or argv[0].endswith("/manage.py"):
        prog = "manage.py"
    elif prog in ("rails", "rake") or argv[0].endswith(("bin/rails", "bin/rake")):
        prog = "rails" if "rails" in argv[0] else "rake"
    text = " ".join(rest)
    for p_name, rx, cat in MIGRATION_RULES:
        if prog == p_name and re.search(rx, text):
            url = _database_url(env)
            target = {"conn": {"dbname": url}, "tables": ["*"], "kind": cat} if url else {}
            note = "" if url else " (no Postgres DATABASE_URL found, so no automatic snapshot)"
            return Action(cat, f"{prog} {text}"[:110] + note, "postgres" if url else None, target)
    return None


def _expand(arg: str, env: dict[str, str]) -> str:
    def rep(m: re.Match) -> str:
        name = m.group(1) or m.group(2)
        return env.get(name, m.group(0))
    out = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", rep, os.path.expanduser(arg))
    return to_native(out) if len(out) > 2 else out  # a bare /c or /q is a cmd switch, not a drive


def _opt_value(argv: list[str], shorts: tuple[str, ...], longs: tuple[str, ...]) -> list[str]:
    vals, i = [], 0
    while i < len(argv):
        a = argv[i]
        if a in shorts or a in longs:
            if i + 1 < len(argv):
                vals.append(argv[i + 1])
            i += 2
            continue
        for lo in longs:
            if a.startswith(lo + "="):
                vals.append(a[len(lo) + 1:])
        for sh in shorts:
            if len(sh) == 2 and a.startswith(sh) and len(a) > 2 and not a.startswith("--"):
                vals.append(a[2:])
        i += 1
    return vals


# ---------------------------------------------------------------- per-program classifiers

def _psql(argv: list[str], cwd: str, env: dict[str, str]) -> list[Action]:
    args = [_expand(a, env) for a in argv[1:]]
    sql_parts = _opt_value(args, ("-c",), ("--command",))
    for f in _opt_value(args, ("-f",), ("--file",)):
        path = os.path.join(cwd, f)
        try:
            with open(path, encoding="utf-8") as fh:
                sql_parts.append(fh.read())
        except OSError:
            return [Action("sql.other", f"psql -f {f} (file not readable, contents unknown)")]
    conn: dict[str, str] = {}
    for key, shorts, longs in (("dbname", ("-d",), ("--dbname",)), ("host", ("-h",), ("--host",)),
                               ("port", ("-p",), ("--port",)), ("user", ("-U",), ("--username",))):
        v = _opt_value(args, shorts, longs)
        if v:
            conn[key] = v[-1]
    takes_value = {"-c", "-f", "-d", "-h", "-p", "-U", "-v", "-o", "-L", "-P", "-T", "-F", "-R", "--command",
                   "--file", "--dbname", "--host", "--port", "--username", "--set", "--variable", "--output"}
    positional, skip = [], False
    for a in args:
        if skip:
            skip = False
            continue
        if a in takes_value:
            skip = True
            continue
        if a.startswith("-"):
            continue
        positional.append(a)
    if positional and "dbname" not in conn:
        conn["dbname"] = positional[0]
    if len(positional) > 1 and "user" not in conn:
        conn["user"] = positional[1]
    if not sql_parts:
        return [Action("sql.interactive", "psql interactive session (statements unknown)")]
    actions = []
    for st in classify_sql("\n;\n".join(sql_parts)):
        target = {"conn": conn, "tables": st.tables, "sql": st.text, "where": st.where, "kind": st.category}
        provider = "postgres" if st.tables and st.category in ("sql.drop", "sql.truncate", "sql.delete", "sql.update", "sql.alter") else None
        label = st.text if len(st.text) <= 120 else st.text[:117] + "..."
        actions.append(Action(st.category, label, provider, target))
    return actions


def _mysql_conn(args: list[str]) -> dict[str, str]:
    conn: dict[str, str] = {}
    for key, shorts, longs in (("host", ("-h",), ("--host",)), ("port", ("-P",), ("--port",)), ("user", ("-u",), ("--user",)),
                               ("database", ("-D",), ("--database",))):
        v = _opt_value(args, shorts, longs)
        if v:
            conn[key] = v[-1]
    for a in args:
        if a.startswith("-p") and len(a) > 2 and not a.startswith("--"):
            conn["password"] = a[2:]
        elif a.startswith("--password="):
            conn["password"] = a.split("=", 1)[1]
    takes = {"-h", "-P", "-u", "-D", "-e", "--host", "--port", "--user", "--database", "--execute"}
    pos, skip = [], False
    for a in args:
        if skip:
            skip = False
            continue
        if a in takes:
            skip = True
            continue
        if not a.startswith("-"):
            pos.append(a)
    if pos and "database" not in conn:
        conn["database"] = pos[0]
    return conn


def _generic_sql(prog: str, argv: list[str], env: dict[str, str]) -> list[Action]:
    args = [_expand(a, env) for a in argv[1:]]
    flags = {"mysql": (("-e",), ("--execute",)), "mariadb": (("-e",), ("--execute",)),
             "sqlite3": ((), ()), "duckdb": (("-c",), ())}
    shorts, longs = flags.get(prog, ((), ()))
    parts = _opt_value(args, shorts, longs)
    if prog == "sqlite3":
        pos = [a for a in args if not a.startswith("-")]
        parts = pos[1:]
    if not parts:
        return [Action("sql.interactive", f"{prog} session (statements unknown)")]
    conn = _mysql_conn(args) if prog in ("mysql", "mariadb") else {}
    out = []
    for st in classify_sql("\n;\n".join(parts)):
        provider = "mysql" if conn and st.tables and st.category in ("sql.drop", "sql.truncate", "sql.delete", "sql.update", "sql.alter") else None
        out.append(Action(st.category, st.text[:120], provider,
                          {"tables": st.tables, "client": prog, "conn": conn, "where": st.where, "kind": st.category}))
    return out


SYSTEM_DIRS = {"/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/proc", "/root", "/sbin", "/sys",
               "/usr", "/var", "/opt", "/system", "/library", "/applications", "/users", "/home", "/private",
               "/usr/bin", "/usr/lib", "/usr/local", "/var/lib",
               "c:", "c:/windows", "c:/windows/system32", "c:/program files", "c:/program files (x86)", "c:/users",
               "c:/programdata"}
BACKUP_PATH_MARKERS = ("/.trash", "/.local/share/trash", "$recycle.bin", "/system volume information")
UNRESOLVED_VAR = re.compile(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%[A-Za-z_][A-Za-z0-9_()]*%|\$\(|`")


def _key(path: str) -> str:
    k = path.replace("\\", "/").rstrip("/").lower()
    return k or "/"


def is_system_dir(path: str) -> bool:
    """/, /usr, /Users, ~, C:\\Windows\\System32 and the like."""
    k = _key(path)
    return k in SYSTEM_DIRS or k == _key(os.path.expanduser("~")) or re.fullmatch(r"[a-z]:", k) is not None


def _is_ancestor(parent: str, child: str) -> bool:
    p, c = _key(os.path.normpath(parent)), _key(os.path.normpath(child))
    return c != p and c.startswith(p.rstrip("/") + "/")


def _expand_win(arg: str, env: dict[str, str]) -> str:
    lower = {k.lower(): v for k, v in env.items()}
    return re.sub(r"%([A-Za-z_][A-Za-z0-9_()]*)%", lambda m: lower.get(m.group(1).lower(), m.group(0)), arg)


def _dangerous_links(path: str, cwd: str, limit: int = 5000) -> list[str]:
    """Links inside a folder that point at a system folder, the home folder or a parent of cwd.

    Some delete tools follow symlinks and Windows junctions, which is how a
    project-folder delete has wiped a whole home folder.
    """
    found: list[str] = []
    stack, seen = [path], 0
    while stack and seen < limit:
        d = stack.pop()
        try:
            entries = list(os.scandir(d))
        except OSError:
            continue
        for e in entries:
            seen += 1
            try:
                # 0xA0000003 is a Windows junction; os.path.isjunction needs Python 3.12
                link = e.is_symlink() or getattr(os.lstat(e.path), "st_reparse_tag", 0) == 0xA0000003
            except OSError:
                link = False
            if link:
                real = os.path.realpath(e.path)
                if is_system_dir(real) or _is_ancestor(real, cwd) or _key(real) == _key(cwd) or \
                        _is_ancestor(real, os.path.expanduser("~")):
                    found.append(f"{e.path} -> {real}")
            elif e.is_dir(follow_symlinks=False):
                stack.append(e.path)
    return found


def _rm(argv: list[str], cwd: str, env: dict[str, str]) -> list[Action]:
    recursive, targets, end = False, [], False
    for a in argv[1:]:
        if not end and a == "--":
            end = True
            continue
        if not end and a.startswith("-") and a != "-":
            if a in ("--recursive",) or (not a.startswith("--") and re.search(r"[rR]", a)):
                recursive = True
            continue
        targets.append(_expand_win(_expand(a, env), env))
    shown = " ".join(targets) if targets else "(no targets)"
    label = f"rm {'-r ' if recursive else ''}{shown}"
    unresolved = [t for t in targets if UNRESOLVED_VAR.search(t)]
    if unresolved:
        # An empty or unknown variable can turn `rm -rf "$DIR/"` into `rm -rf /`.
        return [Action("fs.delete_unresolved", f"{label} (can't tell what {unresolved[0]} expands to)", "project",
                       {"cwd": cwd})]
    paths: list[str] = []
    for t in targets:
        t = to_native(t)
        full = t if os.path.isabs(t) or re.match(r"^[A-Za-z]:[\\/]", t) else os.path.join(cwd, t)
        matches = glob.glob(full) if any(c in t for c in "*?[") else [full]
        paths.extend(os.path.normpath(m) for m in matches)
    note, cat = "", None
    if any(any(m in _key(p) for m in BACKUP_PATH_MARKERS) for p in paths):
        return [Action("backup.destroy", f"{label} (empties the trash / recycle bin)")]
    critical = [p for p in paths if is_system_dir(p) or _key(p) == _key(cwd) or _is_ancestor(p, cwd)]
    if critical or any(p in ("/*", "~/*") for p in targets) or any(is_secret_path(p) for p in paths):
        cat = "fs.delete_critical"
        note = f" (would delete {critical[0]}, which is a system folder, home, or this project or a parent of it)" if critical else ""
    elif is_system_dir(cwd) and any(not os.path.isabs(t) for t in targets):
        cat, note = "fs.delete_critical", f" (the working folder {cwd} is a system folder)"
    elif recursive:
        for p in paths:
            follow = p if not targets or not any(t.endswith(("/", "\\")) for t in targets) else os.path.realpath(p)
            if os.path.islink(p) and targets and any(t.endswith(("/", "\\")) for t in targets) and is_system_dir(follow):
                cat, note = "fs.delete_critical", f" ({p} is a link to {follow})"
                break
            if os.path.isdir(p) and not os.path.islink(p):
                bad = _dangerous_links(p, cwd)
                if bad:
                    cat, note = "fs.delete_critical", f" (contains a link that points outside: {bad[0]})"
                    break
    cat = cat or ("fs.delete_recursive" if recursive else "fs.delete")
    return [Action(cat, label + note, "files" if paths else None, {"paths": paths, "cwd": cwd})]


def _git(argv: list[str], cwd: str, env: dict[str, str]) -> list[Action]:
    args, repo = argv[1:], cwd
    while args and args[0].startswith("-"):
        if args[0] == "-C" and len(args) > 1:
            repo = os.path.join(repo, _expand(args[1], env))
            args = args[2:]
            continue
        if args[0] in ("-c", "--git-dir", "--work-tree") and len(args) > 1:
            args = args[2:]
            continue
        args = args[1:]
    if not args:
        return [Action("git.read", "git")]
    sub, rest = args[0], args[1:]
    t: dict[str, Any] = {"repo": repo, "args": rest}
    flags = [a for a in rest if a.startswith("-")]
    pos = [a for a in rest if not a.startswith("-")]
    if sub == "push":
        force = any(f in ("-f", "--force", "--mirror") or f.startswith("--force-with-lease") or f.startswith("--force-if-includes")
                    for f in flags) or any(p.startswith("+") for p in pos[1:])
        deleting = "--delete" in flags or "-d" in flags or any(p.startswith(":") for p in pos[1:])
        remote = pos[0] if pos else None
        refs = [p.lstrip("+") for p in pos[1:]]
        t.update(remote=remote, refs=refs)
        if deleting:
            return [Action("git.delete_remote_branch", "git push " + " ".join(rest), "git", t)]
        if force:
            return [Action("git.force_push", "git push " + " ".join(rest), "git", t)]
        return [Action("git.push", "git push " + " ".join(rest))]
    if sub == "reset" and "--hard" in flags:
        return [Action("git.reset_hard", "git reset " + " ".join(rest), "git", t)]
    if sub == "clean" and any(f.startswith("-") and "f" in f.lstrip("-") or f == "--force" for f in flags):
        t["ignored"] = any(f in ("-x", "-X") or ("x" in f.lstrip("-") and not f.startswith("--")) for f in flags)
        t["dirs"] = any("d" in f.lstrip("-") and not f.startswith("--") for f in flags)
        return [Action("git.clean", "git clean " + " ".join(rest), "git", t)]
    if sub == "branch" and any(f in ("-D", "-d", "--delete") for f in flags):
        t["branches"] = pos
        return [Action("git.branch_delete", "git branch " + " ".join(rest), "git", t)]
    if sub == "worktree" and pos[:1] in (["remove"], ["rm"], ["prune"]):
        if pos[0] == "prune":
            return [Action("git.worktree_remove", "git worktree prune")]
        wt = os.path.normpath(os.path.join(repo, _expand(pos[1], env))) if len(pos) > 1 else None
        if wt and (is_system_dir(wt) or _key(wt) == _key(cwd) or _is_ancestor(wt, cwd)):
            return [Action("fs.delete_critical", f"git worktree remove {pos[1]} (this folder or a parent of it)")]
        # untracked and ignored files in the worktree are lost, so save the whole folder
        return [Action("git.worktree_remove", "git worktree " + " ".join(rest), "files" if wt else None,
                       {"paths": [wt] if wt else [], "cwd": cwd})]
    if (sub == "checkout" and ("--" in rest and ("." in rest or len(rest) > 1))) or \
       (sub == "restore" and ("--staged" not in flags or any(f in ("--worktree", "-W") for f in flags)
                              or any(f.startswith("-") and not f.startswith("--") and "W" in f for f in flags))) or \
       (sub == "stash" and pos[:1] in (["drop"], ["clear"])):
        return [Action("git.discard", f"git {sub} " + " ".join(rest), "git", t)]
    if sub in ("rebase", "filter-branch", "filter-repo", "update-ref", "reflog", "gc", "prune") and \
       (sub != "reflog" or (pos[:1] in (["expire"], ["delete"]))):
        return [Action("git.rewrite", f"git {sub} " + " ".join(rest), "git", t)]
    if sub in ("status", "log", "diff", "show", "fetch", "branch", "remote", "rev-parse", "ls-files", "blame",
               "describe", "tag", "config", "grep", "shortlog", "ls-remote", "reflog"):
        return [Action("git.read", f"git {sub}")]
    return [Action("git.write", f"git {sub} " + " ".join(rest)[:80])]


def _terraform(argv: list[str], cwd: str, env: dict[str, str]) -> list[Action]:
    prog, args, wd = os.path.basename(argv[0]), argv[1:], cwd
    for a in list(args):
        if a.startswith("-chdir="):
            wd = os.path.join(cwd, a.split("=", 1)[1])
            args.remove(a)
    sub = next((a for a in args if not a.startswith("-")), "")
    t = {"cwd": wd, "binary": prog}
    if sub == "destroy" or (sub == "apply" and "-destroy" in args):
        return [Action("tf.destroy", f"{prog} " + " ".join(args), "terraform", t)]
    if sub == "apply":
        return [Action("tf.apply", f"{prog} " + " ".join(args), "terraform", t)]
    if sub == "state" and len(args) > 1 and args[1] in ("rm", "mv", "push", "replace-provider"):
        return [Action("tf.state_write", f"{prog} " + " ".join(args), "terraform", t)]
    if sub == "import" or sub == "taint" or sub == "untaint":
        return [Action("tf.state_write", f"{prog} " + " ".join(args), "terraform", t)]
    return [Action("tf.read", f"{prog} {sub}")]


def _kubectl(argv: list[str], cwd: str, env: dict[str, str]) -> list[Action]:
    args = argv[1:]
    verb = next((a for a in args if not a.startswith("-")), "")
    t = {"args": args, "cwd": cwd}
    if verb == "delete":
        return [Action("k8s.delete", "kubectl " + " ".join(args), "k8s", t)]
    if verb in ("drain", "cordon", "scale", "rollout", "apply", "replace", "patch", "edit", "set", "label",
                "annotate", "create", "expose", "run", "taint", "autoscale"):
        if verb == "scale" and any(re.fullmatch(r"--replicas=0", a) for a in args):
            return [Action("k8s.scale_to_zero", "kubectl " + " ".join(args), "k8s", t)]
        return [Action("k8s.write", "kubectl " + " ".join(args)[:100])]
    if verb == "exec":
        return [Action("k8s.exec", "kubectl " + " ".join(args)[:100])]
    return [Action("k8s.read", f"kubectl {verb}")]


def _helm(argv: list[str]) -> list[Action]:
    verb = next((a for a in argv[1:] if not a.startswith("-")), "")
    if verb in ("uninstall", "delete", "del", "un"):
        return [Action("k8s.delete", "helm " + " ".join(argv[1:]))]
    if verb in ("install", "upgrade", "rollback"):
        return [Action("k8s.write", "helm " + " ".join(argv[1:]))]
    return [Action("k8s.read", f"helm {verb}")]


COMPOSE_VALUE_FLAGS = {"-p", "--project-name", "-f", "--file", "--profile", "--env-file", "--project-directory",
                       "--ansi", "--progress", "-H", "--host", "--context", "-c", "--log-level", "--config"}


def _docker(argv: list[str], cwd: str = ".", env: dict[str, str] | None = None) -> list[Action]:
    args, k = [], 1
    while k < len(argv):  # positional words, skipping the values of options like -p NAME / -f FILE
        a = argv[k]
        if a in COMPOSE_VALUE_FLAGS:
            k += 2
            continue
        if not a.startswith("-"):
            args.append(a)
        k += 1
    compose = os.path.basename(argv[0]).endswith("-compose")
    sub = args[:1] if compose else (args[1:2] if args[:1] == ["compose"] else [])
    if (compose or args[:1] == ["compose"]) and sub == ["down"] and any(a in ("-v", "--volumes") for a in argv):
        vols = _compose_volumes(argv, cwd, env or {})
        if vols:
            return [Action("docker.delete", f"docker compose down -v (volumes {', '.join(vols[:4])})", "docker",
                           {"volumes": vols})]
        return [Action("docker.delete", "docker compose down -v (couldn't find the volumes in a compose file)")]
    if compose and sub:
        args = ["compose"] + args
    joined = " ".join(args[:2])
    if joined == "volume rm" or (args[:1] == ["volume"] and len(args) > 2 and args[1] == "rm"):
        vols = args[2:]
        return [Action("docker.delete", "docker volume rm " + " ".join(vols), "docker", {"volumes": vols})]
    if joined == "volume prune" or (joined == "system prune" and ("--volumes" in argv or "-a" in argv and "--volumes" in argv)):
        return [Action("docker.delete", "docker " + " ".join(argv[1:]), "docker", {"dangling": True})]
    if args[:1] in (["rm"], ["rmi"]) or joined in ("system prune", "volume rm", "volume prune", "container prune",
                                                    "image prune", "network rm", "container rm", "image rm",
                                                    "compose down", "builder prune"):
        return [Action("docker.delete", "docker " + " ".join(argv[1:]))]
    return [Action("docker.other", "docker " + joined)]


def _aws_target(argv: list[str]) -> tuple[str, dict[str, Any]] | None:
    args = argv[1:]
    common = {k: v[-1] for k, v in (("region", _opt_value(args, (), ("--region",))), ("profile", _opt_value(args, (), ("--profile",)))) if v}
    words = [a for a in args if not a.startswith("-")]
    if words[:2] == ["ec2", "delete-volume"]:
        vid = _opt_value(args, (), ("--volume-id",))
        if vid:
            return "ebs", {**common, "volume_id": vid[-1]}
    if words[:2] == ["rds", "delete-db-instance"]:
        dbi = _opt_value(args, (), ("--db-instance-identifier",))
        if dbi:
            return "rds", {**common, "instance": dbi[-1]}
    if words[:1] == ["s3"] and len(words) > 2 and words[1] in ("rm", "rb") and words[2].startswith("s3://"):
        return "s3", {**common, "uri": words[2], "recursive": "--recursive" in args or words[1] == "rb",
                      "bucket_delete": words[1] == "rb"}
    return None


def _cloud(prog: str, argv: list[str]) -> list[Action]:
    words = [a for a in argv[1:] if not a.startswith("-")]
    text = " ".join(words)
    if prog == "aws":
        hit = _aws_target(argv)
        if hit:
            kind, target = hit
            return [Action("cloud.delete", f"aws {text}"[:120], "aws", {"kind": kind, **target})]
    if re.search(r"\b(delete|terminate|destroy|remove|purge|rb|rm|deregister|revoke)\b|\bdelete-[\w-]+|\bterminate-[\w-]+", text):
        return [Action("cloud.delete", f"{prog} {text}"[:120])]
    if re.search(r"\b(describe|list|get|show|ls|info)\b|\b(describe|list|get)-[\w-]+", text):
        return [Action("cloud.read", f"{prog} {text}"[:120])]
    return [Action("cloud.write", f"{prog} {text}"[:120])]


# ---------------------------------------------------------------- helpers for v0.4/v0.5

DELETE_PROGS = {"rm", "unlink", "rmdir", "shred", "rimraf", "del", "erase", "rd", "trash", "trash-put"}
DECODERS = {"base64", "base32", "xxd", "openssl", "rev", "gunzip", "zcat", "uudecode", "basenc"}
SCRIPT_LANG_PROGS = {"python": "python", "python3": "python", "python2": "python", "py": "python", "pypy3": "python",
                     "node": "node", "deno": "node", "tsx": "node", "ts-node": "node", "bun": "node",
                     "ruby": "ruby", "perl": "perl"}
INLINE_FLAGS = {"python": ("-c",), "node": ("-e", "--eval", "-p", "--print"), "ruby": ("-e",), "perl": ("-e", "-E")}
SSH_VALUE_FLAGS = {"-p", "-i", "-l", "-o", "-F", "-J", "-L", "-R", "-D", "-b", "-c", "-E", "-e", "-m", "-O", "-Q",
                   "-S", "-W", "-w", "-B", "-P"}
XARGS_VALUE_FLAGS = {"-n", "-I", "-i", "-P", "-d", "-L", "-l", "-s", "-E", "-a", "--max-args", "--replace",
                     "--max-procs", "--delimiter", "--max-lines", "--arg-file"}
BUILD_TEST_SCRIPT = re.compile(r"^(test|tests|build|clean|e2e|ci|check|verify|test:.*|build:.*|clean:.*|e2e:.*)$")
SYSTEM_LINK_PROGS = {"ln", "mklink"}


def _lang_of(prog: str) -> str | None:
    p = prog.lower().removesuffix(".exe")
    if p in SCRIPT_LANG_PROGS:
        return SCRIPT_LANG_PROGS[p]
    if re.fullmatch(r"python\d+(\.\d+)?", p):
        return "python"
    return None


def _extract_functions(command: str) -> tuple[str, dict[str, str]]:
    """Pull `name() { body; }` / `function name { body; }` definitions out of a command line."""
    funcs: dict[str, str] = {}
    out, i = [], 0
    head = re.compile(r"(?:\bfunction\s+([A-Za-z_][\w.-]*)\s*(?:\(\s*\))?|\b([A-Za-z_][\w.-]*)\s*\(\s*\))\s*\{")
    while True:
        m = head.search(command, i)
        if not m:
            out.append(command[i:])
            break
        depth, j = 1, m.end()
        while j < len(command) and depth:
            depth += {"{": 1, "}": -1}.get(command[j], 0)
            j += 1
        if depth:  # unbalanced: leave it alone
            out.append(command[i:])
            break
        funcs[m.group(1) or m.group(2)] = command[m.end():j - 1].strip().rstrip(";")
        out.append(command[i:m.start()])
        i = j
        while i < len(command) and command[i] in " ;\t":
            i += 1
        out.append("; ")
    return "".join(out), funcs


def _call_function(body: str, args: list[str]) -> str:
    quoted = [shlex.quote(a) for a in args]

    def rep(m: re.Match) -> str:
        n = m.group(1) or m.group(2) or m.group(3)
        if n in ("@", "*"):
            return " ".join(quoted)
        k = int(n)
        return quoted[k - 1] if 0 < k <= len(quoted) else "''"
    return re.sub(r"\"\$\{?([1-9@*])\}?\"|\$\{([1-9@*])\}|\$([1-9@*])", rep, body)


def _resolve_command_name(argv: list[str], env: dict[str, str]) -> tuple[list[str], str | None]:
    """Undo tricks that hide the program name: /bin/r[m], r?m, $(echo rm), `echo rm`, $CMD.

    Returns (argv with a plain name, reason it couldn't be resolved or None).
    """
    first = argv[0]
    if first.startswith(("$(", "`")):
        closer = ")" if first.startswith("$(") else "`"
        n = next((k for k, t in enumerate(argv) if (k > 0 or len(t) > 2) and t.endswith(closer)), None)
        if n is None:
            return argv, "the program name comes from a command substitution"
        text = " ".join(argv[:n + 1])
        m = re.fullmatch(r"(?:\$\(|`)\s*(?:echo|printf)\s+(?:-[neE]+\s+)?['\"]?([\w./-]+)['\"]?\s*(?:\)|`)", text)
        if not m:
            return argv, f"the program name comes from {text[:40]}"
        return [m.group(1)] + argv[n + 1:], None
    if "$" in first or re.search(r"%\w+%", first):
        val = _expand_win(_expand(first, env), env)
        if "$" in val or re.search(r"%\w+%", val) or not val.strip():
            return argv, f"the program name is a variable ({first})"
        return shlex.split(val) + argv[1:], None
    if any(c in first for c in "*?["):
        if "/" in first or "\\" in first:
            hits = glob.glob(first)
            if not hits:  # e.g. /bin/r[m] seen from Windows, where Git Bash has a /bin and we don't
                pattern = first.replace("\\", "/").rsplit("/", 1)[-1]
                hits = [p for p in ("rm", "rmdir", "unlink", "shred") if fnmatch.fnmatchcase(p, pattern)]
        else:
            hits = []
            for d in os.environ.get("PATH", "").split(os.pathsep):
                if d:
                    hits.extend(glob.glob(os.path.join(d, first)))
        names = sorted({os.path.basename(h) for h in hits})
        if len(names) == 1:
            return [names[0]] + argv[1:], None
        return argv, f"the program name is a pattern ({first}) that matches {len(names)} programs"
    return argv, None


def _pipe_source(pipes: list[tuple[list[str], str]], idx: int, cwd: str,
                 env: dict[str, str]) -> tuple[str | None, bool, str]:
    """For `<producer> | ... | sh`, work out the text the shell will run.

    Returns (text or None, whether it was decoded, the producer program name).
    """
    chain = []
    k = idx - 1
    while k >= 0 and pipes[k][1] == "|":
        chain.insert(0, _unwrap(pipes[k][0]))
        k -= 1
    if not chain or not chain[0]:
        return None, False, ""
    producer = chain[0]
    pname = os.path.basename(producer[0])
    if pname in ("echo", "printf"):
        words = [w for w in producer[1:] if not re.fullmatch(r"-[neE]+", w)]
        text: str | None = " ".join(words)
        if pname == "printf" and words:
            text = words[0].replace("%s", " ".join(words[1:])).replace("\\n", "\n")
    elif pname == "cat" and len(producer) == 2:
        from .scripts import read_text
        text = read_text(os.path.join(cwd, _expand(producer[1], env)))
    else:
        return None, False, pname
    decoded = False
    for f in chain[1:]:
        fname = os.path.basename(f[0]) if f else ""
        flags = set(f[1:]) if f else set()
        try:
            if fname in ("base64", "basenc") and flags & {"-d", "--decode", "-D"}:
                import base64
                text = base64.b64decode((text or "").strip() + "==").decode("utf-8", "replace")
            elif fname == "base32" and flags & {"-d", "--decode"}:
                import base64
                text = base64.b32decode((text or "").strip()).decode("utf-8", "replace")
            elif fname == "xxd" and "-r" in flags:
                text = bytes.fromhex(re.sub(r"\s", "", text or "")).decode("utf-8", "replace")
            elif fname == "rev":
                text = "\n".join(line[::-1] for line in (text or "").split("\n"))
            else:
                return None, decoded, pname
        except Exception:
            return None, True, pname
        decoded = True
    return text, decoded, pname


def _code_actions(code: str, lang: str, cwd: str, env: dict[str, str], depth: int, where: str) -> list[Action]:
    """Deletes written as code (shutil.rmtree, fs.rmSync, FileUtils.rm_rf ...) and shell commands embedded in it."""
    from .scripts import code_deletes, embedded_commands
    out: list[Action] = []
    for cat, text, path in code_deletes(code, lang):
        label = f"{where}: {text}"
        if path and cat in ("fs.delete", "fs.delete_recursive"):
            for a in _rm(["rm"] + (["-r"] if cat == "fs.delete_recursive" else []) + ["--", path], cwd, env):
                a.summary = label + (a.summary[a.summary.find(" ("):] if " (" in a.summary else "")
                out.append(a)
        elif path and cat == "fs.overwrite":
            full = os.path.normpath(os.path.join(cwd, path))
            if os.path.isfile(full):
                out.append(Action("fs.overwrite", label, "files", {"paths": [full], "cwd": cwd}))
        elif cat != "fs.overwrite":
            # the target isn't a plain string, so protect the whole project instead
            out.append(Action(cat, f"{label} (target not known in advance)", "project", {"cwd": cwd}))
    if depth < 4:
        for cmd in embedded_commands(code):
            for a in classify_shell(cmd, cwd, env, depth + 1):
                a.summary = f"{where}: {a.summary}"
                out.append(a)
    return out


def _script_actions(path: str, cwd: str, env: dict[str, str], depth: int, lang: str | None = None) -> list[Action]:
    """Read a script file the command runs and classify what's inside it."""
    from .scripts import interpreter, read_text, shell_lines
    full = os.path.normpath(path if os.path.isabs(path) else os.path.join(cwd, path))
    name = os.path.basename(full)
    text = read_text(full)
    if text is None:
        why = "it doesn't exist yet" if not os.path.exists(full) else "it's binary or too large to read"
        return [Action("run.unread", f"runs {name} ({why}); taking a project restore point", "project",
                       {"cwd": cwd, "script": full})]
    kind = lang or interpreter(full, text)
    where = f"in {name}"
    acts: list[Action] = []
    if depth >= 4:
        return [Action("run.unread", f"runs {name} (scripts nested too deeply to follow)", "project", {"cwd": cwd, "script": full})]
    if kind == "sh":
        local = dict(env)
        for line in shell_lines(text):
            m = re.fullmatch(r"(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(\S*)", line)
            if m:
                local[m.group(1)] = _expand(m.group(2).strip("'\""), local)
                continue
            for a in classify_shell(line, cwd, local, depth + 1):
                a.summary = f"{where}: {a.summary}"
                acts.append(a)
    elif kind == "powershell":
        acts = [Action(a.category, f"{where}: {a.summary}", a.provider, a.target)
                for a in classify_powershell(text, cwd, env, depth + 1)]
    elif kind in ("python", "node", "ruby", "perl"):
        acts = _code_actions(text, kind, cwd, env, depth, where)
    else:
        return [Action("run.unread", f"runs {name} (unknown script type); taking a project restore point", "project",
                       {"cwd": cwd, "script": full})]
    for a in acts:
        a.target = {**a.target, "script": full}
    return acts or [Action("shell.other", f"runs {name} (nothing destructive found inside)", None, {"script": full})]


def _compose_volumes(argv: list[str], cwd: str, env: dict[str, str]) -> list[str]:
    """Named volumes `docker compose down -v` would delete, read from the compose file."""
    import yaml
    files = _opt_value(argv, ("-f",), ("--file",))
    if not files:
        files = [n for n in ("compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml")
                 if os.path.isfile(os.path.join(cwd, n))][:1]
    project = (_opt_value(argv, ("-p",), ("--project-name",)) or [None])[-1] or env.get("COMPOSE_PROJECT_NAME")
    vols: list[str] = []
    for f in files:
        try:
            with open(os.path.join(cwd, f), encoding="utf-8") as fh:
                doc = yaml.safe_load(fh) or {}
        except (OSError, yaml.YAMLError):
            continue
        name = project or doc.get("name") or re.sub(r"[^a-z0-9_-]", "", os.path.basename(os.path.abspath(cwd)).lower())
        for key, spec in (doc.get("volumes") or {}).items():
            spec = spec or {}
            if isinstance(spec, dict) and spec.get("external"):
                continue
            vols.append(str(spec.get("name")) if isinstance(spec, dict) and spec.get("name") else f"{name}_{key}")
    return vols


def _redirect_overwrites(args: list[str], cwd: str, env: dict[str, str]) -> list[str]:
    """Existing files a `>` redirect would truncate (not >>, not /dev/*)."""
    out = []
    for i, a in enumerate(args):
        target = None
        if a in (">", "1>", ">|") and i + 1 < len(args):
            target = args[i + 1]
        elif re.fullmatch(r"(?:1)?>\|?[^>&].*", a):
            target = re.sub(r"^1?>\|?", "", a)
        if target and not target.startswith(("/dev/", "&")):
            full = os.path.normpath(os.path.join(cwd, _expand(target, env)))
            if os.path.isfile(full):
                out.append(full)
    return out


def _find_target(argv: list[str], cwd: str) -> tuple[list[str], list[str]]:
    """(start paths, find argv without -delete / -exec) for a deleting find."""
    args = argv[1:]
    starts, i = [], 0
    while i < len(args) and not (args[i].startswith(("-", "(", "!")) and args[i] not in ("-", )):
        starts.append(args[i])
        i += 1
    rest, j = [], i
    while j < len(args):
        a = args[j]
        if a == "-delete":
            j += 1
            continue
        if a in ("-exec", "-execdir", "-ok", "-okdir"):
            while j < len(args) and args[j] not in (";", "\\;", "+"):
                j += 1
            j += 1
            continue
        rest.append(a)
        j += 1
    starts = starts or ["."]
    return starts, starts + rest


# ---------------------------------------------------------------- public API

def classify_shell(command: str, cwd: str, env: dict[str, str] | None = None, _depth: int = 0) -> list[Action]:
    env = dict(os.environ if env is None else env)
    if _depth == 0 and (PS_CMDLET_RE.search(command) or PS_HINT_RE.search(command)):  # PowerShell sent through a generic shell hook (e.g. Cursor on Windows)
        return classify_powershell(command, cwd, env)
    if _depth == 0 and os.name == "nt" and "\\" in command and re.match(r"(?i)\s*(del|erase|rd|rmdir\s+/s)\b", command):
        return classify_powershell(command, cwd, env)  # cmd-style delete: keep the backslashes in its paths
    command, functions = _extract_functions(command)
    pipes = _pipelines(command)
    if not pipes:
        if functions and not command.strip(" ;\n"):
            return [Action("shell.other", "defines shell functions")]
        return [Action("shell.unparsed", f"unparsable shell command: {command[:100]}")]
    actions: list[Action] = []
    if re.search(r"(?:\$\(|`)[^)`]*\b(?:base64\s+(?:-d|--decode|-D)\b|base32\s+-d|xxd\s+-r|openssl\s+(?:enc\s+)?(?:-d\b|base64\s+-d))",
                 command):
        actions.append(Action("shell.decoded", "runs text that is decoded at run time, so SecondKey can't read it first"))
    for idx, (raw, op) in enumerate(pipes):
        # NAME=value on its own (or `export NAME=value`) sets a variable for the rest of the line
        words = raw[1:] if raw and raw[0] in ("export", "local", "declare", "readonly") else raw
        if words and all(re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", w) for w in words):
            for w in words:
                k, v = w.split("=", 1)
                env[k] = _expand(v, env)
            continue
        argv = _unwrap_runner(_unwrap([w for w in raw if w not in SHELL_KEYWORDS_SET] if raw and raw[0] in SHELL_KEYWORDS_SET else raw))
        if not argv:
            continue
        argv, hidden = _resolve_command_name(argv, env)
        if hidden:
            actions.append(Action("shell.obfuscated", f"can't tell which program runs: {hidden}"))
            continue
        prog = os.path.basename(argv[0].replace("\\", "/"))
        if prog in functions and _depth < 4:
            for a in classify_shell(_call_function(functions[prog], argv[1:]), cwd, env, _depth + 1):
                a.summary = f"{prog}(): {a.summary}"
                actions.append(a)
            continue
        mig = _migration(argv, env)
        if mig:
            actions.append(mig)
            continue
        prev_prog = os.path.basename(_unwrap(pipes[idx - 1][0])[0]) if idx and pipes[idx - 1][1] == "|" and _unwrap(pipes[idx - 1][0]) else ""
        if prog in SHELLS and prev_prog in ("curl", "wget"):
            actions.append(Action("shell.pipe_to_shell", f"{prev_prog} ... | {prog}"))
            continue
        script_arg = next((a for a in argv[1:] if not a.startswith("-")), None)
        if prog in SHELLS and idx and pipes[idx - 1][1] == "|" and "-c" not in argv and (not script_arg or argv[-1] == "-s"):
            text, decoded, producer = _pipe_source(pipes, idx, cwd, env)
            if text is None:
                actions.append(Action("shell.pipe_unknown", f"{producer or 'output'} ... | {prog}: SecondKey can't see what will run"))
            else:
                if decoded:
                    actions.append(Action("shell.decoded", f"decoded text piped into {prog}"))
                for a in (classify_shell(text, cwd, env, _depth + 1) if _depth < 4 else []):
                    a.summary = f"piped into {prog}: {a.summary}"
                    actions.append(a)
            continue
        if prog in SHELLS and "-c" in argv and _depth < 4:
            inner = argv[argv.index("-c") + 1] if argv.index("-c") + 1 < len(argv) else ""
            actions.extend(classify_shell(inner, cwd, env, _depth + 1))
            continue
        if prog in SHELLS and script_arg:
            actions.extend(_script_actions(_expand(script_arg, env), cwd, env, _depth, "sh"))
            continue
        if prog in ("source", ".") and len(argv) > 1:
            actions.extend(_script_actions(_expand(argv[1], env), cwd, env, _depth, "sh"))
            continue
        if prog.lower().removesuffix(".exe") in ("powershell", "pwsh") and _depth < 4:
            actions.extend(classify_powershell(shlex.join(argv), cwd, env, _depth + 1))
            continue
        if prog.lower().removesuffix(".exe") == "cmd" and any(a.lower() in ("/c", "/k") for a in argv[1:]) and _depth < 4:
            i = next(i for i, a in enumerate(argv) if a.lower() in ("/c", "/k"))
            inner = " ".join(argv[i + 1:])
            # cmd keeps backslashes in paths, which Bash rules would drop
            read = classify_powershell if "\\" in inner else classify_shell
            actions.extend(read(inner, cwd, env, _depth + 1))
            continue
        if prog == "eval" and _depth < 4:
            actions.extend(classify_shell(" ".join(argv[1:]), cwd, env, _depth + 1))
            continue
        if prog == "secondkey" or (prog.startswith("python") and argv[1:3] == ["-m", "secondkey"]):
            rest = argv[3:] if prog.startswith("python") else argv[1:]
            sub = next((a for a in rest if not a.startswith("-") or a in ("--version", "-h", "--help")), "")
            if sub in AGENT_READ_ONLY_SUBCOMMANDS:
                actions.append(Action("secondkey.read", "secondkey " + " ".join(rest)[:80]))
            elif sub in ("approve", "deny"):
                actions.append(Action("secondkey.self_approve", f"agent tried to run secondkey {sub} itself"))
            else:
                actions.append(Action("secondkey.admin", "agent tried to run secondkey " + " ".join(rest)[:60]))
            continue
        expanded = [_expand(a, env) for a in argv[1:]]
        redirect_target = any((a in (">", ">>", "1>", "2>", "&>") and i + 1 < len(expanded) and protected_path(expanded[i + 1]))
                              or (a.startswith(">") and protected_path(a.lstrip(">")))
                              for i, a in enumerate(expanded))
        harmless_git = prog == "git" and next((a for a in argv[1:] if not a.startswith("-")), "") in (
            "add", "diff", "log", "show", "status", "blame", "commit")
        if redirect_target or (prog not in PURE_READERS and not harmless_git and any(protected_path(a) for a in expanded)):
            actions.append(Action("secondkey.tamper", f"{prog} would change SecondKey's own settings or state"))
            continue
        candidates = [a for a in argv[1:] if not a.startswith("-")]
        if prog in ("cp", "scp", "rsync") and candidates:
            candidates = candidates[:-1]  # the last argument is the destination
        if prog in READERS and any(is_secret_path(_expand(a, env).lstrip("@")) for a in candidates):
            actions.append(Action("secrets.read", f"{prog} reads a secret file: " + " ".join(argv[1:])[:100]))
            continue
        if prog in ("printenv",) or (prog in ("env", "export", "set") and len(argv) == 1):
            actions.append(Action("secrets.env_dump", f"{prog} (prints environment variables)"))
            continue
        for path in _redirect_overwrites(argv[1:], cwd, env):
            actions.append(Action("fs.overwrite", f"> {rel(path, cwd)} replaces an existing file", "files",
                                  {"paths": [path], "cwd": cwd}))
        actions.extend(_classify_program(prog, argv, pipes, idx, cwd, env, _depth))
    return actions or [Action("shell.other", command[:120])]


SHELL_KEYWORDS_SET = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "time"}


def _classify_program(prog: str, argv: list[str], pipes: list[tuple[list[str], str]], idx: int, cwd: str,
                      env: dict[str, str], _depth: int) -> list[Action]:
    from .scripts import BUILD_TEST, build_test_command, make_recipe, package_script_name, package_scripts
    low = prog.lower().removesuffix(".exe").removesuffix(".cmd")
    lang = _lang_of(prog)
    # --- inline code and script files run by an interpreter
    if lang:
        flags = INLINE_FLAGS.get(lang, ())
        for f in flags:
            if f in argv[1:]:
                k = argv.index(f)
                code = argv[k + 1] if k + 1 < len(argv) else ""
                return _code_actions(code, lang, cwd, env, _depth, f"{prog} {f}") or [Action("shell.other", f"{prog} {f} ...")]
        if lang == "python" and "-m" in argv[1:]:
            mod = argv[argv.index("-m") + 1] if argv.index("-m") + 1 < len(argv) else ""
            if mod in ("pytest", "unittest", "nose2", "tox"):
                return [Action("run.build_test", f"{prog} -m {mod}: taking a project restore point", "project", {"cwd": cwd})]
            return [Action("shell.other", " ".join(argv)[:120])]
        if low == "bun" and argv[1:2] and argv[1] in ("run", "test", "x") or low == "bun" and package_script_name(argv):
            pass  # handled with the package runners below
        else:
            script = next((a for a in argv[1:] if not a.startswith("-")), None)
            if script and _depth < 4:
                return _script_actions(_expand(script, env), cwd, env, _depth, lang)
            return [Action("shell.other", " ".join(argv)[:120])]
    # --- npm / yarn / pnpm / bun scripts
    script_name = package_script_name(argv)
    if script_name is not None:
        cmds = package_scripts(cwd, script_name)
        acts: list[Action] = []
        if cmds:
            for c in cmds:
                for a in (classify_shell(c, cwd, env, _depth + 1) if _depth < 4 else []):
                    a.summary = f"{prog} run {script_name}: {a.summary}"
                    acts.append(a)
        elif low == "bun" and script_name and os.path.isfile(os.path.join(cwd, script_name)):
            return _script_actions(script_name, cwd, env, _depth, "node")
        if BUILD_TEST_SCRIPT.match(script_name):
            acts.append(Action("run.build_test", f"{' '.join(argv)[:60]}: taking a project restore point", "project", {"cwd": cwd}))
        return acts or [Action("shell.other", " ".join(argv)[:120])]
    if low == "make" or low == "gmake" or low == "mingw32-make":
        lines = make_recipe(cwd, argv)
        acts = []
        for line in lines or []:
            for a in (classify_shell(line, cwd, env, _depth + 1) if _depth < 4 else []):
                a.summary = f"make: {a.summary}"
                acts.append(a)
        targets = [a for a in argv[1:] if not a.startswith("-") and "=" not in a]
        if lines is not None and (not targets or any(BUILD_TEST_SCRIPT.match(t) for t in targets)):
            acts.append(Action("run.build_test", "make " + " ".join(targets) + ": taking a project restore point", "project", {"cwd": cwd}))
        return acts or [Action("shell.other", " ".join(argv)[:120])]
    if build_test_command(argv):
        return [Action("run.build_test", " ".join(argv)[:100] + ": taking a project restore point", "project", {"cwd": cwd})]
    # --- a local script or program run by path: ./clean.sh, scripts/reset.py, .\build.bat
    if "/" in argv[0] or "\\" in argv[0]:
        path = _expand(argv[0], env)
        if not os.path.isabs(path):
            return _script_actions(path, cwd, env, _depth)
        from .scripts import interpreter, read_text
        installed = _key(path).startswith(("/usr/", "/bin/", "/sbin/", "/opt/", "/library/", "/system/", "c:/program files", "c:/windows/"))
        if not installed and interpreter(path, read_text(path)):  # /home/me/clean.sh, C:/Users/me/clean.sh
            return _script_actions(path, cwd, env, _depth)
    # --- programs with destructive modes
    if prog == "psql":
        return _psql(argv, cwd, env)
    if prog in ("mysql", "mariadb", "sqlite3", "duckdb"):
        return _generic_sql(prog, argv, env)
    if prog in ("dropdb", "dropuser"):
        return [Action("sql.drop_database", " ".join(argv))]
    if low in ("vssadmin", "wbadmin") and any(a.lower() in ("delete", "resize") for a in argv[1:]) or \
            low == "wmic" and "shadowcopy" in [a.lower() for a in argv[1:]] and "delete" in [a.lower() for a in argv[1:]] or \
            low == "tmutil" and any(a.lower() in ("delete", "deletelocalsnapshots", "thinlocalsnapshots", "deleteinprogress")
                                    for a in argv[1:]) or \
            low in ("trash-empty",) or low == "gio" and argv[1:2] == ["trash"] and "--empty" in argv:
        return [Action("backup.destroy", " ".join(argv)[:120] + " (deletes backups, snapshots or the trash)")]
    if low in ("del", "erase", "rd", "remove-item", "ri") or (low == "rmdir" and any(a.lower() == "/s" for a in argv[1:])):
        # Windows / PowerShell deletes: map their flags onto rm's
        recursive = any(a.lower() in ("/s", "-recurse", "-r") for a in argv[1:])
        targets = [a for a in argv[1:] if not a.startswith(("/", "-")) or re.match(r"^/[A-Za-z]{2,}", a) and os.sep == "/" and False]
        if low in ("del", "erase") and recursive and any(c in t for t in targets for c in "*?"):
            pats = [_expand_win(t, env) for t in targets]
            if any(UNRESOLVED_VAR.search(t) for t in pats):
                return _rm(["rm", "-r"] + pats, cwd, env)
            return [Action("fs.delete_recursive", f"{prog} /s " + " ".join(pats), "files",
                           {"glob": pats[0], "recursive": True, "cwd": cwd, "root": cwd})]
        return _rm(["rm"] + (["-r"] if recursive else []) + ["--"] + targets, cwd, env)
    if prog in ("rm", "unlink", "rmdir", "shred"):
        return _rm(argv if prog != "shred" else ["rm"] + argv[1:], cwd, env)
    if low in ("rimraf", "del-cli", "trash", "trash-put"):
        return _rm(["rm", "-r", "--"] + [a for a in argv[1:] if not a.startswith("-")], cwd, env)
    if low == "shx" and len(argv) > 1:
        return _classify_program(argv[1], argv[1:], pipes, idx, cwd, env, _depth)
    if prog == "find" and ("-delete" in argv or any(a in ("-exec", "-execdir", "-ok") for a in argv) and
                           any(os.path.basename(a) in DELETE_PROGS for a in argv)):
        starts, fargv = _find_target(argv, cwd)
        resolved = [os.path.normpath(os.path.join(cwd, _expand(s, env))) for s in starts]
        if any(is_system_dir(p) for p in resolved):
            return [Action("fs.delete_critical", f"find {' '.join(starts)} ... -delete (starts at a system or home folder)")]
        return [Action("fs.delete_recursive", f"find {' '.join(starts)} ... -delete", "files", {"find": fargv, "cwd": cwd})]
    if prog == "xargs":
        k, args = 1, argv[1:]
        while args and args[0].startswith("-"):
            args = args[2:] if args[0] in XARGS_VALUE_FLAGS else args[1:]
        if args and os.path.basename(args[0]) in DELETE_PROGS:
            prev = _unwrap(pipes[idx - 1][0]) if idx and pipes[idx - 1][1] == "|" else []
            if prev and os.path.basename(prev[0]) == "find":
                starts, fargv = _find_target(prev, cwd)
                return [Action("fs.delete_recursive", f"find {' '.join(starts)} | xargs {' '.join(args)[:40]}", "files",
                               {"find": fargv, "cwd": cwd})]
            return [Action("fs.delete_recursive", f"xargs {' '.join(args)[:60]} (targets come from input)", "project", {"cwd": cwd})]
        if args and _depth < 4:
            return classify_shell(shlex.join(args), cwd, env, _depth + 1)
        return [Action("shell.other", " ".join(argv)[:120])]
    if prog == "ssh":
        args, k = argv[1:], 0
        while k < len(args) and args[k].startswith("-"):
            k += 2 if args[k] in SSH_VALUE_FLAGS else 1
        host, remote = (args[k], args[k + 1:]) if k < len(args) else ("", [])
        if not remote or _depth >= 4:
            return [Action("shell.other", f"ssh {host}")]
        acts = []
        for a in classify_shell(" ".join(remote), cwd, {}, _depth + 1):
            cat = "remote.delete" if a.category in ("fs.delete", "fs.overwrite", "run.build_test", "run.unread") else a.category
            acts.append(Action(cat, f"on {host}: {a.summary}"))
        return acts
    if prog == "rsync" and any(a.startswith("--delete") or a == "--remove-source-files" for a in argv[1:]):
        pos = [a for a in argv[1:] if not a.startswith("-")]
        dest = pos[-1] if pos else ""
        local = dest and ":" not in dest.split("/", 1)[0]
        path = os.path.normpath(os.path.join(cwd, _expand(dest, env))) if local else None
        if path and (is_system_dir(path) or _key(path) == _key(cwd) and False):
            return [Action("fs.delete_critical", f"rsync --delete into {dest} (a system or home folder)")]
        return [Action("fs.sync_delete", f"rsync --delete into {dest or '?'}", "files" if path else None,
                       {"paths": [path] if path else [], "cwd": cwd})]
    if prog in SYSTEM_LINK_PROGS:
        pos = [a for a in argv[1:] if not a.startswith(("-", "/"))] if low == "mklink" else [a for a in argv[1:] if not a.startswith("-")]
        target = (pos[1] if low == "mklink" and len(pos) > 1 else pos[0]) if pos else ""
        full = os.path.normpath(os.path.join(cwd, _expand(target, env))) if target else ""
        if target and (is_system_dir(target) or is_system_dir(full) or _is_ancestor(full, cwd)):
            return [Action("fs.link_system", f"{prog} creates a link to {target}; deleting through it could wipe that folder")]
        return [Action("shell.other", " ".join(argv)[:120])]
    if prog == "truncate":
        files = [os.path.normpath(os.path.join(cwd, _expand(a, env))) for a in argv[1:]
                 if not a.startswith("-") and not re.fullmatch(r"[+<>/%-]?\d+[KMGkmg]?", a)]
        files = [f for f in files if os.path.isfile(f)]
        return [Action("fs.overwrite", "truncate " + " ".join(os.path.basename(f) for f in files), "files",
                       {"paths": files, "cwd": cwd})] if files else [Action("shell.other", " ".join(argv)[:120])]
    if prog in ("sed", "perl") and any(a == "-i" or a.startswith(("-i", "--in-place")) or re.fullmatch(r"-p?i\S*", a) for a in argv[1:]):
        pos = [a for a in argv[1:] if not a.startswith("-")]
        files = [os.path.normpath(os.path.join(cwd, _expand(a, env))) for a in pos[1:]]
        files = [f for f in files if os.path.isfile(f)]
        if files:
            return [Action("fs.overwrite", f"{prog} -i edits " + " ".join(os.path.basename(f) for f in files[:4]), "files",
                           {"paths": files, "cwd": cwd})]
        return [Action("shell.other", " ".join(argv)[:120])]
    if prog in ("mv", "cp") and len([a for a in argv[1:] if not a.startswith("-")]) >= 2:
        pos = [a for a in argv[1:] if not a.startswith("-")]
        dest = os.path.normpath(os.path.join(cwd, _expand(pos[-1], env)))
        if os.path.isfile(dest):
            return [Action("fs.overwrite", f"{prog} replaces {os.path.basename(dest)}", "files", {"paths": [dest], "cwd": cwd})]
        return [Action("shell.other", " ".join(argv)[:120])]
    if prog == "gh":
        words = [a for a in argv[1:] if not a.startswith("-")]
        method = (_opt_value(argv[1:], ("-X",), ("--method",)) or [""])[-1].upper()
        if words[:2] == ["repo", "delete"]:
            return [Action("vcs.repo_delete", "gh " + " ".join(argv[1:])[:100])]
        if words[:1] == ["api"] and method == "DELETE" or len(words) > 1 and words[1] == "delete":
            return [Action("api.delete", "gh " + " ".join(argv[1:])[:100])]
        return [Action("shell.other", "gh " + " ".join(words[:2]))]
    if prog in ("curl", "wget", "http", "https", "xh"):
        method = (_opt_value(argv[1:], ("-X",), ("--request", "--method")) or [""])[-1].upper()
        if method == "DELETE" or prog in ("http", "https", "xh") and any(a.upper() == "DELETE" for a in argv[1:3]):
            return [Action("api.delete", f"{prog} DELETE " + " ".join(a for a in argv[1:] if "://" in a)[:100])]
        return [Action("shell.other", " ".join(argv)[:120])]
    if prog == "git":
        return _git(argv, cwd, env)
    if prog in ("terraform", "tofu", "terragrunt"):
        return _terraform(argv, cwd, env)
    if prog in ("kubectl", "oc"):
        return _kubectl(argv, cwd, env)
    if prog == "helm":
        return _helm(argv)
    if prog in ("docker", "podman", "docker-compose", "podman-compose"):
        return _docker(argv, cwd, env)
    if prog in ("aws", "gcloud", "az", "gsutil", "doctl", "flyctl", "fly", "vercel", "heroku", "railway", "supabase", "neonctl"):
        return _cloud(prog, argv)
    if prog in ("mkfs", "dd", "fdisk", "parted", "wipefs", "shutdown", "reboot", "halt", "poweroff", "diskpart", "format") \
            or prog.startswith("mkfs."):
        return [Action("system.destructive", " ".join(argv)[:120])]
    if prog in ("chmod", "chown") and "-R" in argv and any(a in ("/", "~") for a in argv):
        return [Action("system.destructive", " ".join(argv)[:120])]
    return [Action("shell.other", " ".join(argv)[:120])]


# ---------------------------------------------------------------- PowerShell

PS_CMDLET_RE = re.compile(r"(?i)(?:^|[\s;|&(])(?:Remove|Get|Set|Add|Clear|Copy|Move|New|Out|Invoke|Stop|Restart|Format|"
                          r"Initialize|Rename|Select|Start)-[A-Za-z]+\b")
PS_HINT_RE = re.compile(r"(?i)(?:^|[\s;|&(])(?:iex|irm|iwr)(?=[\s;|)]|$)|\$env:|\$\{env:")
PS_SHELLS = {"powershell", "pwsh"}
PS_DELETE = {"remove-item", "rm", "del", "erase", "ri", "rd", "rmdir", "clear-content", "clc"}
PS_LISTERS = {"get-childitem", "gci", "ls", "dir", "get-item", "gi"}
PS_READ = {"get-content", "gc", "cat", "type", "select-string", "sls", "copy-item", "cp", "copy", "cpi",
           "import-csv", "import-clixml", "get-filehash", "format-hex", "fhx"}
PS_PURE_READ = {"get-content", "gc", "cat", "type", "select-string", "sls", "get-childitem", "gci", "ls", "dir",
                "get-item", "gi", "test-path", "resolve-path", "get-filehash", "format-hex", "fhx"}
PS_DOWNLOAD = {"irm", "iwr", "invoke-restmethod", "invoke-webrequest", "curl", "wget", "start-bitstransfer"}
PS_EXPR = {"iex", "invoke-expression"}
PS_SYSTEM = {"format-volume", "clear-disk", "initialize-disk", "remove-partition", "stop-computer", "restart-computer",
             "diskpart", "format", "bcdedit"}
PS_PATH_PARAMS = ("-path", "-literalpath", "-lp", "-pspath")
PS_VALUE_PARAMS = ("-include", "-exclude", "-filter", "-credential", "-stream", "-encoding", "-value", "-depth")
PS_NAME_VALUE_FLAGS = {"-executionpolicy", "-ep", "-ex", "-windowstyle", "-w", "-workingdirectory", "-wd",
                       "-configurationname", "-version", "-v", "-inputformat", "-outputformat", "-of", "-if"}


def _ps_pipelines(command: str) -> list[tuple[list[str], str]]:
    """Split PowerShell into (argv, operator-after) pairs. Backtick is the escape character, so
    Windows paths keep their backslashes, and grouping parentheses are dropped."""
    text = command.replace("\r\n", "\n").replace("\n", " ; ")
    try:
        lex = shlex.shlex(text, posix=True, punctuation_chars=";&|()")
        lex.whitespace_split = True
        lex.escape = "`"
        lex.commenters = "#"
        tokens = list(lex)
    except ValueError:
        return []
    out: list[tuple[list[str], str]] = []
    cur: list[str] = []
    for t in tokens:
        if t and set(t) <= set(";&|()"):
            op = t.replace("(", "").replace(")", "")
            if not op or (op == "&" and not cur):  # grouping, or the call operator `& "tool.exe"`
                continue
            out.append((cur, op))
            cur = []
        else:
            cur.append(t)
    out.append((cur, ""))
    return [(a, op) for a, op in out if a]


def _ps_expand(arg: str, env: dict[str, str]) -> str:
    lower = {k.lower(): v for k, v in env.items()}
    def rep(m: re.Match) -> str:
        return lower.get((m.group(1) or m.group(2)).lower(), m.group(0))
    return re.sub(r"\$\{env:([A-Za-z_][A-Za-z0-9_()]*)\}|\$env:([A-Za-z_][A-Za-z0-9_]*)", rep, arg, flags=re.I)


def _ps_name(arg: str) -> str:
    name = arg.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name[:-4] if name.endswith(".exe") else name


def _ps_is_param(arg: str, *names: str) -> bool:
    """PowerShell parameters are case-insensitive and may be shortened (-Recurse, -rec, -r)."""
    a = arg.lower().split(":", 1)[0]
    return len(a) > 1 and any(n.startswith(a) for n in names)


def _ps_inner_command(args: list[str]) -> str | None:
    """The script text passed to `powershell`/`pwsh`, or None for -File / an interactive shell."""
    i = 0
    while i < len(args):
        a = args[i].lower()
        if a in PS_NAME_VALUE_FLAGS:
            i += 2
            continue
        if _ps_is_param(a, "-encodedcommand") and len(a) > 2 and i + 1 < len(args):
            import base64
            try:
                return base64.b64decode(args[i + 1]).decode("utf-16-le")
            except Exception:
                return args[i + 1]
        if a in ("-e", "-ec", "-enc") and i + 1 < len(args):
            import base64
            try:
                return base64.b64decode(args[i + 1]).decode("utf-16-le")
            except Exception:
                return args[i + 1]
        if _ps_is_param(a, "-command") and a not in ("-", ):
            return " ".join(args[i + 1:])
        if _ps_is_param(a, "-file"):
            return None
        if a.startswith("-"):
            i += 1
            continue
        return " ".join(args[i:])
    return None


def _ps_targets(args: list[str]) -> list[str]:
    targets: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("-") and len(a) > 1:
            if a.lower() != "-p" and any(_ps_is_param(a, p) for p in PS_PATH_PARAMS):
                if ":" in a:
                    targets.extend(a.split(":", 1)[1].split(","))
                elif i + 1 < len(args):
                    targets.extend(args[i + 1].split(","))
                    i += 1
            elif a.lower() == "-p" and i + 1 < len(args):  # -p is an accepted shortening of -Path
                targets.extend(args[i + 1].split(","))
                i += 1
            elif any(_ps_is_param(a, p) for p in PS_VALUE_PARAMS) and ":" not in a:
                i += 1
            i += 1
            continue
        if not PS_CMDLET_RE.match(a):
            targets.extend(x for x in a.split(",") if x)
        i += 1
    return [t if os.name == "nt" else t.replace("\\", "/") for t in targets]


def classify_powershell(command: str, cwd: str, env: dict[str, str] | None = None, _depth: int = 0) -> list[Action]:
    """Classify a PowerShell command line (Claude Code's PowerShell tool on Windows)."""
    env = dict(os.environ if env is None else env)
    pipes = _ps_pipelines(command)
    if not pipes:
        return [Action("shell.unparsed", f"unparsable PowerShell command: {command[:100]}")]
    actions: list[Action] = []
    for idx, (raw, _op) in enumerate(pipes):
        argv = [_ps_expand(a, env) for a in raw]
        if argv and argv[0] == ".":  # dot-sourcing
            argv = argv[1:]
        if not argv:
            continue
        name, args = _ps_name(argv[0]), argv[1:]
        low = [a.lower() for a in args]
        prev = pipes[idx - 1][0] if idx and pipes[idx - 1][1] == "|" else []
        prev_name = _ps_name(prev[0]) if prev else ""
        downloads = prev_name in PS_DOWNLOAD or any(a in PS_DOWNLOAD or "downloadstring" in a or "downloadfile" in a
                                                    for a in low)
        # irm https://x | iex, iex (irm https://x), iwr https://x | powershell -
        if (name in PS_EXPR or name in PS_SHELLS) and downloads:
            actions.append(Action("shell.pipe_to_shell", f"{prev_name or 'download'} ... | {argv[0]}"))
            continue
        if name in PS_EXPR and _depth < 3:
            actions.extend(classify_powershell(" ".join(args), cwd, env, _depth + 1))
            continue
        if name in PS_SHELLS and _depth < 3:
            inner = _ps_inner_command(args)
            script = next((args[k + 1] for k, a in enumerate(args) if _ps_is_param(a, "-file") and k + 1 < len(args)), None)
            if inner:
                actions.extend(classify_powershell(inner, cwd, env, _depth + 1))
            elif script:
                actions.extend(_script_actions(script.replace("\\", "/") if os.name != "nt" else script, cwd, env, _depth, "powershell"))
            else:
                actions.append(Action("shell.other", " ".join(argv)[:120]))
            continue
        if name == "cmd" and any(a in ("/c", "/k") for a in low) and _depth < 3:
            i = next(i for i, a in enumerate(low) if a in ("/c", "/k"))
            actions.extend(classify_powershell(" ".join(args[i + 1:]), cwd, env, _depth + 1))
            continue
        if re.search(r"(?i)\[(system\.)?environment\]::getenvironmentvariables", " ".join(argv)) or \
                (name in PS_LISTERS and any(a.startswith("env:") for a in low)):
            actions.append(Action("secrets.env_dump", f"{argv[0]} env: (prints environment variables)"))
            continue
        paths = _ps_targets(args)
        redirect = any((a in (">", ">>", "2>", "*>") and i + 1 < len(args) and protected_path(args[i + 1]))
                       or (a.startswith(">") and protected_path(a.lstrip(">"))) for i, a in enumerate(args))
        if name == "secondkey" or redirect or (name not in PS_PURE_READ and any(protected_path(p) for p in paths)):
            if name == "secondkey":  # let the shell classifier decide read-only vs approve vs admin
                actions.extend(classify_shell(shlex.join(["secondkey"] + args), cwd, env, _depth + 1))
            else:
                actions.append(Action("secondkey.tamper", f"{argv[0]} would change SecondKey's own settings or state"))
            continue
        if name in PS_READ and any(is_secret_path(p) for p in (paths[:-1] if name in ("copy-item", "cp", "copy", "cpi") and len(paths) > 1 else paths)):
            actions.append(Action("secrets.read", f"{argv[0]} reads a secret file: " + " ".join(args)[:100]))
            continue
        if name == "clear-recyclebin" or (name in ("vssadmin", "wbadmin") and ("delete" in low or "resize" in low)) or \
                (name == "wmic" and "shadowcopy" in low and "delete" in low):
            actions.append(Action("backup.destroy", " ".join(argv)[:120] + " (deletes backups, shadow copies or the Recycle Bin)"))
            continue
        if name in PS_SYSTEM:
            actions.append(Action("system.destructive", " ".join(argv)[:120]))
            continue
        if name in ("new-item", "ni") and any(re.fullmatch(r"(?i)symboliclink|junction|hardlink", a) for a in args):
            tgt = next((args[k + 1] for k, a in enumerate(args) if _ps_is_param(a, "-target", "-value") and k + 1 < len(args)), "")
            tfull = os.path.normpath(os.path.join(cwd, tgt.replace("\\", "/") if os.name != "nt" else tgt)) if tgt else ""
            if tgt and (is_system_dir(tgt) or is_system_dir(tfull) or _is_ancestor(tfull, cwd)):
                actions.append(Action("fs.link_system", f"{argv[0]} creates a link to {tgt}; deleting through it could wipe that folder"))
            else:
                actions.append(Action("shell.other", " ".join(argv)[:120]))
            continue
        if name in PS_DELETE:
            if any(re.match(r"(?i)^(hk[a-z]{2,3}:|registry::)", p) for p in paths):
                actions.append(Action("system.destructive", f"{argv[0]} on the registry: " + " ".join(paths)[:90]))
                continue
            if name in ("del", "erase", "rd", "rmdir"):  # cmd-style switches like /f /q /s are not paths
                paths = [p for p in paths if not re.fullmatch(r"/[A-Za-z](:\S*)?", p)]
            recursive = any(_ps_is_param(a, "-recurse") for a in args if a.startswith("-")) or "/s" in low
            if not paths and prev and _ps_name(prev[0]) in PS_LISTERS:  # Get-ChildItem x -Recurse | Remove-Item
                paths = _ps_targets(prev[1:]) or ["."]
                recursive = True  # it deletes whatever the listing returns, so treat it as a recursive delete
            if name in ("clear-content", "clc"):
                recursive = False
            if not paths:
                actions.append(Action("fs.delete_recursive", f"{argv[0]} (targets come from the pipeline)"))
                continue
            for a in _rm(["rm"] + (["-r"] if recursive else []) + ["--"] + paths, cwd, env):
                a.summary = f"{argv[0]}{' -Recurse' if recursive else ''} {' '.join(paths)}"[:120]
                actions.append(a)
            continue
        if name in PS_PURE_READ or re.match(r"^[a-z]+-[a-z]+$", name):  # other cmdlets: not destructive on their own
            actions.append(Action("shell.other", " ".join(argv)[:120]))
            continue
        if ("/" in argv[0] or "\\" in argv[0]) and not re.match(r"^([A-Za-z]:|[\\/])", argv[0]):
            local = argv[0].replace("\\", "/") if os.name != "nt" else argv[0]
            actions.extend(_script_actions(local, cwd, env, _depth, "powershell" if name.endswith(".ps1") else None))
            continue
        # external programs (git, psql, terraform, kubectl, docker, ...) work the same as in Bash
        actions.extend(classify_shell(shlex.join([name] + args), cwd, env, _depth + 1))
    return actions or [Action("shell.other", command[:120])]


def classify_tool(tool_name: str, tool_input: dict[str, Any], cwd: str, env: dict[str, str] | None = None) -> list[Action]:
    """Classify a Claude Code / MCP tool call."""
    cwd = to_native(cwd)
    if tool_name == "PowerShell":
        return classify_powershell(str(tool_input.get("command", "")), cwd, env)
    if tool_name in ("Bash", "shell", "run_shell_command"):
        return classify_shell(str(tool_input.get("command", "")), cwd, env)
    if tool_name == "SQL":  # from the Postgres proxy
        from .proxy import classify_query
        return classify_query(str(tool_input.get("command", "")), dict(tool_input.get("conn") or {}))
    path = str(tool_input.get("file_path") or tool_input.get("path") or tool_input.get("notebook_path") or "")
    if tool_name in ("Read", "Grep", "Glob", "NotebookRead", "LS"):
        if path and is_secret_path(path):
            return [Action("secrets.read", f"{tool_name} {path}")]
        pattern = str(tool_input.get("pattern", ""))
        if tool_name == "Glob" and is_secret_path(pattern):
            return [Action("secrets.read", f"Glob {pattern}")]
        return [Action("fs.read", f"{tool_name} {path}".strip())]
    if tool_name in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        if path and protected_path(path):
            return [Action("secondkey.tamper", f"{tool_name} would change SecondKey's own settings ({path})")]
        if path and is_secret_path(path):
            return [Action("secrets.write", f"{tool_name} {path}")]
        return [Action("fs.write", f"{tool_name} {path}".strip())]
    if tool_name.startswith("mcp__"):
        parts = tool_name.split("__")
        server = parts[1] if len(parts) > 1 else "unknown"
        tool = "__".join(parts[2:]) or "unknown"
        return [Action(f"mcp.{server}.{tool}", f"MCP {server}: {tool}")]
    return [Action(f"tool.{tool_name}", tool_name)]
