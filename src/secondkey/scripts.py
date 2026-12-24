"""Look inside the things a command runs: shell scripts, inline code, npm scripts, Makefiles.

Agents often write a script and then run it (`bash clean.sh`, `npm run clean`,
`python cleanup.py`). The hook only sees the command line, so this module reads
the script from disk and hands its contents back to the classifier. Nothing here
executes anything.
"""

from __future__ import annotations

import json
import os
import re
from typing import Iterator

MAX_SCRIPT_BYTES = 256 * 1024

SHELL_KEYWORDS = {"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "for", "case", "esac",
                  "{", "}", "!", "function", "select", "time", "coproc", "in", "(", ")", "((", "))"}

SHELL_EXTS = (".sh", ".bash", ".zsh", ".ksh", ".command")
PY_EXTS = (".py",)
JS_EXTS = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts")


def read_text(path: str) -> str | None:
    """The file's text, or None if it is missing, too big or binary."""
    try:
        if not os.path.isfile(path) or os.path.getsize(path) > MAX_SCRIPT_BYTES:
            return None
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")


def interpreter(path: str, text: str | None) -> str | None:
    """'sh', 'python', 'node', 'ruby', 'perl' or None, from the extension or shebang."""
    low = path.lower()
    if low.endswith(SHELL_EXTS) or low.endswith((".bat", ".cmd")):
        return "sh"
    if low.endswith(PY_EXTS):
        return "python"
    if low.endswith(JS_EXTS):
        return "node"
    if low.endswith(".rb"):
        return "ruby"
    if low.endswith(".pl"):
        return "perl"
    if low.endswith(".ps1"):
        return "powershell"
    first = (text or "").split("\n", 1)[0]
    if first.startswith("#!"):
        for name, interp in (("python", "python"), ("node", "node"), ("ruby", "ruby"), ("perl", "perl"),
                             ("pwsh", "powershell"), ("bash", "sh"), ("zsh", "sh"), ("sh", "sh"), ("ksh", "sh")):
            if name in first:
                return interp
    return None


def shell_lines(text: str) -> Iterator[str]:
    """Commands of a shell script, one per line, skipping comments and here-doc bodies."""
    text = text.replace("\r\n", "\n").replace("\\\n", " ")
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        i += 1
        if not line or line.startswith("#") or line.startswith(("@echo", "@rem", "rem ", "REM ", "::")):
            continue
        m = re.search(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", line)
        if m:  # skip the here-document body, it is data
            end = m.group(1)
            line = line[:m.start()]
            while i < len(lines) and lines[i].strip() != end:
                i += 1
            i += 1
        yield line.lstrip("@")


# ------------------------------------------------------------------ inline code

_STR = r"""(?:r|b|f|rb|br)?(['"])((?:\\.|(?!\1).)*)\1"""

# (regex, category) for deletes written as code. Group "p" captures a string path when there is one.
CODE_DELETES: dict[str, list[tuple[str, str]]] = {
    "python": [
        (r"shutil\.rmtree\(\s*" + r"(?:(?P<q>['\"])(?P<p>[^'\"]*)(?P=q))?", "fs.delete_recursive"),
        (r"\b(?:os\.(?:remove|unlink|rmdir|removedirs)|send2trash)\(\s*(?:(?P<q>['\"])(?P<p>[^'\"]*)(?P=q))?", "fs.delete"),
        (r"Path\(\s*(?:(?P<q>['\"])(?P<p>[^'\"]*)(?P=q))?[^)]*\)\.(?:unlink|rmdir)\(", "fs.delete"),
        (r"\.unlink\(|\.rmdir\(", "fs.delete"),
        (r"\bopen\(\s*(?:(?P<q>['\"])(?P<p>[^'\"]*)(?P=q))\s*,\s*['\"]w", "fs.overwrite"),
    ],
    "node": [
        (r"\b(?:fs\.)?(?:rmSync|rm|rmdirSync|rmdir|promises\.rm)\(\s*(?:(?P<q>['\"`])(?P<p>[^'\"`]*)(?P=q))?[^)]*recursive", "fs.delete_recursive"),
        (r"\b(?:rimraf(?:\.sync)?|fse?\.(?:remove|removeSync|emptyDir|emptyDirSync)|del(?:Sync)?|deleteAsync)\(\s*(?:(?P<q>['\"`])(?P<p>[^'\"`]*)(?P=q))?", "fs.delete_recursive"),
        (r"\bfs\.(?:unlinkSync|unlink|rmSync|rm|rmdirSync|rmdir|promises\.unlink)\(\s*(?:(?P<q>['\"`])(?P<p>[^'\"`]*)(?P=q))?", "fs.delete"),
        (r"\bfs\.(?:writeFileSync|writeFile)\(\s*(?:(?P<q>['\"`])(?P<p>[^'\"`]*)(?P=q))", "fs.overwrite"),
    ],
    "ruby": [
        (r"FileUtils\.(?:rm_rf|rm_r|remove_dir|remove_entry_secure|rmtree)\(?\s*(?:(?P<q>['\"])(?P<p>[^'\"]*)(?P=q))?", "fs.delete_recursive"),
        (r"(?:FileUtils\.rm(?:_f)?|File\.(?:delete|unlink)|Dir\.(?:delete|rmdir|unlink))\(?\s*(?:(?P<q>['\"])(?P<p>[^'\"]*)(?P=q))?", "fs.delete"),
    ],
    "perl": [
        (r"\b(?:rmtree|remove_tree)\(?\s*(?:(?P<q>['\"])(?P<p>[^'\"]*)(?P=q))?", "fs.delete_recursive"),
        (r"\bunlink\b\s*\(?\s*(?:(?P<q>['\"])(?P<p>[^'\"]*)(?P=q))?", "fs.delete"),
    ],
}

# Shell commands embedded in code: os.system("rm -rf x"), subprocess.run(["rm", "-rf", "x"]), execSync("rm -rf x")
_EMBEDDED_STRING_CALLS = r"(?:os\.system|os\.popen|subprocess\.(?:run|call|check_call|check_output|Popen)|" \
                         r"execSync|exec|spawnSync|spawn|execFileSync|system)"


def embedded_commands(code: str) -> list[str]:
    """Shell command lines that code hands to a shell or runs as a program."""
    out = []
    for m in re.finditer(_EMBEDDED_STRING_CALLS + r"\(\s*" + _STR, code):
        out.append(m.group(2))
    for m in re.finditer(_EMBEDDED_STRING_CALLS + r"\(\s*\[([^\]]*)\]", code):  # argv lists
        parts = [p.group(2) for p in re.finditer(_STR, m.group(1))]
        if parts:
            import shlex
            out.append(shlex.join(parts))
    return out


def code_deletes(code: str, lang: str) -> list[tuple[str, str, str | None]]:
    """(category, matched text, literal path or None) for each delete written in code."""
    hits, seen = [], set()
    for rx, cat in CODE_DELETES.get(lang, []):
        for m in re.finditer(rx, code):
            path = m.groupdict().get("p")
            key = (cat, path, m.start() if not path else None)
            if key in seen:
                continue
            seen.add(key)
            hits.append((cat, m.group(0)[:60], path))
    # a generic `.unlink(` match duplicates a Path(...).unlink( match; keep the one with a path
    if any(p for c, _, p in hits if c == "fs.delete"):
        hits = [h for h in hits if not (h[0] == "fs.delete" and h[2] is None and h[1].startswith("."))]
    return hits


# ------------------------------------------------------------------ npm scripts

PACKAGE_RUNNERS = {"npm", "pnpm", "yarn", "bun"}
_NPM_BUILTIN = {"test": "test", "t": "test", "tst": "test", "start": "start", "stop": "stop", "restart": "restart"}
_NOT_SCRIPTS = {"install", "i", "ci", "add", "remove", "rm", "uninstall", "un", "update", "up", "upgrade", "outdated",
                "audit", "publish", "pack", "link", "init", "create", "login", "logout", "whoami", "view", "info",
                "list", "ls", "exec", "dlx", "x", "config", "cache", "version", "help", "why", "dedupe", "prune"}


def package_script_name(argv: list[str]) -> str | None:
    """`npm run clean`, `npm test`, `yarn clean`, `pnpm run build`, `bun run x` -> the script name."""
    prog = os.path.basename(argv[0]).lower().removesuffix(".cmd").removesuffix(".exe")
    if prog not in PACKAGE_RUNNERS:
        return None
    words = [a for a in argv[1:] if not a.startswith("-")]
    if not words:
        return None
    if words[0] in ("run", "run-script", "rum", "urn"):
        return words[1] if len(words) > 1 else None
    if words[0] in _NPM_BUILTIN:
        return _NPM_BUILTIN[words[0]]
    if prog in ("yarn", "pnpm", "bun") and words[0] not in _NOT_SCRIPTS:
        return words[0]  # `yarn clean` runs the "clean" script
    return None


def package_scripts(cwd: str, name: str) -> list[str] | None:
    """The commands `npm run <name>` would run (pre<name>, <name>, post<name>), or None without package.json."""
    text = read_text(os.path.join(cwd, "package.json"))
    if text is None:
        return None
    try:
        scripts = json.loads(text).get("scripts") or {}
    except (ValueError, AttributeError):
        return None
    out = [scripts[k] for k in (f"pre{name}", name, f"post{name}") if isinstance(scripts.get(k), str)]
    return out


# ------------------------------------------------------------------ Makefiles

_MAKEFILES = ("GNUmakefile", "makefile", "Makefile")


def make_recipe(cwd: str, argv: list[str]) -> list[str] | None:
    """Recipe lines for the targets in a `make` command, read from the Makefile (not run).

    Follows prerequisites that have recipes of their own, expands simple
    variables, and drops the @ - + prefixes. None when there's no Makefile.
    """
    args, makefile, targets, wd, i = argv[1:], None, [], cwd, 0
    while i < len(args):
        a = args[i]
        if a in ("-f", "--file", "--makefile") and i + 1 < len(args):
            makefile, i = args[i + 1], i + 2
            continue
        if a in ("-C", "--directory") and i + 1 < len(args):
            wd, i = os.path.join(cwd, args[i + 1]), i + 2
            continue
        if not a.startswith("-") and "=" not in a:
            targets.append(a)
        i += 1
    path = os.path.join(wd, makefile) if makefile else next(
        (os.path.join(wd, n) for n in _MAKEFILES if os.path.isfile(os.path.join(wd, n))), None)
    text = read_text(path) if path else None
    if text is None:
        return None
    text = text.replace("\\\n", " ")
    variables: dict[str, str] = {}
    rules: dict[str, tuple[list[str], list[str]]] = {}
    first_target = None
    current: list[str] = []
    for raw in text.split("\n"):
        if raw.startswith("\t"):
            for t in current:
                rules[t][1].append(raw.strip())
            continue
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        m = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_.]*)\s*(?:\?|:|::|\+)?=\s*(.*)$", line)
        if m:
            variables[m.group(1)] = m.group(2).strip()
            current = []
            continue
        m = re.match(r"^([^:=\s][^:=]*?)\s*::?\s*([^=].*)?$", line)
        if m and not line.lstrip().startswith((".PHONY", "include", "-include", "export", "define", "endef", "ifeq", "ifneq", "ifdef", "ifndef", "else", "endif")):
            names = m.group(1).split()
            deps = (m.group(2) or "").split(";")[0].split()
            current = names
            for n in names:
                rules.setdefault(n, ([], []))
                rules[n][0].extend(deps)
                if first_target is None and not n.startswith("."):
                    first_target = n
            if m.group(2) and ";" in m.group(2):
                for n in names:
                    rules[n][1].append(m.group(2).split(";", 1)[1].strip())
            continue
        current = []

    def expand(s: str, depth: int = 0) -> str:
        if depth > 5:
            return s
        out = re.sub(r"\$\((\w+)\)|\$\{(\w+)\}", lambda mm: variables.get(mm.group(1) or mm.group(2), mm.group(0)), s)
        return expand(out, depth + 1) if out != s else out

    lines, seen = [], set()

    def walk(t: str, depth: int = 0) -> None:
        if t in seen or depth > 10 or t not in rules:
            return
        seen.add(t)
        deps, recipe = rules[t]
        for d in deps:
            walk(expand(d), depth + 1)
        for r in recipe:
            lines.append(expand(r).lstrip("@-+ "))

    for t in (targets or ([first_target] if first_target else [])):
        walk(t)
    return lines


# ------------------------------------------------------------------ build / test commands

BUILD_TEST = {
    "cargo": {"test", "build", "run", "clean", "bench", "nextest"},
    "go": {"test", "run", "generate", "clean"},
    "gradle": {"test", "build", "clean", "check", "run"},
    "gradlew": {"test", "build", "clean", "check", "run"},
    "mvn": {"test", "clean", "verify", "install", "package"},
    "mvnw": {"test", "clean", "verify", "install", "package"},
    "dotnet": {"test", "build", "clean", "run"},
    "swift": {"test", "build", "run"},
    "mix": {"test", "clean"},
    "flutter": {"test", "clean"},
    "bazel": {"test", "build", "run", "clean"},
}
TEST_RUNNERS = {"pytest", "py.test", "tox", "nox", "jest", "vitest", "mocha", "ava", "karma", "playwright", "cypress",
                "ctest", "phpunit", "rspec", "nosetests"}


def build_test_command(argv: list[str]) -> bool:
    prog = os.path.basename(argv[0]).lower().removesuffix(".exe").removesuffix(".bat").removesuffix(".cmd")
    words = [a for a in argv[1:] if not a.startswith("-")]
    if prog in TEST_RUNNERS:
        return True
    if prog.startswith("python") and argv[1:3] in (["-m", "pytest"], ["-m", "unittest"]):
        return True
    return bool(words) and words[0] in BUILD_TEST.get(prog, ())
