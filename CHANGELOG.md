# Changelog

## 0.4.2

- **`secondkey uninstall`** removes the Claude Code and Cursor hooks from every project SecondKey knows about, keeps your
  other settings, then looks again and lists anything left. `--here` does one project, `--dry-run` only shows the plan,
  `--purge` also deletes restore points, the audit log and policy files.
- **`secondkey undo` shows what will change first:** files that come back, files you changed since, and a diff.
  `--diff` shows all of it, and `--dry-run --diff` looks without touching anything. Secret files are listed without
  their contents. For Postgres it shows how many rows each table has now.
- **Undo no longer deletes newer files.** `undo --force` on a folder used to replace the whole folder, losing files
  created after the snapshot. It now puts the saved files back and leaves newer ones alone.
- Undo only stops when a file really changed. A folder that exists again with the same contents is no longer a conflict,
  and when you're asked to confirm, saying yes to the overwrite you were shown is enough (`--yes` still needs `--force`).
- README: how SecondKey is different.

## 0.4.1

The test suite now runs on Windows and macOS as well as Linux. macOS passed as it was; Windows did not.

- **Windows: missing restore points.** `git clean` and `find ... -delete` could run without a snapshot after approval.
  Both now save the files first.
- **Windows: Git Bash paths** such as `/c/Users/me/project` are understood, so deletes that use them are snapshotted and
  the project and system folder checks apply.
- **Windows: non-English file names** and settings are read as UTF-8, so those files are protected too.
- Windows: the audit log is locked while writing, so parallel agents can't break its hash chain; tools are never run
  from the project folder; `.cmd` tools such as `neonctl` are found; junctions are detected on Python before 3.12.
- Scripts run by absolute path (`/home/me/clean.sh`) are read before they run, like relative ones.
- The guards on secrets and on SecondKey's own files ignore upper/lower case.

## 0.4.0

Gaps found in real agent incidents, closed.

- **Scripts are read before they run.** `bash clean.sh`, `./x.sh`, `source x.sh`, `python x.py`, `node x.js`, Ruby,
  Perl and `.ps1` files are read from disk, and each command or delete inside is judged like the same thing typed
  directly. `npm/yarn/pnpm/bun run X` looks the script up in `package.json` (with pre/post scripts and nested
  `npm run`); `make X` reads the Makefile recipe and its prerequisites without running anything.
- **Project restore points** before tests, builds, clean targets and scripts SecondKey can't read (`cargo test`,
  `pytest`, `npm test`, `make clean`, Gradle, Maven, `dotnet`, a compiled `./tool`). In a git repo it saves only
  changed and untracked files plus the HEAD commit, and reuses the last one while nothing changes. `undo` puts back
  missing files and keeps files you edited since, unless `--force`.
- **Scripts the agent wrote** (via Write/Edit in the last 24 hours) are held when they delete or overwrite files.
- **Disguised commands:** `/bin/r[m]`, `$(echo rm)`, `` `echo rm` ``, `$CMD`, base64/hex/reversed text piped into a
  shell (decoded and judged), unknown output piped into a shell, and decoding inside `$(...)`.
- **Shell functions:** `f(){ ...; }; f args` is judged by its body, with the arguments filled in.
- **Variables:** `H=...; rm -rf $H` resolves `H`; a delete whose target is an unset `$VAR` or `%VAR%` is held
  instead of guessed (an empty variable is how `rm -rf "$DIR/"` becomes `rm -rf /`).
- **Inline code:** `python -c`, `node -e`, `ruby -e`, `perl -e` deletes (`shutil.rmtree`, `fs.rmSync`,
  `FileUtils.rm_rf` ...) and shell commands inside `os.system` / `subprocess` / `execSync`.
- **New categories:** `backup.destroy` (deny: `Clear-RecycleBin`, `vssadmin delete shadows`, `wmic shadowcopy
  delete`, `tmutil deletelocalsnapshots`, emptying the trash), `fs.link_system` (links/junctions to `/`, `~`,
  `/Users`, `C:\`), `git.worktree_remove`, `fs.sync_delete` (`rsync --delete`), `api.delete` (`curl -X DELETE`,
  `gh api -X DELETE`), `vcs.repo_delete` (`gh repo delete`), `remote.delete` (`ssh host rm ...`), `fs.overwrite`
  (`> file`, `truncate`, `sed -i`, `mv`/`cp` onto an existing file; snapshot, then allow).
- **Safer deletes:** deleting the project folder, a parent of it or a system folder is denied; so is any delete when
  the working folder itself is a system folder; recursive deletes of a folder containing a link to a system or home
  folder are denied; `find / -delete` is denied.
- **Better snapshots:** `find ... -delete` and `find | xargs rm` save only the files `find` matches; `del /s *.log`
  saves the matching files; `docker compose down -v` archives the volumes named in the compose file;
  `git worktree remove` saves the worktree folder, ignored files included.
- `git restore --worktree --staged` is now treated as discarding changes; `cmd /c ...` is looked inside from Bash.
- Hold messages now include a plain-English summary next to the category.
- Policy files written before 0.4 get the built-in rules for the new categories (unless they mention them).
  New policies are `version: 2`.

## 0.3.0

- **PowerShell support.** Claude Code's PowerShell tool on Windows, and PowerShell sent through Cursor or Git Bash, is
  now parsed as PowerShell:
  - `Remove-Item -Recurse` and its aliases (`rm`, `del`, `ri`, `rd`), shortened parameters (`-r`, `-fo`),
    `-Path` / `-LiteralPath`, and `Get-ChildItem ... | Remove-Item` are held, with a restore point.
  - Download-and-run (`irm ... | iex`, `iex (irm ...)`, `DownloadString`) is blocked.
  - Secrets are protected: `Get-Content .env`, `Copy-Item .env`, `Get-ChildItem env:`.
  - Writes to SecondKey's own settings (`Set-Content`, `Out-File`, redirection) are blocked.
  - `Format-Volume`, registry deletes and `vssadmin delete shadows` are classed as destructive.
  - `powershell -Command`, `-EncodedCommand`, `cmd /c` and `Invoke-Expression '...'` are looked inside.
  - Backtick escaping keeps Windows paths intact.
- **Easier approvals.**
  - `secondkey approve` / `deny` no longer need an id when only one request is pending.
  - `--last` picks the newest request.
  - Ids work without the `req_` prefix.
- README: new 26-second demo (GIF, plus an MP4 with sound).

## 0.2.2

- README visuals: logo, demo GIF and video, how-it-works diagram.

## 0.2.1

- Install from PyPI (`pipx install secondkey`), Windows fixes and `doctor` improvements.

## 0.2.0

- Postgres wire-protocol proxy, migration-tool rules, MySQL / Docker / AWS / Kubernetes / Terraform snapshots,
  retention and pruning, built-in guard against the agent approving itself.
