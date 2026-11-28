# Changelog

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
