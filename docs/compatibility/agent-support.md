# Multi-Agent Portability & Compatibility Guide (v2.6.0)

`skills/disk-cleanup/` packages one canonical Windows 11 storage investigator skill for multiple coding-agent ecosystems.

## Supported Agent Environments

| Agent | Integration Entry Point | Invocation Policy | Notes |
|---|---|---|---|
| **Google Antigravity** | `skills/disk-cleanup/SKILL.md` (installed to `%USERPROFILE%\.gemini\config\skills\disk-cleanup\`) | User-guided via Antigravity Skill workflow | Supports `references/*`; automatically deployed, SHA-256 tracked, and preserved on upgrade/uninstall by `disk-investigator-setup.exe`. |
| **OpenAI Codex CLI** | `skills/disk-cleanup/agents/openai.yaml` + `SKILL.md` | `allow_implicit_invocation: false` (portable manual adapter) | Packaged portable adapter metadata validated structurally by unit tests; **manual deployment required** (copy `skills/disk-cleanup` into Codex skills dir). Live Codex CLI runtime invocation was not executed in this release. |
| **Claude Code** | `skills/disk-cleanup/adapters/claude-code/SKILL.md` + `../../SKILL.md` | `disable-model-invocation: true` (portable manual adapter) | Packaged portable adapter markdown validated structurally by unit tests; **manual deployment required** (symlink/copy into `.claude/skills/disk-cleanup`). Live Claude Code runtime invocation was not executed in this release. |

## Installer Ownership & Preservation Guarantees
- `installer.py` records SHA-256 digests of `SKILL.md` and `installed_skill_assets` in `%LOCALAPPDATA%\DiskInvestigator\install_manifest.json`.
- If a user customizes `SKILL.md` or any tracked reference/adapter file prior to upgrade, `installer.py` preserves a timestamped `*.user-backup-*` copy before updating.
- `UninstallEngine` removes only unmodified tracked files matching manifest hashes; modified files, user notes, and backups remain untouched.
