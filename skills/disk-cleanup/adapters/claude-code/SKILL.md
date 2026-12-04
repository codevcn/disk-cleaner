---
name: disk-cleanup
description: "Safe Windows 11 storage investigation and human-gated Recycle Bin cleanup using Disk Investigator v2.6.0."
disable-model-invocation: true
---

# Disk Cleanup (Claude Code Adapter — v2.6.0)

Canonical safety specification: `../../SKILL.md` and `../../references/`.

## Execution Rules for Claude Code
1. Always invoke read-only inspection first:
   - `disk_investigator discover-capabilities`
   - `disk_investigator investigate`
   *(Fall back to `python -m disk_investigator ...` only if running inside the source checkout without `disk_investigator.exe` on `PATH`.)*
2. Respect `INVESTIGATION_ONLY` ecosystems (`developer.gradle`, `developer.maven`, `developer.nuget`, `developer.go`, `developer.android_sdk`, `developer.android_avd`, `ai_agent.claude_code`, `ai_agent.codex`, `ai_agent.antigravity`): present footprint diagnostics only; never include them in cleanup actions.
3. Generate and preview plans before asking the user to run `--apply`:
   - `disk_investigator cleanup-plan`
   - `disk_investigator execute-plan <plan_id> --items <ids>` (dry-run default)
4. Destructive authorization uses the native Windows Tkinter approval GUI (`execute-plan ... --apply`). Never supply `--yes`/`--force`, never pipe stdin, and never automate clicking the GUI dialog.
5. Wait for user confirmation before running `--apply`, parse stdout JSON even when exit code is non-zero (`0`–`5`, where `1` = `failed` including plan errors, `2` = `cancelled`, `3` = `partial` including mixed-validity dry-runs, `4` = `uncertain`, `5` = `skipped`), and report exact statuses/reason codes (`RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION`, `DOCKER_PRUNE_SCOPE_UNVERIFIED`, `CLI_PURGE_SCOPE_UNVERIFIED`, `UNCERTAIN`).
