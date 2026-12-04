# Changelog

All notable changes to **Disk Investigator (`disk-cleaner`)** are documented in this file.

## [2.6.0] - 2026-12-04 — Trust & Safety Foundation (Pre-release Restricted Preview)

> **Release Classification**: GitHub Pre-release (`Restricted Preview`). Not intended for GA distribution or stable auto-update promotion. Destructive recycle execution is temporarily disabled (`RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION`) until independent isolated Windows 11 VM verification (`PV01–PV05`) completes.

### Security & Execution Hardening
- **Native Win32 COM Recycle Bin Backend (`disk_investigator/platform/windows/recycle_bin.py`)**:
  - Replaced legacy `SHFileOperationW` deletion calls with pure `ctypes` COM `IFileOperation` + `IFileOperationProgressSink` (`PreDeleteItem` / `PostDeleteItem`).
  - Removed `FOFX_EARLYFAILURE` / `FOPF_NONEWFOLDER` / bypass flags; strictly forbids silent permanent-delete fallback (`os.remove`, `shutil.rmtree`, `SHFileOperationW`).
  - Added pre-flight Recycle Bin eligibility checks (`SHQueryRecycleBinW` + BitBucket `NukeOnDelete` / `MaxCapacity` inspection) and `restore_recycled_item` support, verified on disposable NTFS test fixtures.
  - Added `RestrictedPreviewRecycleBackend` (no CLI flag, env var, or config bypass): production `SafeExecutor` and handlers refuse destructive recycle execution in public pre-release builds with `RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION` until `PV01/PV02` isolated VM verification completes.
- **Native Desktop Human Approval Gate (`disk_investigator/cleanup/approval_gui.py`)**:
  - Added mandatory native Tkinter approval window (`Disk Investigator - Cleanup Authorization`) for `execute-plan --apply`.
  - Default focus on Cancel; Enter guarded; Escape / `WM_CLOSE` / timeout (300s) / headless station fail closed (`DENIED`).
  - Removed all stdin text fallback (`input()` / piped `YES`) and banned bypass flags (`--yes` / `--force` / `--skip-approval` on `execute-plan`).
  - Cryptographic single-use `ApprovalGrant` bound to `plan_id`, `plan_hash`, `selection_hash`, `nonce`, and `expires_at`.
- **CLI Status & Exit-Code Contract (`disk_investigator/cli.py`, `safe_executor.py`)**:
  - `execute-plan` now maps `overall_status` to both structured JSON `"status"` and deterministic process exit codes: `DRY_RUN` (`"dry_run"`, `0`), `SUCCESS` (`"success"`, `0`), `FAILED` (`"failed"`, `1`), `CANCELLED` (`"cancelled"`, `2`), `PARTIAL` (`"partial"`, `3`), `UNCERTAIN` (`"uncertain"`, `4`), `SKIPPED` (`"skipped"`, `5`), prioritizing `UNCERTAIN` and preserving partial side effects. Non-zero exit codes always emit valid JSON on stdout.
- **NTFS File Identity & Anti-TOCTOU Engine (`disk_investigator/platform/windows/file_identity.py`, `filesystem.py`)**:
  - Binds 128-bit NTFS `FileIdInfo`, volume serial number, 64-bit integer file timestamps, ancestor reparse-point chain checks, and bounded `sha256-stat-tree-v1` directory fingerprints (`250,000` entries / `120s` cap) across planning, pre-flight, and COM `PreDeleteItem`.
  - Refuses hardlinks (`nNumberOfLinks > 1`), Alternate Data Streams (`path:stream`), cloud placeholders, non-fixed/non-NTFS drives, and junctions/symlinks.
- **DPAPI Per-User Secret Storage, Schema v3 & Unverified CLI Purge Containment (`disk_investigator/platform/windows/dpapi.py`, `plan_generator.py`, `action_registry.py`, `concurrency.py`)**:
  - Replaced plaintext secret key files with Windows DPAPI user-scope encryption (`CryptProtectData` / `CryptUnprotectData`), restrictive owner-only Win32 DACL (`SetNamedSecurityInfoW`), fail-closed corruption handling, and zero env-override bypasses.
  - Upgraded `CleanupPlan` to strict Schema `v3` with duplicate-key / `NaN` / `Infinity` rejection, explicit expiration deadlines (`TTL=1800s`), cross-process `.lck` concurrency lease, unified `ActionResult` status accounting, and immediate batch halt on `UNCERTAIN`.
  - Downgraded scope-unverified global CLI purges (`docker_builder`, `npm`, `pip`) to `REVIEW_ONLY` across detectors, `ArtifactPolicyEngine`, `PlanGenerator`, `SafeExecutor`, and `ActionRegistry` (`DOCKER_PRUNE_SCOPE_UNVERIFIED` / `CLI_PURGE_SCOPE_UNVERIFIED`).
  - Hardened `UpdateEngine` / `GitHubReleaseClient` to ignore/block `prerelease` and `draft` releases from auto-promoting onto stable users, and fixed `UNINSTALL-FINAL-06` NTFS junction fixture (`0` test skips).

### Declarative Rule Engine & Ecosystem Expansion
- **Stdlib JSON Declarative Rule Engine (`disk_investigator/detectors/rule_engine/`)**:
  - Added schema-validated declarative detector (`Schema v1.0`) supporting only core-anchored root tokens (`USER_HOME`, `LOCAL_APP_DATA`, `ROAMING_APP_DATA`, `PROGRAM_DATA`, `PROGRAM_FILES`, `TEMP`), rejecting traversal/UNC/ADS/`**`/forbidden shell or override keys, never following reparse points, and enforcing resource budgets.
- **13 Priority Ecosystem Definitions (`disk_investigator/rules/`)**:
  - **Bounded cache cleanup eligible (`ELIGIBLE_DECLARATIVE_CAPABILITIES`)**: `browser.firefox`, `browser.brave`, `browser.coccoc`, `developer.jetbrains` (strictly protecting bookmarks, history, logins, cookies, extensions, IDE config, plugins, and `LocalHistory`).
  - **Strictly `INVESTIGATION_ONLY` (D07 barrier)**: `developer.gradle`, `developer.maven`, `developer.nuget`, `developer.go`, `developer.android_sdk`, `developer.android_avd`, `ai_agent.claude_code`, `ai_agent.codex`, `ai_agent.antigravity`.

### Portable Multi-Agent Skill & Documentation
- Refactored `skills/disk-cleanup/` into a portable multi-agent package with canonical `SKILL.md` (`v2.6.0`), `agents/openai.yaml` (`allow_implicit_invocation: false`), `adapters/claude-code/SKILL.md` (`disable-model-invocation: true`), and `references/` guides.
- Updated `installer.py`, `uninstall_core.py`, `build_exe.py`, and `build_installer.py` to bundle `disk_investigator/rules`, Tkinter GUI support, and tracked skill assets while backing up/preserving user-modified skill files.
- Added security & architecture specifications under `SECURITY.md` and `docs/`.

## [2.5.1] - 2026-11-25
- Added non-blocking Tkinter installer GUI (`installer_gui.py`), standalone uninstaller EXE, SWR update engine, and lock ownership handoff.
