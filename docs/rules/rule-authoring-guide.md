# Declarative Rule Authoring Guide (Schema v1.0)

Bundled rules live under `disk_investigator/rules/` and execute via `DeclarativeRuleDetector` (`detectors/rule_engine/`). Rules describe *where* to inspect safely — they **never** execute commands or override compiled policy barriers.

## Security Constraints Enforced at Load Time
1. **Strict JSON Parsing**: Duplicate keys, `NaN`, `Infinity`, non-object roots, and files over `256 KB` are rejected.
2. **Forbidden Keys**: `command`, `script`, `shell`, `executable`, `delete`, `force`, `safe_override`, `risk_override`, `approval_override`, `run`, `powershell`, `cmd` are rejected anywhere in the JSON document.
3. **Anchored Root Tokens Only**: `base_token` must be one of:
   - `USER_HOME`, `LOCAL_APP_DATA`, `ROAMING_APP_DATA`, `PROGRAM_DATA`, `PROGRAM_FILES`, `TEMP`
4. **Constrained Relative Patterns**:
   - Up to `6` backslash-separated segments, single-level `*` wildcard only (`**` is rejected).
   - No `..`, leading `/` or `\`, drive letters (`C:`), UNC prefixes (`\\`), Alternate Data Streams (`:`), `%VAR%`, `~`, or NUL bytes.
5. **Resource Budgets**:
   - `max_depth <= 5`, `max_entries <= 25000`, `max_candidates <= 200`, `timeout_sec <= 10.0`.
6. **D07 Compiled Capability Barrier**:
   - `mode: "cleanup_candidate"` is permitted **only** for compiled `ELIGIBLE_DECLARATIVE_CAPABILITIES` (`browser.firefox`, `browser.brave`, `browser.coccoc`, `developer.jetbrains`), with `user_data_probability: "LOW"`, `regenerability: "FULL"`, and non-protected cache paths.
   - All `INVESTIGATION_ONLY` ecosystems (`gradle`, `maven`, `nuget`, `go`, `android_sdk`, `android_avd`, `claude_code`, `codex`, `antigravity`) must use `mode: "investigation_only"` (`REVIEW_ONLY` or `BLOCK`).
