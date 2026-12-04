"""
Strict validator for JSON declarative detection rules (fail-closed, stdlib-only).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

from ...models import (
    ArtifactCategory,
    ArtifactDomain,
    Confidence,
    RecommendedAction,
    RecoveryCost,
    Regenerability,
    UserDataProbability,
)
from ...policy_constants import (
    ELIGIBLE_DECLARATIVE_CAPABILITIES,
    INVESTIGATION_ONLY_CAPABILITIES,
    INVESTIGATION_ONLY_OWNER_APPS,
    JETBRAINS_PROTECTED_NAMES,
    PROTECTED_BROWSER_NAMES,
)
from .models import (
    ALLOWED_ROOT_TOKENS,
    FORBIDDEN_KEYS,
    GLOBAL_MAX_CANDIDATES,
    GLOBAL_MAX_DEPTH,
    GLOBAL_MAX_ENTRIES,
    GLOBAL_MAX_TIMEOUT_SEC,
    MAX_PATTERN_SEGMENTS,
    MAX_RULE_FILE_BYTES,
    SUPPORTED_SCHEMA_VERSION,
    DeclarativeRule,
    RuleBudgetSpec,
    RuleTargetSpec,
    RuleValidationError,
)

RULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")
PROCESS_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.exe$", re.IGNORECASE)

ALLOWED_TOP_KEYS = frozenset({
    "schema_version",
    "rule_id",
    "ecosystem",
    "capability_id",
    "domain",
    "owner_app",
    "mode",
    "process_guard",
    "budget",
    "targets",
    "description",
})

ALLOWED_BUDGET_KEYS = frozenset({
    "max_depth",
    "max_entries",
    "max_candidates",
    "timeout_sec",
})

ALLOWED_TARGET_KEYS = frozenset({
    "name",
    "base_token",
    "pattern",
    "artifact_type",
    "category",
    "recommended_action",
    "user_data_probability",
    "regenerability",
    "recovery_cost",
    "confidence",
    "target_kind",
    "exclude_names",
    "exclude_subpaths",
    "description",
})


def _reject_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise RuleValidationError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


def _reject_invalid_constant(const_str: str) -> Any:
    raise RuleValidationError(f"Non-standard JSON constant '{const_str}' rejected.")


def parse_strict_rule_json(raw_json: str) -> Dict[str, Any]:
    """Parse rule JSON strictly without duplicate keys or NaN/Infinity constants."""
    if len(raw_json.encode("utf-8", errors="replace")) > MAX_RULE_FILE_BYTES:
        raise RuleValidationError("Rule file exceeds maximum allowed size.")
    try:
        parsed = json.loads(
            raw_json,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_invalid_constant,
        )
    except RuleValidationError:
        raise
    except Exception as exc:
        raise RuleValidationError(f"Malformed rule JSON: {exc}") from exc

    if not isinstance(parsed, dict):
        raise RuleValidationError("Rule JSON root must be an object.")
    return parsed


def _scan_forbidden_keys(node: Any) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            if not isinstance(k, str):
                raise RuleValidationError("Rule keys must be strings.")
            if k.strip().lower() in FORBIDDEN_KEYS:
                raise RuleValidationError(f"Forbidden key '{k}' is rejected in declarative rules.")
            _scan_forbidden_keys(v)
    elif isinstance(node, list):
        for item in node:
            _scan_forbidden_keys(item)


def _validate_relative_pattern(pattern: Any, field_name: str = "pattern") -> Tuple[str, ...]:
    if not isinstance(pattern, str) or not pattern.strip():
        raise RuleValidationError(f"'{field_name}' must be a non-empty string.")
    if "\x00" in pattern:
        raise RuleValidationError(f"NUL byte rejected in '{field_name}'.")
    if pattern.startswith(("/", "\\")) or pattern.startswith("~"):
        raise RuleValidationError(f"Absolute or home-relative prefix rejected in '{field_name}': {pattern}")
    if ":" in pattern or "$" in pattern or "%" in pattern:
        raise RuleValidationError(f"Drive letter, ADS, or variable token rejected in '{field_name}': {pattern}")
    if "**" in pattern:
        raise RuleValidationError(f"Unbounded recursive glob '**' rejected in '{field_name}': {pattern}")
    if any(ch in pattern for ch in ('"', "<", ">", "|", ";", "&", "`")):
        raise RuleValidationError(f"Disallowed shell/path character in '{field_name}': {pattern}")

    raw_parts = pattern.replace("/", "\\").split("\\")
    segments: List[str] = []
    for seg in raw_parts:
        if not seg or seg == "." or seg == "..":
            raise RuleValidationError(f"Traversal or empty path segment rejected in '{field_name}': {pattern}")
        if seg.count("*") > 2:
            raise RuleValidationError(f"Excessive wildcards in segment '{seg}'.")
        segments.append(seg)

    if len(segments) > MAX_PATTERN_SEGMENTS:
        raise RuleValidationError(
            f"Pattern '{pattern}' exceeds max segment depth ({MAX_PATTERN_SEGMENTS})."
        )
    return tuple(segments)


def _validate_exclusion_list(values: Any, label: str) -> Tuple[str, ...]:
    if values is None:
        return ()
    if not isinstance(values, list):
        raise RuleValidationError(f"'{label}' must be a list of strings.")
    cleaned: List[str] = []
    for val in values:
        if not isinstance(val, str) or not val.strip():
            raise RuleValidationError(f"Entries in '{label}' must be non-empty strings.")
        if any(tok in val for tok in ("..", "\x00", ":", "%", "$", "**")):
            raise RuleValidationError(f"Unsafe token in '{label}': {val}")
        cleaned.append(val.strip().lower())
    return tuple(cleaned)


def _parse_budget(raw_budget: Any) -> RuleBudgetSpec:
    if raw_budget is None:
        return RuleBudgetSpec()
    if not isinstance(raw_budget, dict):
        raise RuleValidationError("'budget' must be a JSON object.")
    unknown = set(raw_budget.keys()) - ALLOWED_BUDGET_KEYS
    if unknown:
        raise RuleValidationError(f"Unknown keys in 'budget': {sorted(unknown)}")

    max_depth = raw_budget.get("max_depth", 4)
    max_entries = raw_budget.get("max_entries", 10_000)
    max_candidates = raw_budget.get("max_candidates", 50)
    timeout_sec = raw_budget.get("timeout_sec", 5.0)

    if not isinstance(max_depth, int) or isinstance(max_depth, bool) or not (1 <= max_depth <= GLOBAL_MAX_DEPTH):
        raise RuleValidationError(f"budget.max_depth must be integer 1..{GLOBAL_MAX_DEPTH}.")
    if not isinstance(max_entries, int) or isinstance(max_entries, bool) or not (1 <= max_entries <= GLOBAL_MAX_ENTRIES):
        raise RuleValidationError(f"budget.max_entries must be integer 1..{GLOBAL_MAX_ENTRIES}.")
    if (
        not isinstance(max_candidates, int)
        or isinstance(max_candidates, bool)
        or not (1 <= max_candidates <= GLOBAL_MAX_CANDIDATES)
    ):
        raise RuleValidationError(f"budget.max_candidates must be integer 1..{GLOBAL_MAX_CANDIDATES}.")
    if (
        not isinstance(timeout_sec, (int, float))
        or isinstance(timeout_sec, bool)
        or not (0 < float(timeout_sec) <= GLOBAL_MAX_TIMEOUT_SEC)
    ):
        raise RuleValidationError(f"budget.timeout_sec must be in (0, {GLOBAL_MAX_TIMEOUT_SEC}].")

    return RuleBudgetSpec(
        max_depth=max_depth,
        max_entries=max_entries,
        max_candidates=max_candidates,
        timeout_sec=float(timeout_sec),
    )


def validate_rule_dict(raw: Dict[str, Any], source_file: str = "") -> DeclarativeRule:
    """Validate a parsed JSON dictionary into an immutable DeclarativeRule."""
    if not isinstance(raw, dict):
        raise RuleValidationError("Rule root must be a dict.")

    _scan_forbidden_keys(raw)

    unknown_top = set(raw.keys()) - ALLOWED_TOP_KEYS
    if unknown_top:
        raise RuleValidationError(f"Unknown top-level keys in rule: {sorted(unknown_top)}")

    schema_version = raw.get("schema_version")
    if schema_version != SUPPORTED_SCHEMA_VERSION:
        raise RuleValidationError(
            f"Unsupported rule schema_version '{schema_version}' (expected '{SUPPORTED_SCHEMA_VERSION}')."
        )

    rule_id = raw.get("rule_id")
    if not isinstance(rule_id, str) or not RULE_ID_RE.match(rule_id):
        raise RuleValidationError(f"Invalid rule_id '{rule_id}'.")

    ecosystem = raw.get("ecosystem")
    capability_id = raw.get("capability_id")
    owner_app = raw.get("owner_app")
    if not all(isinstance(v, str) and v.strip() for v in (ecosystem, capability_id, owner_app)):
        raise RuleValidationError("ecosystem, capability_id, and owner_app must be non-empty strings.")

    capability_id = capability_id.strip()
    owner_app_clean = owner_app.strip()

    try:
        domain = ArtifactDomain(raw.get("domain"))
    except Exception as exc:
        raise RuleValidationError(f"Invalid domain '{raw.get('domain')}'.") from exc

    mode = raw.get("mode")
    if mode not in ("cleanup_candidate", "investigation_only"):
        raise RuleValidationError(f"Invalid rule mode '{mode}'.")

    # Enforce D07: investigation-only ecosystems may NEVER use cleanup_candidate mode.
    if capability_id in INVESTIGATION_ONLY_CAPABILITIES or owner_app_clean.lower() in INVESTIGATION_ONLY_OWNER_APPS:
        if mode != "investigation_only":
            raise RuleValidationError(
                f"SECURITY REFUSAL: Capability '{capability_id}' is strictly investigation-only (D07)."
            )
    if mode == "cleanup_candidate" and capability_id not in ELIGIBLE_DECLARATIVE_CAPABILITIES:
        raise RuleValidationError(
            f"SECURITY REFUSAL: Capability '{capability_id}' is not allowlisted for declarative cleanup."
        )

    raw_guard = raw.get("process_guard", [])
    if not isinstance(raw_guard, list):
        raise RuleValidationError("'process_guard' must be a list.")
    guards: List[str] = []
    for proc in raw_guard:
        if not isinstance(proc, str) or not PROCESS_NAME_RE.match(proc.strip()):
            raise RuleValidationError(f"Invalid process_guard entry '{proc}'.")
        guards.append(proc.strip())

    budget = _parse_budget(raw.get("budget"))

    raw_targets = raw.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise RuleValidationError("'targets' must be a non-empty list.")
    if len(raw_targets) > 40:
        raise RuleValidationError("Rule exceeds maximum target definitions (40).")

    parsed_targets: List[RuleTargetSpec] = []
    for idx, t in enumerate(raw_targets):
        if not isinstance(t, dict):
            raise RuleValidationError(f"targets[{idx}] must be an object.")
        unknown_t = set(t.keys()) - ALLOWED_TARGET_KEYS
        if unknown_t:
            raise RuleValidationError(f"Unknown keys in targets[{idx}]: {sorted(unknown_t)}")

        t_name = t.get("name")
        if not isinstance(t_name, str) or not t_name.strip():
            raise RuleValidationError(f"targets[{idx}].name must be a non-empty string.")

        base_token = t.get("base_token")
        if not isinstance(base_token, str) or base_token not in ALLOWED_ROOT_TOKENS:
            raise RuleValidationError(f"Disallowed or missing base_token '{base_token}' in targets[{idx}].")

        segments = _validate_relative_pattern(t.get("pattern"), f"targets[{idx}].pattern")
        norm_pattern = "\\".join(segments)

        artifact_type = t.get("artifact_type")
        if not isinstance(artifact_type, str) or not artifact_type.strip():
            raise RuleValidationError(f"targets[{idx}].artifact_type must be non-empty.")

        try:
            category = ArtifactCategory(t.get("category"))
            rec_action = RecommendedAction(t.get("recommended_action"))
            udp = UserDataProbability(t.get("user_data_probability"))
            regen = Regenerability(t.get("regenerability"))
            rec_cost = RecoveryCost(t.get("recovery_cost"))
            confidence = Confidence(t.get("confidence", Confidence.HIGH.value))
        except Exception as exc:
            raise RuleValidationError(f"Invalid enum value in targets[{idx}]: {exc}") from exc

        target_kind = t.get("target_kind", "any")
        if target_kind not in ("any", "dir", "file"):
            raise RuleValidationError(f"Invalid target_kind '{target_kind}' in targets[{idx}].")

        # Cleanup eligibility invariants per target (fail-closed)
        if mode == "investigation_only" and rec_action not in (
            RecommendedAction.REVIEW_ONLY,
            RecommendedAction.BLOCK,
            RecommendedAction.KEEP,
        ):
            raise RuleValidationError(
                f"SECURITY REFUSAL: Investigation-only rule target '{t_name}' cannot propose action '{rec_action.value}'."
            )

        if rec_action in (RecommendedAction.RECYCLE_KNOWN_CACHE, RecommendedAction.TYPED_CLEANUP):
            if mode != "cleanup_candidate" or capability_id not in ELIGIBLE_DECLARATIVE_CAPABILITIES:
                raise RuleValidationError(
                    f"SECURITY REFUSAL: Target '{t_name}' cannot propose cleanup action '{rec_action.value}'."
                )
            if udp != UserDataProbability.LOW or regen != Regenerability.FULL:
                raise RuleValidationError(
                    f"SECURITY REFUSAL: Cleanup target '{t_name}' must have user_data_probability=LOW and regenerability=FULL."
                )
            leaf_lower = Path(norm_pattern).name.lower()
            parts_lower = [s.lower() for s in segments]
            if leaf_lower in PROTECTED_BROWSER_NAMES or leaf_lower in ("user data", "profiles"):
                raise RuleValidationError(
                    f"SECURITY REFUSAL: Cleanup target '{t_name}' points to protected profile data '{norm_pattern}'."
                )
            if capability_id == "developer.jetbrains" and any(p in JETBRAINS_PROTECTED_NAMES for p in parts_lower):
                raise RuleValidationError(
                    f"SECURITY REFUSAL: JetBrains cleanup target '{t_name}' references protected path '{norm_pattern}'."
                )

        parsed_targets.append(
            RuleTargetSpec(
                name=t_name.strip(),
                base_token=base_token,
                pattern=norm_pattern,
                artifact_type=artifact_type.strip(),
                category=category,
                recommended_action=rec_action,
                user_data_probability=udp,
                regenerability=regen,
                recovery_cost=rec_cost,
                confidence=confidence,
                target_kind=target_kind,
                exclude_names=_validate_exclusion_list(t.get("exclude_names"), "exclude_names"),
                exclude_subpaths=_validate_exclusion_list(t.get("exclude_subpaths"), "exclude_subpaths"),
                description=str(t.get("description", "")).strip(),
            )
        )

    return DeclarativeRule(
        schema_version=SUPPORTED_SCHEMA_VERSION,
        rule_id=rule_id,
        ecosystem=ecosystem.strip(),
        capability_id=capability_id,
        domain=domain,
        owner_app=owner_app_clean,
        mode=mode,
        process_guard=tuple(guards),
        targets=tuple(parsed_targets),
        budget=budget,
        source_file=source_file,
    )
