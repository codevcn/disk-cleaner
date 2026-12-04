"""
Safe bounded matcher for DeclarativeRule definitions.
Never follows symlinks/junctions, enforces root token anchoring, and respects resource budgets.
"""

from __future__ import annotations

import fnmatch
import os
import stat
import time
from typing import Any, Dict, List, Optional, Tuple

from ...models import DetectionContext, Evidence, RecommendedAction, StorageArtifact, generate_artifact_id
from ...path_policy import (
    canonicalize_path,
    has_reparse_point_ancestor,
    is_cloud_sync_path,
    is_critical_boundary,
    is_protected_system_path,
    is_reparse_point,
)
from ...policy_constants import ELIGIBLE_DECLARATIVE_CAPABILITIES, INVESTIGATION_ONLY_CAPABILITIES
from .models import DeclarativeRule, RuleBudgetSpec, RuleTargetSpec

FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


def _is_reparse_entry(entry: os.DirEntry[str]) -> bool:
    try:
        if entry.is_symlink():
            return True
        st = entry.stat(follow_symlinks=False)
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
            return True
        if stat.S_ISLNK(st.st_mode):
            return True
    except OSError:
        return True
    return False


def resolve_root_tokens(context_env: Dict[str, str]) -> Dict[str, str]:
    """
    Resolve allowed root tokens strictly from context.env (when provided for hermetic tests)
    or host os.environ.
    """
    source = context_env if context_env else os.environ

    def _pick(*keys: str) -> str:
        for k in keys:
            val = source.get(k)
            if val and isinstance(val, str) and val.strip():
                return canonicalize_path(val.strip())
        return ""

    return {
        "USER_HOME": _pick("USERPROFILE", "HOME"),
        "LOCAL_APP_DATA": _pick("LOCALAPPDATA"),
        "ROAMING_APP_DATA": _pick("APPDATA"),
        "PROGRAM_DATA": _pick("PROGRAMDATA"),
        "PROGRAM_FILES": _pick("PROGRAMFILES"),
        "TEMP": _pick("TEMP", "TMP"),
    }


def _bounded_target_size(
    target_path: str,
    budget_state: Dict[str, Any],
    budget: RuleBudgetSpec,
) -> Tuple[Optional[int], bool, Optional[str]]:
    """Computes bounded size with explicit completeness status; never masks truncation as complete."""
    try:
        if is_reparse_point(target_path) or has_reparse_point_ancestor(target_path):
            return None, False, "TARGET_OR_ANCESTOR_REPARSE"
        if os.path.isfile(target_path):
            budget_state["entries"] += 1
            if budget_state["entries"] > budget.max_entries or time.monotonic() > budget_state["deadline"]:
                budget_state["warnings"].append(f"Rule size budget exceeded before file '{target_path}'.")
                return None, False, "MEASUREMENT_ENTRY_BUDGET_EXCEEDED"
            return os.path.getsize(target_path), True, None
    except OSError as exc:
        budget_state["warnings"].append(f"Access error measuring '{target_path}': {exc}")
        return None, False, "MEASUREMENT_ACCESS_DENIED"

    total = 0
    measurement_complete = True
    incomplete_reason: Optional[str] = None
    stack: List[Tuple[str, int]] = [(target_path, 0)]
    while stack:
        if time.monotonic() > budget_state["deadline"]:
            budget_state["warnings"].append(f"Rule size budget timeout exceeded at '{target_path}'.")
            return total, False, "MEASUREMENT_TIMEOUT"
        curr_dir, depth = stack.pop()
        if depth > budget.max_depth + 4:
            measurement_complete = False
            incomplete_reason = incomplete_reason or "MEASUREMENT_DEPTH_TRUNCATED"
            budget_state["warnings"].append(f"Rule size measurement depth truncated at '{curr_dir}'.")
            continue
        try:
            dir_entries: List[Tuple[str, os.DirEntry[str]]] = []
            with os.scandir(curr_dir) as it:
                for entry in it:
                    budget_state["entries"] += 1
                    if time.monotonic() > budget_state["deadline"]:
                        budget_state["warnings"].append(f"Rule size measurement timeout exceeded near '{curr_dir}'.")
                        return total, False, "MEASUREMENT_TIMEOUT"
                    if budget_state["entries"] > budget.max_entries:
                        budget_state["warnings"].append(f"Rule traversal budget cap hit near '{curr_dir}'.")
                        return total, False, "MEASUREMENT_ENTRY_BUDGET_EXCEEDED"
                    dir_entries.append((entry.name.lower(), entry))

            # Deterministic traversal order within bounded scandir intake
            dir_entries.sort(key=lambda pair: (pair[0], pair[1].name))
            subdirs: List[Tuple[str, int]] = []
            for _, entry in dir_entries:
                if _is_reparse_entry(entry):
                    measurement_complete = False
                    incomplete_reason = incomplete_reason or "SKIPPED_REPARSE_DESCENDANT"
                    budget_state["warnings"].append(f"Skipped reparse point '{entry.path}'.")
                    continue
                try:
                    if entry.is_file(follow_symlinks=False):
                        total += entry.stat(follow_symlinks=False).st_size
                    elif entry.is_dir(follow_symlinks=False):
                        subdirs.append((entry.path, depth + 1))
                except OSError as exc:
                    measurement_complete = False
                    incomplete_reason = incomplete_reason or "MEASUREMENT_ACCESS_DENIED"
                    budget_state["warnings"].append(f"Access error during size walk at '{entry.path}': {exc}")
                    continue
            # LIFO stack: push reversed sorted children so smallest lexicographic dirs pop first
            for sub in reversed(subdirs):
                stack.append(sub)
        except OSError as exc:
            measurement_complete = False
            incomplete_reason = incomplete_reason or "MEASUREMENT_ACCESS_DENIED"
            budget_state["warnings"].append(f"Cannot list directory '{curr_dir}' during size walk: {exc}")
            continue
    return total, measurement_complete, incomplete_reason


def _is_excluded(rel_segments: Tuple[str, ...], target: RuleTargetSpec) -> bool:
    joined_lower = "\\".join(rel_segments).lower()
    for name in target.exclude_names:
        if any(seg.lower() == name for seg in rel_segments):
            return True
    for sub in target.exclude_subpaths:
        norm_sub = sub.replace("/", "\\").lower()
        if norm_sub in joined_lower:
            return True
    return False


def _match_target_paths(
    canon_root: str,
    target: RuleTargetSpec,
    budget: RuleBudgetSpec,
    budget_state: Dict[str, Any],
) -> Tuple[List[str], bool]:
    if not canon_root or not os.path.isdir(canon_root):
        return [], False
    if is_reparse_point(canon_root) or has_reparse_point_ancestor(canon_root):
        budget_state["warnings"].append(f"Skipped reparse root '{canon_root}'.")
        return [], False

    segments = target.pattern.split("\\")
    if len(segments) > max(budget.max_depth + 2, 6):
        budget_state["warnings"].append(
            f"Rule depth limit exceeded for pattern '{target.pattern}' (segments={len(segments)})."
        )
        return [], True

    current_nodes: List[Tuple[str, Tuple[str, ...]]] = [(canon_root, ())]
    match_incomplete = False

    for seg_idx, seg in enumerate(segments):
        if time.monotonic() > budget_state["deadline"]:
            budget_state["warnings"].append(f"Rule match timeout exceeded at segment {seg_idx} of '{target.pattern}'.")
            match_incomplete = True
            break
        if budget_state["entries"] > budget.max_entries:
            budget_state["warnings"].append(f"Rule entry budget exhausted at segment {seg_idx} of '{target.pattern}'.")
            match_incomplete = True
            break

        next_nodes: List[Tuple[str, Tuple[str, ...]]] = []
        has_wildcard = "*" in seg

        for node_path, rel_parts in current_nodes:
            if time.monotonic() > budget_state["deadline"]:
                budget_state["warnings"].append(f"Rule match timeout exceeded while traversing '{node_path}'.")
                match_incomplete = True
                break
            if budget_state["entries"] > budget.max_entries:
                budget_state["warnings"].append(f"Rule entry budget exhausted while traversing '{node_path}'.")
                match_incomplete = True
                break

            if not has_wildcard:
                budget_state["entries"] += 1
                if budget_state["entries"] > budget.max_entries or time.monotonic() > budget_state["deadline"]:
                    budget_state["warnings"].append(f"Rule budget exhausted inspecting literal segment '{seg}'.")
                    match_incomplete = True
                    break
                candidate = os.path.join(node_path, seg)
                if os.path.exists(candidate) or os.path.islink(candidate):
                    if is_reparse_point(candidate):
                        budget_state["warnings"].append(f"Skipped reparse point '{candidate}'.")
                        continue
                    new_rel = rel_parts + (seg,)
                    if _is_excluded(new_rel, target):
                        continue
                    next_nodes.append((candidate, new_rel))
            else:
                try:
                    # Bounded enumeration (C25 / FINAL-A04): collect within budget, then only
                    # sort and emit if the entire directory enumeration completed without truncation.
                    dir_truncated = False
                    window_entries: List[Tuple[str, os.DirEntry[str]]] = []
                    with os.scandir(node_path) as it:
                        for entry in it:
                            budget_state["entries"] += 1
                            if time.monotonic() > budget_state["deadline"]:
                                budget_state["warnings"].append(
                                    f"Rule wildcard timeout budget exceeded in '{node_path}'."
                                )
                                match_incomplete = True
                                dir_truncated = True
                                break
                            if budget_state["entries"] > budget.max_entries:
                                budget_state["warnings"].append(
                                    f"Rule wildcard entry budget cap hit in '{node_path}'."
                                )
                                match_incomplete = True
                                dir_truncated = True
                                break
                            window_entries.append((entry.name.lower(), entry))

                    if dir_truncated:
                        # Discard partial enumeration window to guarantee os.scandir order invariance.
                        break

                    window_entries.sort(key=lambda pair: (pair[0], pair[1].name))
                    for _, entry in window_entries:
                        if _is_reparse_entry(entry):
                            budget_state["warnings"].append(f"Skipped reparse point '{entry.path}'.")
                            continue
                        if not fnmatch.fnmatchcase(entry.name.lower(), seg.lower()):
                            continue
                        new_rel = rel_parts + (entry.name,)
                        if _is_excluded(new_rel, target):
                            continue
                        next_nodes.append((entry.path, new_rel))
                except OSError as exc:
                    match_incomplete = True
                    budget_state["warnings"].append(f"Access error listing '{node_path}': {exc}")
                    continue

        next_nodes.sort(key=lambda item: (tuple(p.lower() for p in item[1]), item[1]))
        current_nodes = next_nodes
        if not current_nodes:
            break

    matched: List[str] = []
    root_lower = canon_root.rstrip("\\/").lower()
    for cand_path, rel_parts in current_nodes:
        # Strict invariant: NEVER emit partial-prefix paths when traversal stops early!
        if len(rel_parts) != len(segments):
            continue
        if len(matched) >= budget.max_candidates:
            match_incomplete = True
            budget_state["warnings"].append(f"Rule candidate cap ({budget.max_candidates}) reached for '{target.name}'.")
            break
        canon_cand = canonicalize_path(cand_path)
        cand_lower = canon_cand.lower()
        try:
            if os.path.commonpath([root_lower, cand_lower]) != root_lower or cand_lower == root_lower:
                continue
        except ValueError:
            continue
        if is_reparse_point(canon_cand) or has_reparse_point_ancestor(canon_cand):
            budget_state["warnings"].append(f"Skipped reparse point target '{canon_cand}'.")
            continue
        if is_protected_system_path(canon_cand) or is_critical_boundary(canon_cand):
            continue
        if target.target_kind == "dir" and not os.path.isdir(canon_cand):
            continue
        if target.target_kind == "file" and not os.path.isfile(canon_cand):
            continue
        if target.recommended_action in (RecommendedAction.RECYCLE_KNOWN_CACHE, RecommendedAction.TYPED_CLEANUP):
            if is_cloud_sync_path(canon_cand):
                continue
        matched.append(canon_cand)

    return matched, match_incomplete


def evaluate_rule(rule: DeclarativeRule, context: DetectionContext) -> Tuple[List[StorageArtifact], List[str]]:
    """Evaluate a single DeclarativeRule safely and return matching StorageArtifacts + warnings."""
    tokens = resolve_root_tokens(context.env)
    budget_state: Dict[str, Any] = {
        "entries": 0,
        "deadline": time.monotonic() + rule.budget.timeout_sec,
        "warnings": [],
    }
    artifacts: List[StorageArtifact] = []
    source_id = f"declarative_rule:{rule.rule_id}"

    for target in rule.targets:
        if len(artifacts) >= rule.budget.max_candidates:
            break
        if time.monotonic() > budget_state["deadline"]:
            budget_state["warnings"].append(f"Rule '{rule.rule_id}' timed out before target '{target.name}'.")
            break

        root_dir = tokens.get(target.base_token, "")
        if not root_dir:
            continue

        matches, match_incomplete = _match_target_paths(root_dir, target, rule.budget, budget_state)
        for m_path in matches:
            if len(artifacts) >= rule.budget.max_candidates:
                break
            sz, size_complete, inc_reason = _bounded_target_size(m_path, budget_state, rule.budget)
            if sz is None:
                continue
            try:
                mtime = os.path.getmtime(m_path)
            except OSError:
                mtime = None

            art_warnings: List[str] = []
            art_complete = bool(size_complete and not match_incomplete)
            if match_incomplete:
                art_warnings.append("RULE_MATCH_BUDGET_INCOMPLETE")
            if inc_reason:
                art_warnings.append(inc_reason)

            # Enforce fail-closed capability & completeness barriers even during match emission (D07)
            eff_action = target.recommended_action
            if rule.mode == "investigation_only" or rule.capability_id in INVESTIGATION_ONLY_CAPABILITIES:
                if eff_action not in (RecommendedAction.BLOCK, RecommendedAction.REVIEW_ONLY, RecommendedAction.KEEP):
                    eff_action = RecommendedAction.REVIEW_ONLY
            elif rule.capability_id not in ELIGIBLE_DECLARATIVE_CAPABILITIES:
                if eff_action in (RecommendedAction.RECYCLE_KNOWN_CACHE, RecommendedAction.TYPED_CLEANUP):
                    eff_action = RecommendedAction.REVIEW_ONLY
            elif not art_complete:
                if eff_action in (RecommendedAction.RECYCLE_KNOWN_CACHE, RecommendedAction.TYPED_CLEANUP):
                    eff_action = RecommendedAction.REVIEW_ONLY

            ev_list = [
                Evidence(
                    kind="declarative_rule_match",
                    source=source_id,
                    value=f"{target.base_token}\\{target.pattern}",
                    message=target.description or f"Matched declarative target '{target.name}' ({rule.mode})",
                )
            ]
            if not art_complete:
                ev_list.append(
                    Evidence(
                        kind="measurement_incomplete",
                        source=source_id,
                        value=",".join(art_warnings),
                        message="Target size/traversal incomplete due to budget/access/reparse boundary; downgraded to REVIEW_ONLY.",
                    )
                )

            artifacts.append(
                StorageArtifact(
                    artifact_id=generate_artifact_id(m_path, target.artifact_type, source_id),
                    path=m_path,
                    canonical_path=m_path,
                    domain=rule.domain,
                    category=target.category,
                    artifact_type=target.artifact_type,
                    owner_app=rule.owner_app,
                    capability_id=rule.capability_id,
                    source_detector=source_id,
                    logical_bytes=sz,
                    mtime=mtime,
                    regenerability=target.regenerability,
                    user_data_probability=target.user_data_probability,
                    recovery_cost=target.recovery_cost,
                    recommended_action=eff_action,
                    confidence=target.confidence,
                    evidence=ev_list,
                    measurement_complete=art_complete,
                    measurement_warnings=art_warnings,
                )
            )

    return artifacts, list(budget_state["warnings"])
