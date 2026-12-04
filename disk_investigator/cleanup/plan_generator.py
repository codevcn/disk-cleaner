"""
Cleanup Plan Generator for disk_investigator (Schema v3).
Generates structured, HMAC-signed, DPAPI-keyed cleanup plans with mandatory
NTFS filesystem identity & stat-tree snapshots and explicit expiration deadlines.
Does NOT perform any deletion.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import math
import os
import re
import subprocess
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..capabilities import get_default_cache_dir
from ..classifiers.risk_classifier import Disposition, RiskClassifier, RiskLevel
from ..models import RecommendedAction, StorageArtifact, UserDataProbability
from ..path_policy import canonicalize_path, determine_node_kind
from ..platform.windows.dpapi import load_or_create_dpapi_secret
from ..platform.windows.file_identity import (
    DEFAULT_FINGERPRINT_TIMEOUT_SEC,
    DEFAULT_MAX_TREE_ENTRIES,
    FileIdentitySnapshot,
    capture_target_snapshot,
)
from ..policy_constants import (
    ELIGIBLE_DECLARATIVE_CAPABILITIES,
    INVESTIGATION_ONLY_CAPABILITIES,
    INVESTIGATION_ONLY_OWNER_APPS,
    INVESTIGATION_ONLY_PATH_MARKERS,
    JETBRAINS_ALLOWED_CACHE_DIRS,
    JETBRAINS_PROTECTED_NAMES,
    PROTECTED_BROWSER_NAMES,
    is_investigation_only_target,
)
from .action_registry import resolve_trusted_cli_tool
from .action_types import ActionType

PLAN_SCHEMA_VERSION = 3
DEFAULT_PLAN_TTL_SECONDS = 1800  # 30 minutes
PLAN_ID_REGEX = re.compile(r"^plan_[0-9a-f]{8,32}$")
HEX64_REGEX = re.compile(r"^[0-9a-f]{64}$")

IRREVERSIBLE_ACTIONS = frozenset({
    ActionType.NPM_CACHE_CLEAN,
    ActionType.PIP_CACHE_PURGE,
    ActionType.DOCKER_BUILDER_PRUNE,
})


class StrictPlanParseError(ValueError):
    """Raised when a CleanupPlan JSON payload fails strict schema or structural parsing."""


def _reject_duplicate_json_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise StrictPlanParseError(f"SECURITY REFUSAL: Duplicate JSON key '{k}' rejected by strict plan parser.")
        out[k] = v
    return out


def _reject_invalid_json_constant(const_str: str) -> Any:
    raise StrictPlanParseError(f"SECURITY REFUSAL: Invalid non-standard JSON constant '{const_str}' rejected.")


def _reject_invalid_json_float(num_str: str) -> float:
    val = float(num_str)
    if not math.isfinite(val):
        raise StrictPlanParseError(f"SECURITY REFUSAL: Non-finite JSON numeric value '{num_str}' rejected.")
    return val


def _require_str(data: Dict[str, Any], key: str, allow_empty: bool = False) -> str:
    val = data.get(key)
    if not isinstance(val, str) or (not allow_empty and not val):
        raise StrictPlanParseError(f"Plan field '{key}' must be a {'string' if allow_empty else 'non-empty string'}.")
    return val


def _require_opt_str(data: Dict[str, Any], key: str) -> Optional[str]:
    val = data.get(key)
    if val is not None and not isinstance(val, str):
        raise StrictPlanParseError(f"Plan field '{key}' must be a string or null.")
    return val


def _require_non_neg_int(data: Dict[str, Any], key: str) -> int:
    val = data.get(key)
    if not isinstance(val, int) or isinstance(val, bool) or val < 0:
        raise StrictPlanParseError(f"Plan field '{key}' must be a non-negative integer.")
    return val


def parse_strict_plan_json(raw_json: str) -> Dict[str, Any]:
    """Parses CleanupPlan JSON strictly: rejects duplicate keys, NaN, Infinity, non-finite overflow, non-objects."""
    try:
        parsed = json.loads(
            raw_json,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_invalid_json_constant,
            parse_float=_reject_invalid_json_float,
        )
    except StrictPlanParseError:
        raise
    except Exception as exc:
        raise StrictPlanParseError(f"Malformed cleanup plan JSON: {exc}") from exc

    if not isinstance(parsed, dict):
        raise StrictPlanParseError("Cleanup plan JSON root must be a JSON object.")
    return parsed


def validate_action_target_structure(
    action_type: ActionType,
    canon_path: str,
    owner_app: Optional[str] = None,
    capability_id: Optional[str] = None,
) -> Optional[str]:
    """
    Central compiled structural check validating that `canon_path` matches the allowed
    cleanup structure for `action_type`. Used by BOTH PlanGenerator and SafeExecutor (D07).
    """
    p_lower = canonicalize_path(canon_path).lower()
    parts = [part.lower() for part in Path(p_lower).parts]
    leaf = Path(p_lower).name.lower()

    if is_investigation_only_target(p_lower, owner_app=owner_app, capability_id=capability_id):
        return (
            f"SECURITY REFUSAL: Target '{canon_path}' belongs to an investigation-only "
            f"ecosystem and can never execute cleanup."
        )

    if action_type == ActionType.DOCKER_BUILDER_PRUNE:
        return (
            "SECURITY REFUSAL: DOCKER_PRUNE_SCOPE_UNVERIFIED - "
            "Docker builder prune cannot be bounded to an approved filesystem target."
        )

    if action_type in (ActionType.NPM_CACHE_CLEAN, ActionType.PIP_CACHE_PURGE):
        return (
            "SECURITY REFUSAL: CLI_PURGE_SCOPE_UNVERIFIED - "
            "Global npm/pip CLI purge is disabled in v2.6.0 Restricted Preview (REVIEW_ONLY)."
        )

    if (capability_id or "").startswith("browser."):
        forbidden_browser = set(PROTECTED_BROWSER_NAMES) | {"user data", "profiles", "default", "extensions"}
        if leaf in forbidden_browser or any(part in PROTECTED_BROWSER_NAMES for part in parts):
            return (
                f"SECURITY REFUSAL: Browser target '{canon_path}' points to protected profile data."
            )

    if action_type == ActionType.BROWSER_CACHE_PURGE:
        cache_markers = (
            "cache",
            "cache2",
            "entries",
            "code cache",
            "gpucache",
            "grshadercache",
            "dawncache",
            "shadercache",
            "shader-cache",
            "startupcache",
            "offlinecache",
            "jumplistcache",
        )
        has_marker = any(
            marker in parts or any(part.endswith(marker) for part in parts)
            for marker in cache_markers
        )
        forbidden_names = set(PROTECTED_BROWSER_NAMES) | {"user data", "profiles", "extensions"}
        if leaf in forbidden_names or any(part in PROTECTED_BROWSER_NAMES for part in parts) or not has_marker:
            return (
                f"VERIFY_FAILED: Browser cache action target '{canon_path}' "
                f"does not contain recognized browser cache marker or targets protected profile data. Refusing execution."
            )
    elif action_type == ActionType.OFFICE_CACHE_PURGE:
        office_markers = ("officefilecache", "blob_storage", "cache", "teams")
        if not any(marker in parts for marker in office_markers):
            return (
                f"VERIFY_FAILED: Office cache action target '{canon_path}' "
                f"does not match recognized Office/Teams cache directory. Refusing execution."
            )
        if p_lower.endswith((".pst", ".ost", ".one", ".docx", ".xlsx", ".pptx")):
            return f"SECURITY REFUSAL: Target '{canon_path}' is a user document or mailbox file. Refusing execution."
    elif action_type == ActionType.CREATOR_CACHE_PURGE:
        creator_markers = ("media cache files", "media cache", "peak files", "cacheclip", "cache", "common")
        if not any(marker in parts for marker in creator_markers):
            return (
                f"VERIFY_FAILED: Creator cache action target '{canon_path}' "
                f"does not match recognized creator render cache structure. Refusing execution."
            )
        if p_lower.endswith((".prproj", ".aep", ".resolve", ".drp", ".mp4", ".mov", ".mkv", ".wav")):
            return f"SECURITY REFUSAL: Target '{canon_path}' contains creative project or media assets. Refusing execution."
    elif action_type == ActionType.GAMING_CACHE_PURGE:
        if "steamapps" in parts and "common" in parts:
            return (
                f"SECURITY REFUSAL: Gaming cache target '{canon_path}' points into "
                f"steamapps/common installed games directory. Refusing execution."
            )
        gaming_markers = ("shadercache", "downloading", "temp")
        if not any(marker in parts for marker in gaming_markers):
            return (
                f"VERIFY_FAILED: Gaming cache target '{canon_path}' is not in recognized "
                f"game shader or download cache directory. Refusing execution."
            )
    elif action_type == ActionType.STREAMING_LOGS_PURGE:
        streaming_markers = ("crashes", "logs")
        if not any(marker in parts for marker in streaming_markers):
            return (
                f"VERIFY_FAILED: Streaming logs target '{canon_path}' is not in recognized "
                f"logs or crash directory. Refusing execution."
            )
        if p_lower.endswith((".mkv", ".mp4", ".flv", ".mov", ".ts", ".avi")):
            return f"SECURITY REFUSAL: Streaming target '{canon_path}' is a video recording file. Refusing execution."

    is_jetbrains = (
        (owner_app or "").strip().lower() == "jetbrains"
        or capability_id == "developer.jetbrains"
        or "jetbrains" in parts
    )
    if is_jetbrains:
        if "roaming" in parts or any(p in JETBRAINS_PROTECTED_NAMES for p in parts):
            return (
                f"SECURITY REFUSAL: JetBrains target '{canon_path}' touches protected settings, "
                f"plugins, projects, or LocalHistory."
            )
        if not any(p in JETBRAINS_ALLOWED_CACHE_DIRS for p in parts):
            return (
                f"VERIFY_FAILED: JetBrains cleanup target '{canon_path}' must target a recognized cache/index/tmp/log directory."
            )
    return None


def get_tool_cache_path(tool: str) -> Optional[str]:
    """Queries trusted tool runtime for its actual active cache directory without CWD or config redirection (D08)."""
    if tool == "npm":
        # Check for conflicting env/config overrides that could broaden or alter scope
        for env_key in os.environ:
            if env_key.lower() in ("npm_config_userconfig", "npm_config_globalconfig"):
                if os.environ.get(env_key):
                    return None
        env_cache = os.environ.get("NPM_CONFIG_CACHE") or os.environ.get("npm_config_cache")
        npm_bin = resolve_trusted_cli_tool(("npm.cmd", "npm.exe", "npm"))
        if npm_bin:
            try:
                proc = subprocess.run(
                    [npm_bin, "config", "get", "cache"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    shell=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    resolved = canonicalize_path(proc.stdout.strip()).lower()
                    if env_cache and canonicalize_path(env_cache).lower() != resolved:
                        return None
                    return resolved
            except Exception:
                pass
    elif tool == "pip":
        for env_key in os.environ:
            if env_key.lower() in ("pip_config_file", "pip_no_cache_dir", "xdg_cache_home"):
                if os.environ.get(env_key):
                    return None
        env_cache = os.environ.get("PIP_CACHE_DIR")
        pip_bin = resolve_trusted_cli_tool(("pip.exe", "pip3.exe", "pip"))
        if pip_bin:
            try:
                proc = subprocess.run(
                    [pip_bin, "cache", "dir"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    shell=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    resolved = canonicalize_path(proc.stdout.strip()).lower()
                    if env_cache and canonicalize_path(env_cache).lower() != resolved:
                        return None
                    return resolved
            except Exception:
                pass
    return None


def get_plan_signing_key(cache_dir: Optional[Any] = None) -> bytes:
    """
    Retrieves or creates the DPAPI-protected 32-byte HMAC signing secret.
    Production path NEVER reads DISK_INVESTIGATOR_SECRET_KEY environment variable (C24).
    """
    base_dir = Path(cache_dir) if cache_dir is not None else get_default_cache_dir()
    base_dir.mkdir(parents=True, exist_ok=True)
    return load_or_create_dpapi_secret(base_dir)


def compute_plan_hash(
    plan_id: str,
    target_root: str,
    created_at: str,
    items: List[PlanItem],
    secret_key: Optional[bytes] = None,
    total_items: Optional[int] = None,
    total_candidate_bytes: Optional[int] = None,
    total_immediate_reclaimable_bytes: Optional[int] = None,
    total_recycle_bin_bytes: Optional[int] = None,
    total_potential_reclaim_bytes: Optional[int] = None,
    schema_version: int = PLAN_SCHEMA_VERSION,
    expires_at: str = "",
) -> str:
    """
    Computes deterministic HMAC-SHA256 signature for a CleanupPlan over canonical JSON.
    Includes full item payload, v3 filesystem snapshots, expiration, and irreversibility flags.
    """
    if secret_key is None:
        secret_key = get_plan_signing_key()

    item_payloads = []
    for item in sorted(items, key=lambda x: x.item_id):
        item_payloads.append({
            "item_id": item.item_id,
            "path": canonicalize_path(item.path),
            "expected_kind": item.expected_kind,
            "candidate_bytes": item.candidate_bytes,
            "expected_mtime": item.expected_mtime,
            "risk": item.risk.value if isinstance(item.risk, RiskLevel) else str(item.risk),
            "disposition": (
                item.disposition.value
                if isinstance(item.disposition, Disposition)
                else str(item.disposition)
            ),
            "action_type": (
                item.action_type.value
                if isinstance(item.action_type, ActionType)
                else str(item.action_type)
            ),
            "description": item.description,
            "immediate_reclaimable_bytes": item.immediate_reclaimable_bytes,
            "recycle_bin_bytes": item.recycle_bin_bytes,
            "potential_reclaim_bytes": item.potential_reclaim_bytes,
            "warning": item.warning,
            "artifact_id": item.artifact_id,
            "source_detector": item.source_detector,
            "domain": item.domain,
            "category": item.category,
            "artifact_type": item.artifact_type,
            "owner_app": item.owner_app,
            "recommended_action": item.recommended_action,
            "action_binding": item.action_binding,
            "snapshot": item.snapshot,
            "irreversible": bool(item.irreversible),
        })

    payload = {
        "schema_version": schema_version,
        "plan_id": plan_id,
        "target_root": canonicalize_path(target_root),
        "created_at": created_at,
        "expires_at": expires_at,
        "total_items": total_items if total_items is not None else len(items),
        "total_candidate_bytes": (
            total_candidate_bytes
            if total_candidate_bytes is not None
            else sum(i.candidate_bytes for i in items if i.candidate_bytes)
        ),
        "total_immediate_reclaimable_bytes": (
            total_immediate_reclaimable_bytes
            if total_immediate_reclaimable_bytes is not None
            else sum(i.immediate_reclaimable_bytes for i in items)
        ),
        "total_recycle_bin_bytes": (
            total_recycle_bin_bytes
            if total_recycle_bin_bytes is not None
            else sum(i.recycle_bin_bytes for i in items)
        ),
        "total_potential_reclaim_bytes": (
            total_potential_reclaim_bytes
            if total_potential_reclaim_bytes is not None
            else sum(i.potential_reclaim_bytes for i in items)
        ),
        "items": item_payloads,
    }
    encoded = json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hmac.new(secret_key, encoded, hashlib.sha256).hexdigest()


def validate_plan_schema(plan: CleanupPlan, check_totals: bool = True) -> None:
    """
    Validates structural integrity and constraints of a CleanupPlan before execution.
    Fails closed on wrong field types, duplicate item_ids, duplicate/overlapping target paths,
    count/sum mismatches, invalid hashes, or non-allowlisted action types.
    """
    if not isinstance(plan.plan_id, str) or not plan.plan_id:
        raise ValueError("SECURITY REFUSAL: Plan plan_id must be a non-empty string.")
    if not isinstance(plan.total_items, int) or isinstance(plan.total_items, bool):
        raise ValueError("SECURITY REFUSAL: total_items must be an integer.")
    if plan.total_items != len(plan.items):
        raise ValueError(
            f"SECURITY REFUSAL: Plan schema error: total_items ({plan.total_items}) does not match len(items) ({len(plan.items)})"
        )
    item_ids = [item.item_id for item in plan.items]
    if any(not isinstance(iid, int) or isinstance(iid, bool) or iid <= 0 for iid in item_ids):
        raise ValueError(
            f"SECURITY REFUSAL: Invalid non-positive or non-int item_id in plan {plan.plan_id}."
        )
    if len(item_ids) != len(set(item_ids)):
        raise ValueError(
            f"SECURITY REFUSAL: Duplicate item_id detected in plan {plan.plan_id}. Plan integrity violated."
        )

    canon_paths: List[str] = []
    for item in plan.items:
        if not isinstance(item.action_type, ActionType):
            raise ValueError(f"SECURITY REFUSAL: Unknown or non-allowlisted action type '{item.action_type}'.")
        for bf_name in (
            "candidate_bytes",
            "immediate_reclaimable_bytes",
            "recycle_bin_bytes",
            "potential_reclaim_bytes",
        ):
            bval = getattr(item, bf_name, None)
            if not isinstance(bval, int) or isinstance(bval, bool) or bval < 0:
                raise ValueError(f"SECURITY REFUSAL: Plan item {item.item_id} has invalid '{bf_name}'.")
        if item.snapshot is not None:
            try:
                FileIdentitySnapshot.from_dict(item.snapshot)
            except Exception as exc:
                raise ValueError(f"SECURITY REFUSAL: Plan item {item.item_id} has invalid snapshot: {exc}") from exc
        cpath = canonicalize_path(item.path).lower()
        if cpath in canon_paths:
            raise ValueError(f"SECURITY REFUSAL: Duplicate target path '{item.path}' in plan {plan.plan_id}.")
        canon_paths.append(cpath)

    # Check overlapping ancestor/descendant targets at schema boundary
    sorted_paths = sorted(canon_paths, key=len)
    for idx, parent_p in enumerate(sorted_paths):
        parent_prefix = parent_p.rstrip("\\/") + "\\"
        for child_p in sorted_paths[idx + 1 :]:
            if child_p.startswith(parent_prefix):
                raise ValueError(
                    f"SECURITY REFUSAL: Overlapping ancestor/descendant targets '{parent_p}' and '{child_p}' in plan {plan.plan_id}."
                )

    if check_totals:
        expected_sums = (
            ("total_candidate_bytes", sum(i.candidate_bytes for i in plan.items)),
            ("total_immediate_reclaimable_bytes", sum(i.immediate_reclaimable_bytes for i in plan.items)),
            ("total_recycle_bin_bytes", sum(i.recycle_bin_bytes for i in plan.items)),
            ("total_potential_reclaim_bytes", sum(i.potential_reclaim_bytes for i in plan.items)),
        )
        for sum_field, expected_val in expected_sums:
            actual_val = getattr(plan, sum_field, None)
            if not isinstance(actual_val, int) or isinstance(actual_val, bool) or actual_val != expected_val:
                raise ValueError(
                    f"SECURITY REFUSAL: Plan schema error: {sum_field} ({actual_val}) does not match item sum ({expected_val})."
                )


@dataclass
class PlanItem:
    item_id: int
    path: str
    expected_kind: str
    candidate_bytes: int
    expected_mtime: Optional[float]
    risk: RiskLevel
    disposition: Disposition
    action_type: ActionType
    description: str
    immediate_reclaimable_bytes: int
    recycle_bin_bytes: int
    potential_reclaim_bytes: int
    warning: Optional[str] = None
    artifact_id: Optional[str] = None
    source_detector: Optional[str] = None
    domain: Optional[str] = None
    category: Optional[str] = None
    artifact_type: Optional[str] = None
    owner_app: Optional[str] = None
    recommended_action: Optional[str] = None
    action_binding: Optional[Dict[str, Any]] = None
    snapshot: Optional[Dict[str, Any]] = None
    irreversible: bool = False

    def snapshot_model(self) -> Optional[FileIdentitySnapshot]:
        if not isinstance(self.snapshot, dict):
            return None
        try:
            return FileIdentitySnapshot.from_dict(self.snapshot)
        except Exception:
            return None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "item_id": self.item_id,
            "path": self.path,
            "expected_kind": self.expected_kind,
            "candidate_bytes": self.candidate_bytes,
            "expected_mtime": self.expected_mtime,
            "risk": self.risk.value if isinstance(self.risk, RiskLevel) else self.risk,
            "disposition": (
                self.disposition.value if isinstance(self.disposition, Disposition) else self.disposition
            ),
            "action_type": (
                self.action_type.value if isinstance(self.action_type, ActionType) else self.action_type
            ),
            "description": self.description,
            "immediate_reclaimable_bytes": self.immediate_reclaimable_bytes,
            "recycle_bin_bytes": self.recycle_bin_bytes,
            "potential_reclaim_bytes": self.potential_reclaim_bytes,
            "warning": self.warning,
            "artifact_id": self.artifact_id,
            "source_detector": self.source_detector,
            "domain": self.domain,
            "category": self.category,
            "artifact_type": self.artifact_type,
            "owner_app": self.owner_app,
            "recommended_action": self.recommended_action,
            "action_binding": self.action_binding,
            "snapshot": self.snapshot,
            "irreversible": bool(self.irreversible),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> PlanItem:
        if not isinstance(data, dict):
            raise StrictPlanParseError("Plan item must be a JSON object.")
        item_id = _require_non_neg_int(data, "item_id")
        if item_id <= 0:
            raise StrictPlanParseError("Plan item_id must be a positive integer.")
        candidate_b = _require_non_neg_int(data, "candidate_bytes")
        imm = _require_non_neg_int(data, "immediate_reclaimable_bytes")
        rec = _require_non_neg_int(data, "recycle_bin_bytes")
        pot = _require_non_neg_int(data, "potential_reclaim_bytes")

        mtime = data.get("expected_mtime")
        if mtime is not None:
            if not isinstance(mtime, (int, float)) or isinstance(mtime, bool) or not math.isfinite(float(mtime)):
                raise StrictPlanParseError("Plan item expected_mtime must be a finite number or null.")

        irrev = data.get("irreversible", False)
        if not isinstance(irrev, bool):
            raise StrictPlanParseError("Plan item irreversible must be a boolean.")

        risk_str = _require_str(data, "risk")
        disp_str = _require_str(data, "disposition")
        act_str = _require_str(data, "action_type")
        try:
            risk = RiskLevel(risk_str)
            disp = Disposition(disp_str)
            act = ActionType(act_str)
        except Exception as exc:
            raise StrictPlanParseError(f"Invalid enum value in PlanItem: {exc}") from exc

        action_binding = data.get("action_binding")
        if action_binding is not None and not isinstance(action_binding, dict):
            raise StrictPlanParseError("Plan item action_binding must be an object or null.")

        snapshot = data.get("snapshot")
        if snapshot is not None:
            if not isinstance(snapshot, dict):
                raise StrictPlanParseError("Plan item snapshot must be an object or null.")
            try:
                FileIdentitySnapshot.from_dict(snapshot)
            except Exception as exc:
                raise StrictPlanParseError(f"Invalid PlanItem snapshot: {exc}") from exc

        return cls(
            item_id=item_id,
            path=_require_str(data, "path"),
            expected_kind=_require_str(data, "expected_kind"),
            candidate_bytes=candidate_b,
            expected_mtime=float(mtime) if mtime is not None else None,
            risk=risk,
            disposition=disp,
            action_type=act,
            description=_require_str(data, "description", allow_empty=True),
            immediate_reclaimable_bytes=imm,
            recycle_bin_bytes=rec,
            potential_reclaim_bytes=pot,
            warning=_require_opt_str(data, "warning"),
            artifact_id=_require_opt_str(data, "artifact_id"),
            source_detector=_require_opt_str(data, "source_detector"),
            domain=_require_opt_str(data, "domain"),
            category=_require_opt_str(data, "category"),
            artifact_type=_require_opt_str(data, "artifact_type"),
            owner_app=_require_opt_str(data, "owner_app"),
            recommended_action=_require_opt_str(data, "recommended_action"),
            action_binding=action_binding,
            snapshot=snapshot,
            irreversible=irrev,
        )


@dataclass
class CleanupPlan:
    plan_id: str
    target_root: str
    created_at: str
    total_items: int
    total_candidate_bytes: int
    total_immediate_reclaimable_bytes: int
    total_recycle_bin_bytes: int
    total_potential_reclaim_bytes: int
    plan_hash: str = ""
    items: List[PlanItem] = field(default_factory=list)
    schema_version: int = PLAN_SCHEMA_VERSION
    expires_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "plan_id": self.plan_id,
            "target_root": self.target_root,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "total_items": self.total_items,
            "total_candidate_bytes": self.total_candidate_bytes,
            "total_immediate_reclaimable_bytes": self.total_immediate_reclaimable_bytes,
            "total_recycle_bin_bytes": self.total_recycle_bin_bytes,
            "total_potential_reclaim_bytes": self.total_potential_reclaim_bytes,
            "plan_hash": self.plan_hash,
            "items": [i.to_dict() for i in self.items],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> CleanupPlan:
        if not isinstance(data, dict):
            raise StrictPlanParseError("Plan must be a JSON object.")
        sv = data.get("schema_version")
        if not isinstance(sv, int) or isinstance(sv, bool):
            raise StrictPlanParseError("Missing or non-integer schema_version.")
        if not isinstance(data.get("items"), list):
            raise StrictPlanParseError("Plan items must be a JSON array.")
        plan_id = _require_str(data, "plan_id")
        if not PLAN_ID_REGEX.match(plan_id):
            raise StrictPlanParseError(f"Invalid plan_id '{plan_id}'.")
        total_items = _require_non_neg_int(data, "total_items")
        total_cand = _require_non_neg_int(data, "total_candidate_bytes")
        total_imm = _require_non_neg_int(data, "total_immediate_reclaimable_bytes")
        total_rec = _require_non_neg_int(data, "total_recycle_bin_bytes")
        total_pot = _require_non_neg_int(data, "total_potential_reclaim_bytes")
        return cls(
            plan_id=plan_id,
            target_root=_require_str(data, "target_root"),
            created_at=_require_str(data, "created_at"),
            expires_at=_require_str(data, "expires_at", allow_empty=True),
            total_items=total_items,
            total_candidate_bytes=total_cand,
            total_immediate_reclaimable_bytes=total_imm,
            total_recycle_bin_bytes=total_rec,
            total_potential_reclaim_bytes=total_pot,
            plan_hash=_require_str(data, "plan_hash", allow_empty=True),
            items=[PlanItem.from_dict(i) for i in data["items"]],
            schema_version=sv,
        )


class PlanGenerator:
    """Generates structured v3 cleanup proposals for human approval."""

    def __init__(
        self,
        cache_dir: Optional[str] = None,
        secret_key: Optional[bytes] = None,
        max_tree_entries: int = DEFAULT_MAX_TREE_ENTRIES,
        fingerprint_timeout_sec: float = DEFAULT_FINGERPRINT_TIMEOUT_SEC,
        plan_ttl_seconds: int = DEFAULT_PLAN_TTL_SECONDS,
    ):
        self.cache_dir = Path(cache_dir) if cache_dir else (get_default_cache_dir() / "plans")
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.secret_key = secret_key or get_plan_signing_key(self.cache_dir)
        self.classifier = RiskClassifier()
        self.max_tree_entries = int(max_tree_entries)
        self.fingerprint_timeout_sec = float(fingerprint_timeout_sec)
        self.plan_ttl_seconds = max(1, int(plan_ttl_seconds))

    def generate_plan(
        self,
        target_root: str,
        candidates: List[Any],
    ) -> CleanupPlan:
        plan_id = f"plan_{uuid.uuid4().hex[:8]}"
        items: List[PlanItem] = []
        current_id = 1

        EXECUTABLE_RECOMMENDATIONS = {
            RecommendedAction.TYPED_CLEANUP,
            RecommendedAction.RECYCLE_KNOWN_CACHE,
        }

        for c in candidates:
            if isinstance(c, StorageArtifact):
                p = canonicalize_path(c.canonical_path or c.path)
                a_type = c.artifact_type
                sz = c.logical_bytes
                owner_app = c.owner_app
                warning = None
                art_id = c.artifact_id
                source_det = c.source_detector
                dom = c.domain.value if hasattr(c.domain, "value") else str(c.domain)
                cat = c.category.value if hasattr(c.category, "value") else str(c.category)
                cap_id = c.capability_id
                rec_action_str = (
                    c.recommended_action.value
                    if hasattr(c.recommended_action, "value")
                    else str(c.recommended_action)
                )

                if c.recommended_action not in EXECUTABLE_RECOMMENDATIONS:
                    continue
                if c.user_data_probability != UserDataProbability.LOW:
                    continue
                if not getattr(c, "measurement_complete", True):
                    continue
                stale_candidate = False
            else:
                raw_rec = c.get("recommended_action")
                if raw_rec is None:
                    continue
                rec_action_str = raw_rec.value if hasattr(raw_rec, "value") else str(raw_rec)
                allowed_rec_strs = {r.value for r in EXECUTABLE_RECOMMENDATIONS}
                if rec_action_str not in allowed_rec_strs:
                    continue

                raw_prob = c.get("user_data_probability")
                if raw_prob is None:
                    continue
                prob_val = raw_prob.value if hasattr(raw_prob, "value") else str(raw_prob)
                if prob_val != UserDataProbability.LOW.value:
                    continue
                if c.get("measurement_complete") is False:
                    continue

                p = canonicalize_path(c.get("path", ""))
                a_type = c.get("artifact_type")
                sz = c.get("logical_bytes", 0)
                owner_app = c.get("owner_app")
                warning = c.get("warning")
                art_id = c.get("artifact_id")
                source_det = c.get("source_detector")
                dom = c.get("domain")
                cat = c.get("category")
                cap_id = c.get("capability_id")
                stale_candidate = bool(c.get("stale_candidate", False))

            # Enforce provenance barrier (D07):
            # Investigation-only ecosystems and non-allowlisted declarative rules NEVER enter cleanup plans
            if is_investigation_only_target(p, owner_app=owner_app, capability_id=cap_id):
                continue

            # Disable scope-unverified CLI purge targets (Docker builder, global npm/pip caches)
            owner_clean = (owner_app or "").strip().lower()
            if (
                a_type == "docker_builder"
                or owner_clean == "docker"
                or (a_type == "package_cache" and owner_clean in ("npm", "pip", "docker"))
            ):
                continue

            if source_det and str(source_det).startswith("declarative_rule"):
                if not cap_id or cap_id not in ELIGIBLE_DECLARATIVE_CAPABILITIES:
                    continue

            classification = self.classifier.classify(
                path=p,
                artifact_type=a_type,
                owner_app=owner_app,
                stale_candidate=stale_candidate,
            )
            if classification.disposition == Disposition.BLOCKED:
                continue

            # Capture full Win32 NTFS filesystem identity & stat-tree fingerprint (fail-closed)
            try:
                mtime = os.path.getmtime(p)
            except (OSError, PermissionError):
                continue

            snap = capture_target_snapshot(
                p,
                max_entries=self.max_tree_entries,
                timeout_sec=self.fingerprint_timeout_sec,
            )
            if not snap.complete:
                # Incomplete, non-NTFS, UNC, reparse point, hardlink, or budget exceeded -> exclude fail-closed
                continue

            # Determine action type and separate immediate vs recycle bin reclaim
            action = ActionType.RECYCLE_PATH
            immediate_b = 0
            recycle_b = 0
            process_guard: List[str] = []

            if a_type == "browser_cache":
                action = ActionType.BROWSER_CACHE_PURGE
                recycle_b = sz
                process_guard = ["chrome.exe", "msedge.exe", "brave.exe", "firefox.exe", "browser.exe"]
            elif a_type in ("office_file_cache", "teams_cache"):
                action = ActionType.OFFICE_CACHE_PURGE
                recycle_b = sz
                process_guard = ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "teams.exe", "ms-teams.exe"]
            elif a_type in ("adobe_media_cache", "davinci_render_cache", "capcut_cache"):
                action = ActionType.CREATOR_CACHE_PURGE
                recycle_b = sz
                process_guard = ["Adobe Premiere Pro.exe", "AfterFX.exe", "Resolve.exe", "CapCut.exe"]
            elif a_type in ("steam_shader_cache", "steam_downloading"):
                action = ActionType.GAMING_CACHE_PURGE
                recycle_b = sz
            elif a_type in ("obs_log_dir", "obs_crash_dir"):
                action = ActionType.STREAMING_LOGS_PURGE
                recycle_b = sz
                process_guard = ["obs64.exe", "obs32.exe"]
            elif a_type == "jetbrains_cache" or (owner_app == "jetbrains" and a_type in ("ide_cache", "jetbrains_cache")):
                action = ActionType.RECYCLE_PATH
                recycle_b = sz
                process_guard = ["idea64.exe", "pycharm64.exe", "webstorm64.exe", "clion64.exe", "goland64.exe", "rider64.exe", "studio64.exe"]
            else:
                action = ActionType.RECYCLE_PATH
                recycle_b = sz

            # Central compiled target structure verification before accepting candidate into plan (D07)
            struct_err = validate_action_target_structure(
                action,
                p,
                owner_app=owner_app,
                capability_id=cap_id,
            )
            if struct_err:
                continue

            irreversible = action in IRREVERSIBLE_ACTIONS
            kind_str = determine_node_kind(p).value

            action_binding = {
                "action": action.value,
                "owner_app": owner_app,
                "capability_id": cap_id,
                "allowed_root": p,
                "process_guard": process_guard,
                "irreversible": irreversible,
            }

            item = PlanItem(
                item_id=current_id,
                path=p,
                expected_kind=kind_str,
                candidate_bytes=sz,
                expected_mtime=mtime,
                risk=classification.risk,
                disposition=classification.disposition,
                action_type=action,
                description=f"Clean {a_type or 'item'} ({sz / (1024*1024):.1f} MB) via {action.value}",
                immediate_reclaimable_bytes=immediate_b,
                recycle_bin_bytes=recycle_b,
                potential_reclaim_bytes=immediate_b + recycle_b,
                warning=warning,
                artifact_id=art_id,
                source_detector=source_det,
                domain=dom,
                category=cat,
                artifact_type=a_type,
                owner_app=owner_app,
                recommended_action=rec_action_str,
                action_binding=action_binding,
                snapshot=snap.to_dict(),
                irreversible=irreversible,
            )
            items.append(item)
            current_id += 1

        # Filter out overlapping items (child paths inside parent paths)
        non_overlapping_items: List[PlanItem] = []
        for itm in sorted(items, key=lambda x: len(x.path)):
            itm_canon = canonicalize_path(itm.path).lower()
            is_overlap = False
            for parent_itm in non_overlapping_items:
                parent_canon = canonicalize_path(parent_itm.path).lower().rstrip("\\/") + "\\"
                if itm_canon == canonicalize_path(parent_itm.path).lower() or itm_canon.startswith(parent_canon):
                    is_overlap = True
                    break
            if not is_overlap:
                non_overlapping_items.append(itm)

        for idx, itm in enumerate(non_overlapping_items, start=1):
            itm.item_id = idx

        items = non_overlapping_items

        total_candidates = sum(i.candidate_bytes for i in items)
        total_immediate = sum(i.immediate_reclaimable_bytes for i in items)
        total_recycle = sum(i.recycle_bin_bytes for i in items)
        total_potential = total_immediate + total_recycle

        now_utc = datetime.datetime.now(datetime.timezone.utc)
        created_at = now_utc.isoformat()
        expires_at = (now_utc + datetime.timedelta(seconds=self.plan_ttl_seconds)).isoformat()
        target_root_canon = canonicalize_path(target_root)

        plan_hash = compute_plan_hash(
            plan_id=plan_id,
            target_root=target_root_canon,
            created_at=created_at,
            expires_at=expires_at,
            items=items,
            secret_key=self.secret_key,
            total_items=len(items),
            total_candidate_bytes=total_candidates,
            total_immediate_reclaimable_bytes=total_immediate,
            total_recycle_bin_bytes=total_recycle,
            total_potential_reclaim_bytes=total_potential,
            schema_version=PLAN_SCHEMA_VERSION,
        )

        plan = CleanupPlan(
            plan_id=plan_id,
            target_root=target_root_canon,
            created_at=created_at,
            expires_at=expires_at,
            total_items=len(items),
            total_candidate_bytes=total_candidates,
            total_immediate_reclaimable_bytes=total_immediate,
            total_recycle_bin_bytes=total_recycle,
            total_potential_reclaim_bytes=total_potential,
            plan_hash=plan_hash,
            items=items,
            schema_version=PLAN_SCHEMA_VERSION,
        )

        self.save_plan(plan)
        return plan

    def save_plan(self, plan: CleanupPlan) -> str:
        if not PLAN_ID_REGEX.match(plan.plan_id):
            raise ValueError(f"SECURITY REFUSAL: Invalid plan_id format '{plan.plan_id}'. Path traversal prevented.")
        fp = self.cache_dir / f"{plan.plan_id}.json"
        with open(fp, "w", encoding="utf-8") as f:
            json.dump(plan.to_dict(), f, indent=2, ensure_ascii=False)
        return str(fp)

    def load_plan(self, plan_id: str) -> Optional[CleanupPlan]:
        if not PLAN_ID_REGEX.match(plan_id):
            raise ValueError(f"SECURITY REFUSAL: Invalid plan_id format '{plan_id}'. Path traversal prevented.")
        fp = self.cache_dir / f"{plan_id}.json"
        if not fp.exists():
            return None
        raw = fp.read_text(encoding="utf-8")
        data = parse_strict_plan_json(raw)
        return CleanupPlan.from_dict(data)
