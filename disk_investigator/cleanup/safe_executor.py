"""
Safe Cleanup Execution Coordinator for disk_investigator (v2.6.0).
Enforces:
- Schema v3 + explicit plan expiration + DPAPI-backed HMAC-SHA256 verification.
- Strict NTFS filesystem identity & stat-tree fingerprint verification (zero mtime tolerance).
- Centralized Native Human Approval Gate bound to plan_hash, selection_hash, session_nonce & TTL.
- Cross-process execution lock against overlapping destructive operations.
- Windows COM IFileOperation + IFileOperationProgressSink verified recycling (no silent permanent delete).
- Post-approval & COM PreDeleteItem TOCTOU revalidation.
- Evidence-based accounting across SUCCESS, SKIPPED, FAILED, CANCELLED, PARTIAL, UNCERTAIN.
"""

from __future__ import annotations

import datetime
import hmac
import os
import secrets
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from ..capabilities import get_default_cache_dir
from ..classifiers.risk_classifier import Disposition, RiskClassifier
from ..path_policy import (
    canonicalize_path,
    has_reparse_point_ancestor,
    is_cloud_sync_path,
    is_critical_boundary,
    is_network_share,
    is_protected_system_path,
    is_reparse_point,
    is_safe_fixed_drive,
    resolve_windows_aliases,
)
from ..platform.windows.file_identity import (
    DEFAULT_FINGERPRINT_TIMEOUT_SEC,
    DEFAULT_MAX_TREE_ENTRIES,
    verify_target_snapshot,
)
from ..platform.windows.filesystem import validate_ntfs_destructive_target
from ..platform.windows.recycle_bin import (
    RecycleBackend,
    RestrictedPreviewRecycleBackend,
    WindowsIFileOperationBackend,
    check_recycle_bin_eligibility,
)
from ..policy_constants import is_investigation_only_target
from .action_registry import ActionRegistry, create_default_action_registry
from .action_types import ActionType
from .approval_gui import (
    APPROVAL_TTL_SECONDS,
    NativeApprovalProvider,
    compute_selection_hash,
    verify_approval_grant,
)
from .concurrency import acquire_execution_lock
from .execution_contract import (
    ActionResult,
    ApprovalItemSummary,
    ApprovalProvider,
    ApprovalRequest,
    ExecutionContext,
    ExecutionStatus,
)
from .plan_generator import (
    ELIGIBLE_DECLARATIVE_CAPABILITIES,
    HEX64_REGEX,
    IRREVERSIBLE_ACTIONS,
    PLAN_SCHEMA_VERSION,
    CleanupPlan,
    PlanItem,
    compute_plan_hash,
    get_plan_signing_key,
    get_tool_cache_path,
    validate_action_target_structure,
    validate_plan_schema,
)


class PlanIntegrityError(ValueError):
    """Raised when plan schema, signature, expiration, or policy integrity fails (fail-closed)."""


def send_to_recycle_bin(
    path: str,
    expected_bytes: int = 0,
    pre_delete_validator: Optional[Callable[[str], Optional[str]]] = None,
    backend: Optional[RecycleBackend] = None,
) -> ActionResult:
    """
    Moves a file or directory to the Windows Recycle Bin using COM IFileOperation.
    CRITICAL: Never falls back to SHFileOperationW/os.remove/shutil.rmtree!
    Public pre-release preview defaults to RestrictedPreviewRecycleBackend when no
    test/verified backend is supplied.
    Always returns an evidence-backed ActionResult.
    """
    impl = backend if backend is not None else RestrictedPreviewRecycleBackend()
    return impl.recycle(
        path=path,
        expected_bytes=expected_bytes,
        pre_delete_validator=pre_delete_validator,
    )


@dataclass
class ExecutionResult:
    plan_id: str
    dry_run: bool
    overall_status: str = "DRY_RUN"
    succeeded_items: List[int] = field(default_factory=list)
    failed_items: List[Dict[str, Any]] = field(default_factory=list)
    skipped_items: List[Dict[str, Any]] = field(default_factory=list)
    cancelled_items: List[Dict[str, Any]] = field(default_factory=list)
    partial_items: List[Dict[str, Any]] = field(default_factory=list)
    uncertain_items: List[Dict[str, Any]] = field(default_factory=list)
    immediate_reclaimed_bytes: int = 0
    estimated_immediate_reclaimed_bytes: int = 0
    observed_volume_free_delta_bytes: int = 0
    observed_volume_deltas: Dict[str, int] = field(default_factory=dict)
    recycle_bin_bytes: int = 0
    estimated_cleanup_bytes: int = 0
    potential_reclaimed_bytes: int = 0
    projected_immediate_reclaimable_bytes: int = 0
    projected_recycle_bin_bytes: int = 0
    projected_potential_reclaimed_bytes: int = 0
    batch_halted_reason: Optional[str] = None
    explanation: str = ""

    @property
    def succeeded_count(self) -> int:
        return len(self.succeeded_items)

    @property
    def failed_count(self) -> int:
        return len(self.failed_items)

    @property
    def skipped_count(self) -> int:
        return len(self.skipped_items)

    @property
    def cancelled_count(self) -> int:
        return len(self.cancelled_items)

    @property
    def partial_count(self) -> int:
        return len(self.partial_items)

    @property
    def uncertain_count(self) -> int:
        return len(self.uncertain_items)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "dry_run": self.dry_run,
            "overall_status": self.overall_status,
            "succeeded_count": self.succeeded_count,
            "succeeded_items": self.succeeded_items,
            "failed_count": self.failed_count,
            "failed_items": self.failed_items,
            "skipped_count": self.skipped_count,
            "skipped_items": self.skipped_items,
            "cancelled_count": self.cancelled_count,
            "cancelled_items": self.cancelled_items,
            "partial_count": self.partial_count,
            "partial_items": self.partial_items,
            "uncertain_count": self.uncertain_count,
            "uncertain_items": self.uncertain_items,
            "immediate_reclaimed_bytes": self.immediate_reclaimed_bytes,
            "estimated_immediate_reclaimed_bytes": self.estimated_immediate_reclaimed_bytes,
            "observed_volume_free_delta_bytes": self.observed_volume_free_delta_bytes,
            "observed_volume_deltas": self.observed_volume_deltas,
            "recycle_bin_bytes": self.recycle_bin_bytes,
            "estimated_cleanup_bytes": self.estimated_cleanup_bytes,
            "potential_reclaimed_bytes": self.potential_reclaimed_bytes,
            "projected_immediate_reclaimable_bytes": self.projected_immediate_reclaimable_bytes,
            "projected_recycle_bin_bytes": self.projected_recycle_bin_bytes,
            "projected_potential_reclaimed_bytes": self.projected_potential_reclaimed_bytes,
            "batch_halted_reason": self.batch_halted_reason,
            "explanation": self.explanation,
        }


class SafeExecutor:
    """
    Centralized ExecutionCoordinator validating plans, enforcing NTFS identity snapshots,
    obtaining independent native human authorization, and auditing execution outcomes.
    """

    RECYCLE_ACTIONS = frozenset({
        ActionType.RECYCLE_PATH,
        ActionType.BROWSER_CACHE_PURGE,
        ActionType.OFFICE_CACHE_PURGE,
        ActionType.CREATOR_CACHE_PURGE,
        ActionType.GAMING_CACHE_PURGE,
        ActionType.STREAMING_LOGS_PURGE,
    })

    def __init__(
        self,
        secret_key: Optional[bytes] = None,
        cache_dir: Optional[Any] = None,
        action_registry: Optional[ActionRegistry] = None,
        approval_provider: Optional[ApprovalProvider] = None,
        recycle_backend: Optional[RecycleBackend] = None,
        max_tree_entries: int = DEFAULT_MAX_TREE_ENTRIES,
        fingerprint_timeout_sec: float = DEFAULT_FINGERPRINT_TIMEOUT_SEC,
        approval_ttl_seconds: float = APPROVAL_TTL_SECONDS,
        eligibility_checker: Optional[Callable[..., Any]] = None,
    ):
        self.cache_dir = Path(cache_dir) if cache_dir is not None else (get_default_cache_dir() / "plans")
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.secret_key = secret_key or get_plan_signing_key(self.cache_dir)
        self.action_registry = action_registry or create_default_action_registry()
        # Production composition root ALWAYS defaults to NativeApprovalProvider
        self.approval_provider: ApprovalProvider = (
            approval_provider if approval_provider is not None else NativeApprovalProvider(timeout_seconds=approval_ttl_seconds)
        )
        self.recycle_backend: RecycleBackend = (
            recycle_backend if recycle_backend is not None else RestrictedPreviewRecycleBackend()
        )
        self.max_tree_entries = int(max_tree_entries)
        self.fingerprint_timeout_sec = float(fingerprint_timeout_sec)
        self.approval_ttl_seconds = float(approval_ttl_seconds)
        self.eligibility_checker = eligibility_checker or check_recycle_bin_eligibility
        self._classifier = RiskClassifier()
        self._consumed_nonces: set[str] = set()

    @staticmethod
    def _parse_plan_expiration(expires_at: str) -> datetime.datetime:
        if not expires_at or not isinstance(expires_at, str):
            raise PlanIntegrityError("SECURITY REFUSAL: Cleanup plan lacks required expires_at deadline.")
        try:
            dt = datetime.datetime.fromisoformat(expires_at)
        except ValueError as exc:
            raise PlanIntegrityError(f"SECURITY REFUSAL: Malformed plan expires_at timestamp '{expires_at}'.") from exc
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt

    @staticmethod
    def _is_plan_expired(expires_dt: datetime.datetime) -> bool:
        return datetime.datetime.now(datetime.timezone.utc) > expires_dt

    def preflight_check(self, item: PlanItem, batch_pending_bytes: int = 0) -> Optional[str]:
        """
        Validates the resource before approval & before execution (TOCTOU mitigation).
        Independently re-validates central policies, filesystem scope, reparse chains,
        NTFS File ID + stat-tree fingerprint, and Recycle Bin eligibility.
        """
        p = canonicalize_path(item.path)

        # 1. Policy & boundary protections before touching filesystem I/O
        if is_network_share(p):
            return f"SECURITY REFUSAL: Path is a network share/UNC path which does not guarantee Recycle Bin semantics: '{p}'"

        if is_critical_boundary(p):
            return f"SECURITY REFUSAL: Path is a critical system, user, or security boundary: '{p}'"

        if is_protected_system_path(p):
            return f"SECURITY REFUSAL: Path is inside protected Windows operating system boundary: '{p}'"

        resolved_p = resolve_windows_aliases(p)
        if is_critical_boundary(resolved_p):
            return f"SECURITY REFUSAL: Path resolves to a critical system, user, or security boundary: '{resolved_p}' (alias: '{p}')"
        if is_protected_system_path(resolved_p):
            return f"SECURITY REFUSAL: Path resolves to a protected Windows operating system boundary: '{resolved_p}' (alias: '{p}')"

        if is_cloud_sync_path(p) or is_cloud_sync_path(resolved_p):
            return f"SECURITY REFUSAL: Path or resolved alias is inside cloud sync folder: '{resolved_p}'"

        if p.lower().endswith(".vhdx"):
            return f"SECURITY REFUSAL: Path is a virtual hard disk (VHDX): '{p}'"

        # 2. Reparse point & junction check (target & all ancestors)
        if is_reparse_point(p) or has_reparse_point_ancestor(p):
            return f"SECURITY REFUSAL: Path or an ancestor directory has become a reparse point or junction: '{p}'"

        # 3. Independent Central Policy & Detector Provenance Re-Validation (D07)
        if item.recommended_action not in ("TYPED_CLEANUP", "RECYCLE_KNOWN_CACHE"):
            return f"SECURITY REFUSAL: Item '{item.path}' has non-executable recommended_action '{item.recommended_action}'."

        classification = self._classifier.classify(
            path=p,
            artifact_type=item.artifact_type,
            owner_app=item.owner_app,
        )
        if classification.disposition == Disposition.BLOCKED:
            ev_msg = "; ".join(classification.evidence) if classification.evidence else "Policy blocked"
            return f"SECURITY REFUSAL: Central policy blocks '{p}': {ev_msg}"

        item_cap_id = None
        if isinstance(item.action_binding, dict):
            item_cap_id = item.action_binding.get("capability_id")

        if is_investigation_only_target(p, owner_app=item.owner_app, capability_id=item_cap_id):
            return (
                f"SECURITY REFUSAL: Item '{item.path}' belongs to an investigation-only "
                f"ecosystem and can never execute cleanup."
            )

        if item.source_detector and str(item.source_detector).startswith("declarative_rule"):
            if not item_cap_id or item_cap_id not in ELIGIBLE_DECLARATIVE_CAPABILITIES:
                return f"SECURITY REFUSAL: Declarative capability '{item_cap_id}' is investigation-only."

        expected_irrev = item.action_type in IRREVERSIBLE_ACTIONS
        if bool(item.irreversible) != expected_irrev:
            return f"SECURITY REFUSAL: Plan item irreversibility flag disagrees with compiled action policy."

        # 3. Typed action target binding & structural semantic validation (fast fail before tree walk)
        if item.action_type == ActionType.DOCKER_BUILDER_PRUNE:
            return (
                "SECURITY REFUSAL: DOCKER_PRUNE_SCOPE_UNVERIFIED - "
                "Docker builder prune is disabled because Docker build cache cannot be safely scoped to an approved filesystem target."
            )
        if item.action_type in (ActionType.NPM_CACHE_CLEAN, ActionType.PIP_CACHE_PURGE):
            return (
                "SECURITY REFUSAL: CLI_PURGE_SCOPE_UNVERIFIED - "
                "Global npm/pip CLI cache purge is downgraded to REVIEW_ONLY pending isolated scope and config-redirection verification."
            )

        struct_err = validate_action_target_structure(
            item.action_type,
            p,
            owner_app=item.owner_app,
            capability_id=item_cap_id,
        )
        if struct_err:
            return struct_err

        # 4. Sealed action_binding allowed_root enforcement
        if item.action_binding and isinstance(item.action_binding, dict):
            allowed_root = item.action_binding.get("allowed_root")
            if allowed_root:
                p_lower = p.lower()
                allowed_canon = canonicalize_path(allowed_root).lower()
                if p_lower != allowed_canon and not p_lower.startswith(allowed_canon.rstrip("\\/") + "\\"):
                    return f"SECURITY REFUSAL: Plan target '{p}' deviates from sealed allowed_root '{allowed_root}'."

        # 5. Local fixed NTFS volume check (C16)
        if item.action_type in self.RECYCLE_ACTIONS and not is_safe_fixed_drive(p):
            return f"SECURITY REFUSAL: Path is not on a local fixed drive (mapped network, removable, or unsupported volume). Recycle Bin semantics cannot be guaranteed: '{p}'"

        fs_err = validate_ntfs_destructive_target(p)
        if fs_err:
            return fs_err

        # Existence and snapshot checks
        if not os.path.exists(p):
            return f"Resource no longer exists: '{p}'"

        # Strict v3 identity + stat-tree fingerprint verification (zero mtime tolerance)
        snap = item.snapshot_model()
        snap_err = verify_target_snapshot(
            p,
            snap,
            max_entries=self.max_tree_entries,
            timeout_sec=self.fingerprint_timeout_sec,
        )
        if snap_err:
            return snap_err

        # 9. Recycle Bin eligibility & eviction check (disabled/quota/policy)
        if item.action_type in self.RECYCLE_ACTIONS:
            est_bytes = int(item.recycle_bin_bytes or item.candidate_bytes or 0)
            elig = self.eligibility_checker(
                p,
                target_bytes=est_bytes,
                batch_pending_bytes=batch_pending_bytes,
            )
            if not elig.eligible:
                return elig.message

        return None

    def _final_pre_delete_check(
        self,
        item_path: str,
        item: PlanItem,
        expires_dt: datetime.datetime,
        grant_expires_mono: float,
    ) -> Optional[str]:
        """Hook executed inside COM PreDeleteItem callback right before Windows removes item."""
        if self._is_plan_expired(expires_dt):
            return "PLAN_EXPIRED_PRE_DELETE: Plan deadline elapsed before shell operation."
        if time.monotonic() > grant_expires_mono:
            return "APPROVAL_EXPIRED_PRE_DELETE: Approval grant deadline elapsed before shell operation."
        snap = item.snapshot_model()
        return verify_target_snapshot(
            item_path,
            snap,
            max_entries=self.max_tree_entries,
            timeout_sec=self.fingerprint_timeout_sec,
        )

    def _verify_and_prepare_plan(self, plan: CleanupPlan) -> datetime.datetime:
        schema_version = getattr(plan, "schema_version", 1)
        if schema_version != PLAN_SCHEMA_VERSION:
            raise PlanIntegrityError(
                f"LEGACY_PLAN_UNSUPPORTED: Plan schema version {schema_version} is unsupported. "
                f"Only schema version {PLAN_SCHEMA_VERSION} is accepted."
            )

        validate_plan_schema(plan, check_totals=False)

        expires_dt = self._parse_plan_expiration(getattr(plan, "expires_at", ""))
        if self._is_plan_expired(expires_dt):
            raise PlanIntegrityError(
                f"PLAN_EXPIRED: Plan '{plan.plan_id}' expired at '{plan.expires_at}'. Regenerate a fresh plan."
            )

        plan_hash = getattr(plan, "plan_hash", "")
        if not plan_hash or not HEX64_REGEX.match(plan_hash):
            raise PlanIntegrityError("SECURITY REFUSAL: Missing or invalid plan_hash. Plan integrity cannot be verified.")

        expected_hash = compute_plan_hash(
            plan_id=plan.plan_id,
            target_root=plan.target_root,
            created_at=plan.created_at,
            expires_at=plan.expires_at,
            items=plan.items,
            secret_key=self.secret_key,
            total_items=plan.total_items,
            total_candidate_bytes=plan.total_candidate_bytes,
            total_immediate_reclaimable_bytes=plan.total_immediate_reclaimable_bytes,
            total_recycle_bin_bytes=plan.total_recycle_bin_bytes,
            total_potential_reclaim_bytes=plan.total_potential_reclaim_bytes,
            schema_version=schema_version,
        )
        if not hmac.compare_digest(plan_hash, expected_hash):
            raise PlanIntegrityError("SECURITY REFUSAL: Plan hash mismatch. Plan content appears to have been tampered with.")

        validate_plan_schema(plan, check_totals=True)

        return expires_dt

    def _determine_overall_status(self, result: ExecutionResult) -> str:
        if result.dry_run:
            if result.uncertain_count > 0:
                return "UNCERTAIN"
            if result.failed_count > 0 or (result.succeeded_count > 0 and result.skipped_count > 0):
                return "PARTIAL" if result.succeeded_count > 0 else "FAILED"
            if result.succeeded_count > 0:
                return "DRY_RUN"
            if result.skipped_count > 0:
                return "SKIPPED"
            return "DRY_RUN"
        if result.uncertain_count > 0:
            return "UNCERTAIN"
        if result.succeeded_count > 0 and (
            result.failed_count > 0
            or result.skipped_count > 0
            or result.cancelled_count > 0
            or result.partial_count > 0
        ):
            return "PARTIAL"
        if result.succeeded_count > 0:
            return "SUCCESS"
        if result.partial_count > 0:
            return "PARTIAL"
        if result.failed_count > 0:
            return "FAILED"
        if result.cancelled_count > 0:
            return "CANCELLED"
        if result.skipped_count > 0:
            return "SKIPPED"
        return "CANCELLED"

    def execute(
        self,
        plan: CleanupPlan,
        item_ids: List[int],
        dry_run: bool = True,
    ) -> ExecutionResult:
        """
        Executes approved items from a v3 cleanup plan.
        Requires explicit non-empty item_ids, valid non-expired HMAC signature,
        strict preflight validation, and (when dry_run=False) independent human authorization.
        """
        if not item_ids:
            raise ValueError("Explicit item_ids list is required. Bulk cleanup without item selection is forbidden.")

        # Preserve deduplicated requested order while refusing non-int entries
        ordered_ids: List[int] = []
        for raw_id in item_ids:
            if not isinstance(raw_id, int) or isinstance(raw_id, bool):
                raise ValueError("Item IDs must be integers.")
            if raw_id not in ordered_ids:
                ordered_ids.append(raw_id)

        expires_dt = self._verify_and_prepare_plan(plan)

        items_map = {item.item_id: item for item in plan.items}
        result = ExecutionResult(plan_id=plan.plan_id, dry_run=dry_run)

        # Preflight phase (accumulates per-volume pending bytes so eviction risk accounts for the whole batch)
        eligible_items: List[PlanItem] = []
        pending_recycle_by_drive: Dict[str, int] = {}

        for item_id in ordered_ids:
            item = items_map.get(item_id)
            if not item:
                result.skipped_items.append({
                    "item_id": item_id,
                    "status": "ITEM_NOT_FOUND",
                    "reason": "Item ID not found in plan",
                })
                continue

            drv, _ = os.path.splitdrive(canonicalize_path(item.path))
            drv_key = drv.upper()
            prior_pending = pending_recycle_by_drive.get(drv_key, 0)

            preflight_err = self.preflight_check(item, batch_pending_bytes=prior_pending)
            if preflight_err:
                result.failed_items.append({
                    "item_id": item_id,
                    "path": item.path,
                    "error": preflight_err,
                })
                continue

            eligible_items.append(item)
            if item.action_type in self.RECYCLE_ACTIONS:
                pending_recycle_by_drive[drv_key] = prior_pending + int(item.recycle_bin_bytes or item.candidate_bytes or 0)

            result.estimated_cleanup_bytes += int(item.potential_reclaim_bytes or item.candidate_bytes or 0)

        if dry_run:
            for item in eligible_items:
                result.succeeded_items.append(item.item_id)
                result.projected_immediate_reclaimable_bytes += item.immediate_reclaimable_bytes
                result.projected_recycle_bin_bytes += item.recycle_bin_bytes
                result.projected_potential_reclaimed_bytes += item.potential_reclaim_bytes
            result.overall_status = self._determine_overall_status(result)
            result.explanation = (
                f"[DRY-RUN] Previewed {result.succeeded_count} items. "
                f"Projected immediate reclaim: {result.projected_immediate_reclaimable_bytes / (1024*1024):.2f} MB, "
                f"Projected Recycle Bin deferral: {result.projected_recycle_bin_bytes / (1024*1024):.2f} MB. "
                f"No files were modified."
            )
            return result

        # If zero items passed preflight, do not prompt GUI or acquire locks
        if not eligible_items:
            result.overall_status = self._determine_overall_status(result)
            result.explanation = (
                f"Execution aborted before approval: 0 items eligible "
                f"({result.failed_count} failed preflight, {result.skipped_count} skipped)."
            )
            return result

        # Record volume free space prior to destructive phase
        volumes = set()
        drive, _ = os.path.splitdrive(plan.target_root)
        if drive:
            volumes.add(f"{drive.upper()}\\")
        for item in eligible_items:
            d, _ = os.path.splitdrive(item.path)
            if d:
                volumes.add(f"{d.upper()}\\")
        initial_free_by_volume: Dict[str, int] = {}
        for vol in volumes:
            if os.path.exists(vol):
                try:
                    initial_free_by_volume[vol] = shutil.disk_usage(vol).free
                except OSError:
                    pass

        # Cross-process concurrency lock + Human Approval Gate + Per-Item Execution
        with acquire_execution_lock(self.cache_dir, plan.plan_id, [i.path for i in eligible_items]):
            req_items = tuple(
                ApprovalItemSummary(
                    item_id=itm.item_id,
                    path=canonicalize_path(itm.path),
                    action_type=itm.action_type.value,
                    expected_kind=itm.expected_kind,
                    estimated_bytes=int(itm.potential_reclaim_bytes or itm.candidate_bytes or 0),
                    irreversible=bool(itm.irreversible),
                    owner_app=itm.owner_app,
                    risk=itm.risk.value if hasattr(itm.risk, "value") else str(itm.risk),
                    disposition=itm.disposition.value if hasattr(itm.disposition, "value") else str(itm.disposition),
                )
                for itm in eligible_items
            )
            selected_tuple = tuple(itm.item_id for itm in eligible_items)
            selection_hash = compute_selection_hash(plan.plan_id, plan.plan_hash, req_items)
            session_nonce = secrets.token_hex(16)
            now_mono = time.monotonic()

            approval_req = ApprovalRequest(
                plan_id=plan.plan_id,
                plan_hash=plan.plan_hash,
                selected_item_ids=selected_tuple,
                selection_hash=selection_hash,
                session_nonce=session_nonce,
                created_at_mono=now_mono,
                expires_at_mono=now_mono + self.approval_ttl_seconds,
                total_estimated_bytes=sum(i.estimated_bytes for i in req_items),
                has_irreversible_actions=any(i.irreversible for i in req_items),
                items=req_items,
            )

            grant = self.approval_provider.request_approval(approval_req)
            auth_err = verify_approval_grant(grant, approval_req)
            if auth_err is not None or grant is None or grant.session_nonce in self._consumed_nonces:
                reason = auth_err or "APPROVAL_REPLAY_REJECTED: Grant already consumed."
                for itm in eligible_items:
                    result.cancelled_items.append({
                        "item_id": itm.item_id,
                        "path": itm.path,
                        "status": "CANCELLED",
                        "reason": reason,
                    })
                result.overall_status = self._determine_overall_status(result)
                result.explanation = f"Cleanup cancelled: {reason} No files were modified."
                return result

            # Consume single-use grant immediately before item execution begins
            self._consumed_nonces.add(grant.session_nonce)

            # Dispatch approved items one by one with fresh TOCTOU revalidation
            halted = False
            halt_reason: Optional[str] = None

            for idx, item in enumerate(eligible_items):
                if halted:
                    result.cancelled_items.append({
                        "item_id": item.item_id,
                        "path": item.path,
                        "status": "HALTED",
                        "reason": halt_reason or "Batch halted for safety.",
                    })
                    continue

                if self._is_plan_expired(expires_dt):
                    halted = True
                    halt_reason = "PLAN_EXPIRED_MID_BATCH"
                    result.cancelled_items.append({
                        "item_id": item.item_id,
                        "path": item.path,
                        "status": "PLAN_EXPIRED",
                        "reason": "Plan expired mid-batch; halting remaining items.",
                    })
                    continue

                if time.monotonic() > grant.expires_at_mono:
                    halted = True
                    halt_reason = "APPROVAL_EXPIRED_MID_BATCH"
                    result.cancelled_items.append({
                        "item_id": item.item_id,
                        "path": item.path,
                        "status": "APPROVAL_EXPIRED",
                        "reason": "Human approval TTL elapsed mid-batch; halting remaining items.",
                    })
                    continue

                # Compute pending bytes for remaining items on same volume
                drv, _ = os.path.splitdrive(canonicalize_path(item.path))
                drv_key = drv.upper()
                rem_pending = sum(
                    int(rem.recycle_bin_bytes or rem.candidate_bytes or 0)
                    for rem in eligible_items[idx + 1 :]
                    if rem.action_type in self.RECYCLE_ACTIONS
                    and os.path.splitdrive(canonicalize_path(rem.path))[0].upper() == drv_key
                )

                reval_err = self.preflight_check(item, batch_pending_bytes=rem_pending)
                if reval_err:
                    result.skipped_items.append({
                        "item_id": item.item_id,
                        "path": item.path,
                        "status": "POST_APPROVAL_REVALIDATION_SKIP",
                        "reason": reval_err,
                    })
                    continue

                ctx = ExecutionContext(
                    plan_id=plan.plan_id,
                    plan_hash=plan.plan_hash,
                    approval_grant=grant,
                    dry_run=False,
                    pre_delete_validator=lambda p_arg, _it=item, _exp=expires_dt, _gexp=grant.expires_at_mono: (
                        self._final_pre_delete_check(p_arg, _it, _exp, _gexp)
                    ),
                    recycle_backend=self.recycle_backend,
                    authorized_item_id=item.item_id,
                    authorized_path=canonicalize_path(item.path),
                    authorized_action=item.action_type.value,
                )

                try:
                    action_res = self.action_registry.execute_action(item, dry_run=False, context=ctx)
                except Exception as exc:
                    halted = True
                    halt_reason = "POST_DISPATCH_EXCEPTION_UNCERTAIN"
                    result.uncertain_items.append({
                        "item_id": item.item_id,
                        "path": item.path,
                        "status": "POST_DISPATCH_EXCEPTION_UNCERTAIN",
                        "reason": (
                            f"Unhandled post-dispatch exception ({type(exc).__name__}): {exc}. "
                            f"Halting remaining items because filesystem side effects cannot be ruled out."
                        ),
                        "native_error_code": None,
                    })
                    continue

                if action_res.status == ExecutionStatus.SUCCESS and action_res.effect_verified:
                    result.succeeded_items.append(item.item_id)
                    if action_res.recycle_bin:
                        rec_bytes = action_res.recycled_bytes if action_res.recycled_bytes > 0 else item.recycle_bin_bytes
                        result.recycle_bin_bytes += rec_bytes
                        result.potential_reclaimed_bytes += rec_bytes
                    else:
                        imm_bytes = (
                            action_res.immediate_reclaimed_bytes
                            if action_res.immediate_reclaimed_bytes > 0
                            else item.immediate_reclaimable_bytes
                        )
                        result.immediate_reclaimed_bytes += imm_bytes
                        result.potential_reclaimed_bytes += imm_bytes
                elif action_res.status == ExecutionStatus.SKIPPED:
                    result.skipped_items.append({
                        "item_id": item.item_id,
                        "path": item.path,
                        "status": action_res.reason_code,
                        "reason": action_res.message,
                    })
                elif action_res.status == ExecutionStatus.CANCELLED:
                    result.cancelled_items.append({
                        "item_id": item.item_id,
                        "path": item.path,
                        "status": action_res.reason_code,
                        "reason": action_res.message,
                    })
                elif action_res.status == ExecutionStatus.PARTIAL:
                    result.partial_items.append({
                        "item_id": item.item_id,
                        "path": item.path,
                        "status": action_res.reason_code,
                        "reason": action_res.message,
                    })
                elif action_res.status == ExecutionStatus.UNCERTAIN or (
                    action_res.status == ExecutionStatus.SUCCESS and not action_res.effect_verified
                ):
                    halted = True
                    halt_reason = action_res.reason_code
                    result.uncertain_items.append({
                        "item_id": item.item_id,
                        "path": item.path,
                        "status": action_res.reason_code,
                        "reason": action_res.message,
                        "native_error_code": action_res.native_error_code,
                    })
                else:
                    result.failed_items.append({
                        "item_id": item.item_id,
                        "path": item.path,
                        "status": action_res.reason_code,
                        "error": action_res.message,
                        "native_error_code": action_res.native_error_code,
                    })

            if halted:
                result.batch_halted_reason = halt_reason

        # Measure live volume free space delta (explicitly informational only)
        if initial_free_by_volume:
            total_observed = 0
            deltas: Dict[str, int] = {}
            for vol, init_free in initial_free_by_volume.items():
                if os.path.exists(vol):
                    try:
                        curr_free = shutil.disk_usage(vol).free
                        delta = max(0, curr_free - init_free)
                        deltas[vol] = delta
                        total_observed += delta
                    except OSError:
                        pass
            result.observed_volume_free_delta_bytes = total_observed
            result.observed_volume_deltas = deltas

        result.estimated_immediate_reclaimed_bytes = result.immediate_reclaimed_bytes
        result.overall_status = self._determine_overall_status(result)
        result.explanation = (
            f"Execution [{result.overall_status}]: {result.succeeded_count} succeeded, "
            f"{result.skipped_count} skipped, {result.cancelled_count} cancelled, "
            f"{result.failed_count} failed, {result.uncertain_count} uncertain. "
            f"Estimated immediate purge: {result.estimated_immediate_reclaimed_bytes / (1024*1024):.2f} MB; "
            f"Moved to Windows Recycle Bin: {result.recycle_bin_bytes / (1024*1024):.2f} MB; "
            f"Observed volume free-space delta (system-wide, not sole attribution): "
            f"{result.observed_volume_free_delta_bytes / (1024*1024):.2f} MB."
        )
        return result


ExecutionCoordinator = SafeExecutor
