"""
Action Registry and Typed Handlers for Cleanup Execution.
Enforces:
- Centralized ExecutionContext authorization (D01) - direct unverified execution fails closed.
- Tri-state fail-closed process running checks (never kills user apps).
- Unified typed ActionResult contract across all 6 Recycle-Bin-backed handlers (no false SUCCESS).
- Audited executable trust and effect verification for typed CLI purge handlers (D08).
"""

from __future__ import annotations

import hmac
import os
import shutil
import subprocess
import sys
import time
from abc import ABC, abstractmethod
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Protocol, Tuple, runtime_checkable

from ..path_policy import canonicalize_path, is_critical_boundary, is_protected_system_path
from .action_types import ActionType
from .execution_contract import ActionResult, ExecutionContext, ExecutionStatus


class ProcessState(Enum):
    NOT_RUNNING = "NOT_RUNNING"
    RUNNING = "RUNNING"
    UNKNOWN = "UNKNOWN"


def check_process_state(exe_name: str) -> ProcessState:
    """
    Check if an executable is actively running on Windows without terminating it.
    Strict fail-closed: returns ProcessState.UNKNOWN on any error, timeout, or non-zero exit.
    """
    try:
        proc = subprocess.run(
            ["tasklist", "/FI", f"IMAGENAME eq {exe_name}", "/NH"],
            capture_output=True,
            text=True,
            timeout=3,
            shell=False,
        )
        if proc.returncode != 0:
            return ProcessState.UNKNOWN
        stdout = proc.stdout.lower()
        if exe_name.lower() in stdout:
            return ProcessState.RUNNING
        return ProcessState.NOT_RUNNING
    except Exception:
        return ProcessState.UNKNOWN


def is_process_running(exe_name: str) -> bool:
    """
    Check if an executable is actively running on Windows.
    Fails closed: returns True if running OR if process state cannot be confirmed.
    """
    return check_process_state(exe_name) != ProcessState.NOT_RUNNING


def _sanitized_path_without_cwd() -> str:
    """Removes empty/'.'/CWD entries from PATH so local drop-in binaries cannot hijack CLI tools."""
    cwd_norm = canonicalize_path(os.getcwd()).lower()
    raw_path = os.environ.get("PATH", "")
    safe_parts: List[str] = []
    for entry in raw_path.split(os.pathsep):
        cleaned = entry.strip().strip('"')
        if not cleaned or cleaned == ".":
            continue
        try:
            canon_entry = canonicalize_path(cleaned)
        except Exception:
            continue
        if canon_entry.lower() == cwd_norm:
            continue
        safe_parts.append(canon_entry)
    return os.pathsep.join(safe_parts)


def resolve_trusted_cli_tool(candidates: Tuple[str, ...]) -> Optional[str]:
    """
    Resolves a trusted executable without consulting current working directory (D08).
    Scans sanitized PATH directories directly because Windows shutil.which prepends CWD.
    """
    cwd_norm = canonicalize_path(os.getcwd()).lower().rstrip("\\/")
    safe_path = _sanitized_path_without_cwd()
    path_dirs = [d for d in safe_path.split(os.pathsep) if d]
    pathext = [ext.lower() for ext in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(";") if ext]
    for name in candidates:
        has_ext = bool(os.path.splitext(name)[1])
        suffixes = [""] if has_ext else [""] + pathext
        for directory in path_dirs:
            for ext in suffixes:
                candidate = os.path.join(directory, f"{name}{ext}")
                if os.path.isfile(candidate):
                    canon_hit = canonicalize_path(candidate)
                    hit_parent = canonicalize_path(os.path.dirname(canon_hit)).lower().rstrip("\\/")
                    if hit_parent != cwd_norm and not hit_parent.startswith(cwd_norm + "\\"):
                        return canon_hit
    return None


def _measure_target_bytes(path: str) -> Optional[int]:
    """Bounded read-only size measurement before/after typed CLI cache purge."""
    canon = canonicalize_path(path)
    if not os.path.exists(canon):
        return 0
    if os.path.isfile(canon):
        try:
            return os.path.getsize(canon)
        except OSError:
            return None
    total = 0
    entries = 0
    try:
        stack = [canon]
        while stack:
            curr = stack.pop()
            with os.scandir(curr) as it:
                for ent in it:
                    entries += 1
                    if entries > 100_000:
                        return None
                    if ent.is_symlink():
                        continue
                    if ent.is_file(follow_symlinks=False):
                        total += ent.stat(follow_symlinks=False).st_size
                    elif ent.is_dir(follow_symlinks=False):
                        stack.append(ent.path)
        return total
    except OSError:
        return None


@runtime_checkable
class ActionHandler(Protocol):
    """Protocol for executing typed cleanup actions."""

    def can_handle(self, action_type: ActionType) -> bool:
        ...

    def execute(
        self,
        item: Any,
        dry_run: bool = False,
        context: Optional[ExecutionContext] = None,
    ) -> ActionResult:
        ...


class BaseActionHandler(ABC):
    """Base class for typed action handlers sharing fail-closed guards and recycle verification."""

    BLOCKING_PROCESSES: Tuple[str, ...] = ()
    APP_LABEL: str = "Application"

    @abstractmethod
    def can_handle(self, action_type: ActionType) -> bool:
        pass

    @abstractmethod
    def execute(
        self,
        item: Any,
        dry_run: bool = False,
        context: Optional[ExecutionContext] = None,
    ) -> ActionResult:
        pass

    @staticmethod
    def _item_estimated_bytes(item: Any) -> int:
        val = getattr(item, "recycle_bin_bytes", 0) or getattr(item, "candidate_bytes", 0) or 0
        return int(val)

    def _collect_blocking_processes(self, item: Any) -> List[str]:
        seen: List[str] = []
        for proc in self.BLOCKING_PROCESSES:
            if proc not in seen:
                seen.append(proc)
        binding = getattr(item, "action_binding", None)
        if isinstance(binding, dict):
            extra = binding.get("process_guard") or []
            for proc in extra:
                if isinstance(proc, str) and proc and proc not in seen:
                    seen.append(proc)
        return seen

    def _check_blocking_processes(self, item: Any, estimated_bytes: int) -> Optional[ActionResult]:
        for proc in self._collect_blocking_processes(item):
            state = check_process_state(proc)
            if state == ProcessState.RUNNING:
                return ActionResult(
                    status=ExecutionStatus.SKIPPED,
                    reason_code="APP_RUNNING_SKIP",
                    message=f"{self.APP_LABEL} process '{proc}' is running. Close it before clearing cache.",
                    operation_attempted=False,
                    effect_verified=False,
                    recycle_bin=True,
                    estimated_bytes=estimated_bytes,
                )
            if state == ProcessState.UNKNOWN:
                return ActionResult(
                    status=ExecutionStatus.SKIPPED,
                    reason_code="APP_STATE_UNKNOWN_SKIP",
                    message=f"Unable to verify process state for '{proc}' (fail-closed skip).",
                    operation_attempted=False,
                    effect_verified=False,
                    recycle_bin=True,
                    estimated_bytes=estimated_bytes,
                )
        return None

    @staticmethod
    def _require_authorized_context(
        item: Any,
        context: Optional[ExecutionContext],
        estimated_bytes: int,
        recycle_bin: bool,
    ) -> Optional[ActionResult]:
        if context is None or context.dry_run:
            return ActionResult(
                status=ExecutionStatus.FAILED,
                reason_code="UNAUTHORIZED_EXECUTION_CONTEXT",
                message=(
                    f"SECURITY REFUSAL: Handler refused execution for '{getattr(item, 'path', '')}' "
                    f"without coordinator-verified ExecutionContext and ApprovalGrant."
                ),
                operation_attempted=False,
                effect_verified=False,
                recycle_bin=recycle_bin,
                estimated_bytes=estimated_bytes,
            )

        grant = context.approval_grant
        if grant is None or getattr(grant, "decision", None) != "APPROVED":
            return ActionResult(
                status=ExecutionStatus.FAILED,
                reason_code="UNAUTHORIZED_EXECUTION_CONTEXT",
                message=(
                    f"SECURITY REFUSAL: Missing APPROVED ApprovalGrant for '{getattr(item, 'path', '')}'."
                ),
                operation_attempted=False,
                effect_verified=False,
                recycle_bin=recycle_bin,
                estimated_bytes=estimated_bytes,
            )

        grant_plan_id = getattr(grant, "plan_id", None)
        grant_plan_hash = getattr(grant, "plan_hash", None)
        if (
            not isinstance(context.plan_id, str)
            or not context.plan_id
            or not isinstance(grant_plan_id, str)
            or not hmac.compare_digest(context.plan_id, grant_plan_id)
            or not isinstance(context.plan_hash, str)
            or not context.plan_hash
            or not isinstance(grant_plan_hash, str)
            or not hmac.compare_digest(context.plan_hash, grant_plan_hash)
        ):
            return ActionResult(
                status=ExecutionStatus.FAILED,
                reason_code="UNAUTHORIZED_EXECUTION_CONTEXT",
                message="SECURITY REFUSAL: ExecutionContext plan identity does not match ApprovalGrant.",
                operation_attempted=False,
                effect_verified=False,
                recycle_bin=recycle_bin,
                estimated_bytes=estimated_bytes,
            )

        expires_at_mono = getattr(grant, "expires_at_mono", None)
        if (
            not isinstance(expires_at_mono, (int, float))
            or isinstance(expires_at_mono, bool)
            or time.monotonic() > float(expires_at_mono)
        ):
            return ActionResult(
                status=ExecutionStatus.FAILED,
                reason_code="UNAUTHORIZED_EXECUTION_CONTEXT",
                message="SECURITY REFUSAL: ApprovalGrant deadline expired before handler execution.",
                operation_attempted=False,
                effect_verified=False,
                recycle_bin=recycle_bin,
                estimated_bytes=estimated_bytes,
            )

        item_id = getattr(item, "item_id", None)
        selected_ids = getattr(grant, "selected_item_ids", ()) or ()
        if (
            not isinstance(item_id, int)
            or isinstance(item_id, bool)
            or item_id not in selected_ids
            or context.authorized_item_id != item_id
        ):
            return ActionResult(
                status=ExecutionStatus.FAILED,
                reason_code="UNAUTHORIZED_EXECUTION_CONTEXT",
                message=(
                    f"SECURITY REFUSAL: Item ID '{item_id}' is not authorized by ExecutionContext / ApprovalGrant."
                ),
                operation_attempted=False,
                effect_verified=False,
                recycle_bin=recycle_bin,
                estimated_bytes=estimated_bytes,
            )

        item_path = getattr(item, "path", "")
        if (
            not isinstance(context.authorized_path, str)
            or not context.authorized_path
            or not isinstance(item_path, str)
            or not item_path
            or canonicalize_path(context.authorized_path).lower() != canonicalize_path(item_path).lower()
        ):
            return ActionResult(
                status=ExecutionStatus.FAILED,
                reason_code="UNAUTHORIZED_EXECUTION_CONTEXT",
                message="SECURITY REFUSAL: ExecutionContext authorized_path does not match target item path.",
                operation_attempted=False,
                effect_verified=False,
                recycle_bin=recycle_bin,
                estimated_bytes=estimated_bytes,
            )

        raw_action = getattr(item, "action_type", None)
        item_action = raw_action.value if hasattr(raw_action, "value") else raw_action
        if (
            not isinstance(context.authorized_action, str)
            or not context.authorized_action
            or context.authorized_action != item_action
        ):
            return ActionResult(
                status=ExecutionStatus.FAILED,
                reason_code="UNAUTHORIZED_EXECUTION_CONTEXT",
                message="SECURITY REFUSAL: ExecutionContext authorized_action does not match item action_type.",
                operation_attempted=False,
                effect_verified=False,
                recycle_bin=recycle_bin,
                estimated_bytes=estimated_bytes,
            )

        return None

    @staticmethod
    def _refuse_unverified_cli_purge(
        estimated_bytes: int,
        reason_code: str,
        message: str,
    ) -> ActionResult:
        """Shared fail-closed defense-in-depth refusal for unverified CLI purge actions."""
        return ActionResult(
            status=ExecutionStatus.FAILED,
            reason_code=reason_code,
            message=message,
            operation_attempted=False,
            effect_verified=False,
            recycle_bin=False,
            immediate_reclaimed_bytes=0,
            recycled_bytes=0,
            estimated_bytes=estimated_bytes,
        )

    def _run_verified_recycle(
        self,
        item: Any,
        dry_run: bool = False,
        context: Optional[ExecutionContext] = None,
    ) -> ActionResult:
        """
        Single shared execution path for all 6 Recycle-Bin-backed handlers.
        Eliminates duplicated handler code and false SUCCESS accounting.
        """
        estimated_bytes = self._item_estimated_bytes(item)
        proc_skip = self._check_blocking_processes(item, estimated_bytes)
        if proc_skip is not None:
            return proc_skip

        if dry_run:
            return ActionResult(
                status=ExecutionStatus.DRY_RUN,
                reason_code="DRY_RUN",
                message=f"[DRY-RUN] Would recycle '{item.path}'",
                operation_attempted=False,
                effect_verified=False,
                recycle_bin=True,
                estimated_bytes=estimated_bytes,
            )

        auth_err = self._require_authorized_context(item, context, estimated_bytes, recycle_bin=True)
        if auth_err is not None:
            return auth_err

        from ..platform.windows.recycle_bin import RestrictedPreviewRecycleBackend
        from .safe_executor import send_to_recycle_bin

        backend = (
            context.recycle_backend
            if (context is not None and context.recycle_backend is not None)
            else RestrictedPreviewRecycleBackend()
        )
        return send_to_recycle_bin(
            item.path,
            expected_bytes=estimated_bytes,
            pre_delete_validator=context.pre_delete_validator if context else None,
            backend=backend,
        )


class RecyclePathHandler(BaseActionHandler):
    """Default handler that moves paths safely via verified COM Recycle Bin backend."""

    APP_LABEL = "Target"

    def can_handle(self, action_type: ActionType) -> bool:
        return action_type == ActionType.RECYCLE_PATH

    def execute(
        self,
        item: Any,
        dry_run: bool = False,
        context: Optional[ExecutionContext] = None,
    ) -> ActionResult:
        return self._run_verified_recycle(item, dry_run=dry_run, context=context)


class NpmCacheHandler(BaseActionHandler):
    """Defense-in-depth disabled handler for global npm CLI cache purge (ACR-01 §4.2)."""

    def can_handle(self, action_type: ActionType) -> bool:
        return action_type == ActionType.NPM_CACHE_CLEAN

    def execute(
        self,
        item: Any,
        dry_run: bool = False,
        context: Optional[ExecutionContext] = None,
    ) -> ActionResult:
        estimated = int(getattr(item, "immediate_reclaimable_bytes", 0) or getattr(item, "candidate_bytes", 0) or 0)
        if dry_run:
            return ActionResult(
                status=ExecutionStatus.FAILED,
                reason_code="CLI_PURGE_SCOPE_UNVERIFIED",
                message=f"Refusing npm cache purge for '{getattr(item, 'path', '')}': downgraded to REVIEW_ONLY.",
                operation_attempted=False,
                effect_verified=False,
                recycle_bin=False,
                estimated_bytes=estimated,
            )

        auth_err = self._require_authorized_context(item, context, estimated, recycle_bin=False)
        if auth_err is not None:
            return auth_err

        return self._refuse_unverified_cli_purge(
            estimated_bytes=estimated,
            reason_code="CLI_PURGE_SCOPE_UNVERIFIED",
            message=(
                f"SECURITY REFUSAL: CLI_PURGE_SCOPE_UNVERIFIED - npm cache clean refused for "
                f"'{getattr(item, 'path', '')}' pending isolated scope and config-redirection verification."
            ),
        )


class PipCacheHandler(BaseActionHandler):
    """Defense-in-depth disabled handler for global pip CLI cache purge (ACR-01 §4.2)."""

    def can_handle(self, action_type: ActionType) -> bool:
        return action_type == ActionType.PIP_CACHE_PURGE

    def execute(
        self,
        item: Any,
        dry_run: bool = False,
        context: Optional[ExecutionContext] = None,
    ) -> ActionResult:
        estimated = int(getattr(item, "immediate_reclaimable_bytes", 0) or getattr(item, "candidate_bytes", 0) or 0)
        if dry_run:
            return ActionResult(
                status=ExecutionStatus.FAILED,
                reason_code="CLI_PURGE_SCOPE_UNVERIFIED",
                message=f"Refusing pip cache purge for '{getattr(item, 'path', '')}': downgraded to REVIEW_ONLY.",
                operation_attempted=False,
                effect_verified=False,
                recycle_bin=False,
                estimated_bytes=estimated,
            )

        auth_err = self._require_authorized_context(item, context, estimated, recycle_bin=False)
        if auth_err is not None:
            return auth_err

        return self._refuse_unverified_cli_purge(
            estimated_bytes=estimated,
            reason_code="CLI_PURGE_SCOPE_UNVERIFIED",
            message=(
                f"SECURITY REFUSAL: CLI_PURGE_SCOPE_UNVERIFIED - pip cache purge refused for "
                f"'{getattr(item, 'path', '')}' pending isolated scope and config-redirection verification."
            ),
        )


class DockerBuilderHandler(BaseActionHandler):
    """Defense-in-depth disabled legacy handler for Docker builder prune (ACR-01 §4.1)."""

    def can_handle(self, action_type: ActionType) -> bool:
        return action_type == ActionType.DOCKER_BUILDER_PRUNE

    def execute(
        self,
        item: Any,
        dry_run: bool = False,
        context: Optional[ExecutionContext] = None,
    ) -> ActionResult:
        estimated = int(getattr(item, "immediate_reclaimable_bytes", 0) or getattr(item, "candidate_bytes", 0) or 0)
        if dry_run:
            return ActionResult(
                status=ExecutionStatus.FAILED,
                reason_code="DOCKER_PRUNE_SCOPE_UNVERIFIED",
                message="Refusing Docker builder prune: unverified global CLI scope (REVIEW_ONLY).",
                operation_attempted=False,
                effect_verified=False,
                recycle_bin=False,
                estimated_bytes=estimated,
            )

        auth_err = self._require_authorized_context(item, context, estimated, recycle_bin=False)
        if auth_err is not None:
            return auth_err

        return self._refuse_unverified_cli_purge(
            estimated_bytes=estimated,
            reason_code="DOCKER_PRUNE_SCOPE_UNVERIFIED",
            message=(
                "SECURITY REFUSAL: DOCKER_PRUNE_SCOPE_UNVERIFIED - "
                "Docker builder prune cannot be bounded to an approved filesystem target."
            ),
        )


class BrowserCacheHandler(BaseActionHandler):
    """Safely clears browser caches while guaranteeing running browsers are never terminated."""

    BLOCKING_PROCESSES = ("chrome.exe", "msedge.exe", "brave.exe", "firefox.exe", "browser.exe")
    APP_LABEL = "Browser"

    def can_handle(self, action_type: ActionType) -> bool:
        return action_type == ActionType.BROWSER_CACHE_PURGE

    def execute(
        self,
        item: Any,
        dry_run: bool = False,
        context: Optional[ExecutionContext] = None,
    ) -> ActionResult:
        return self._run_verified_recycle(item, dry_run=dry_run, context=context)


class OfficeCacheHandler(BaseActionHandler):
    """Safely clears Office caches while ensuring Office/Teams are closed."""

    BLOCKING_PROCESSES = ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "teams.exe", "ms-teams.exe")
    APP_LABEL = "Office application"

    def can_handle(self, action_type: ActionType) -> bool:
        return action_type == ActionType.OFFICE_CACHE_PURGE

    def execute(
        self,
        item: Any,
        dry_run: bool = False,
        context: Optional[ExecutionContext] = None,
    ) -> ActionResult:
        return self._run_verified_recycle(item, dry_run=dry_run, context=context)


class CreatorCacheHandler(BaseActionHandler):
    """Safely clears Adobe/DaVinci/CapCut render caches without interrupting rendering."""

    BLOCKING_PROCESSES = ("Adobe Premiere Pro.exe", "AfterFX.exe", "Resolve.exe", "CapCut.exe")
    APP_LABEL = "Creative application"

    def can_handle(self, action_type: ActionType) -> bool:
        return action_type == ActionType.CREATOR_CACHE_PURGE

    def execute(
        self,
        item: Any,
        dry_run: bool = False,
        context: Optional[ExecutionContext] = None,
    ) -> ActionResult:
        return self._run_verified_recycle(item, dry_run=dry_run, context=context)


class GamingCacheHandler(BaseActionHandler):
    """Safely purges Steam shader caches."""

    BLOCKING_PROCESSES = ("steam.exe",)
    APP_LABEL = "Gaming client"

    def can_handle(self, action_type: ActionType) -> bool:
        return action_type == ActionType.GAMING_CACHE_PURGE

    def execute(
        self,
        item: Any,
        dry_run: bool = False,
        context: Optional[ExecutionContext] = None,
    ) -> ActionResult:
        return self._run_verified_recycle(item, dry_run=dry_run, context=context)


class StreamingLogsHandler(BaseActionHandler):
    """Safely purges OBS ephemeral logs and crash dumps."""

    BLOCKING_PROCESSES = ("obs64.exe", "obs32.exe")
    APP_LABEL = "OBS Studio"

    def can_handle(self, action_type: ActionType) -> bool:
        return action_type == ActionType.STREAMING_LOGS_PURGE

    def execute(
        self,
        item: Any,
        dry_run: bool = False,
        context: Optional[ExecutionContext] = None,
    ) -> ActionResult:
        return self._run_verified_recycle(item, dry_run=dry_run, context=context)


class ActionRegistry:
    """Manages registration and dispatching of typed cleanup action handlers."""

    def __init__(self) -> None:
        self._handlers: List[ActionHandler] = []

    def register(self, handler: ActionHandler) -> None:
        self._handlers.append(handler)

    def get_handler(self, action_type: ActionType) -> Optional[ActionHandler]:
        for h in self._handlers:
            if h.can_handle(action_type):
                return h
        return None

    def execute_action(
        self,
        item: Any,
        dry_run: bool = False,
        context: Optional[ExecutionContext] = None,
    ) -> ActionResult:
        handler = self.get_handler(item.action_type)
        if not handler:
            raise NotImplementedError(f"No registered handler for action type '{item.action_type}'")
        return handler.execute(item, dry_run=dry_run, context=context)


def create_default_action_registry() -> ActionRegistry:
    """Build an ActionRegistry with all default typed handlers registered."""
    registry = ActionRegistry()
    registry.register(RecyclePathHandler())
    registry.register(NpmCacheHandler())
    registry.register(PipCacheHandler())
    registry.register(DockerBuilderHandler())
    registry.register(BrowserCacheHandler())
    registry.register(OfficeCacheHandler())
    registry.register(CreatorCacheHandler())
    registry.register(GamingCacheHandler())
    registry.register(StreamingLogsHandler())
    return registry
