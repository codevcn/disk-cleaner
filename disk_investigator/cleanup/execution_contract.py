"""
Typed execution status, action result, and human approval binding contracts
shared across coordinators, action handlers, GUI approval gate, and native backends.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional, Protocol, runtime_checkable

from ..models import ActionResult, ExecutionStatus


@dataclass(frozen=True)
class ApprovalItemSummary:
    """Verified plan item descriptor presented inside Native Human Approval GUI."""

    item_id: int
    path: str
    action_type: str
    expected_kind: str
    estimated_bytes: int
    irreversible: bool
    owner_app: Optional[str]
    risk: str
    disposition: str


@dataclass(frozen=True)
class ApprovalRequest:
    """Immutable authorization request constructed solely by ExecutionCoordinator from verified plan."""

    plan_id: str
    plan_hash: str
    selected_item_ids: tuple[int, ...]
    selection_hash: str
    session_nonce: str
    created_at_mono: float
    expires_at_mono: float
    total_estimated_bytes: int
    has_irreversible_actions: bool
    items: tuple[ApprovalItemSummary, ...]


@dataclass(frozen=True)
class ApprovalGrant:
    """
    Single-use in-memory authorization grant bound to plan_hash, selection_hash,
    session_nonce, and monotonic deadline. Never serialized or exportable via CLI.
    """

    plan_id: str
    plan_hash: str
    selected_item_ids: tuple[int, ...]
    selection_hash: str
    session_nonce: str
    approved_at_mono: float
    expires_at_mono: float
    decision: str = "APPROVED"


@runtime_checkable
class ApprovalProvider(Protocol):
    """Protocol for obtaining independent human authorization prior to destructive actions."""

    def request_approval(self, request: ApprovalRequest) -> Optional[ApprovalGrant]:
        ...


@dataclass(frozen=True)
class ExecutionContext:
    """
    Authorized execution context constructed solely by SafeExecutor (coordinator)
    after verifying plan integrity, preflight, and consuming a single-use ApprovalGrant (D01).
    """

    plan_id: str
    plan_hash: str
    approval_grant: Optional[ApprovalGrant] = None
    dry_run: bool = True
    pre_delete_validator: Optional[Any] = None
    recycle_backend: Optional[Any] = None
    authorized_item_id: Optional[int] = None
    authorized_path: Optional[str] = None
    authorized_action: Optional[str] = None
