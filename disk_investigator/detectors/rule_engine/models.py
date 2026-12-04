"""
Data models and security ceilings for the JSON Declarative Rule Engine.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from ...models import (
    ArtifactCategory,
    ArtifactDomain,
    Confidence,
    RecommendedAction,
    RecoveryCost,
    Regenerability,
    UserDataProbability,
)

SUPPORTED_SCHEMA_VERSION = "1.0"

ALLOWED_ROOT_TOKENS = frozenset({
    "USER_HOME",
    "LOCAL_APP_DATA",
    "ROAMING_APP_DATA",
    "PROGRAM_DATA",
    "PROGRAM_FILES",
    "TEMP",
})

FORBIDDEN_KEYS = frozenset({
    "command",
    "script",
    "shell",
    "executable",
    "delete",
    "force",
    "safe_override",
    "risk_override",
    "approval_override",
    "run",
    "powershell",
    "cmd",
})

GLOBAL_MAX_DEPTH = 5
GLOBAL_MAX_ENTRIES = 25_000
GLOBAL_MAX_CANDIDATES = 200
GLOBAL_MAX_TIMEOUT_SEC = 10.0
MAX_PATTERN_SEGMENTS = 6
MAX_RULE_FILE_BYTES = 256 * 1024


class RuleValidationError(ValueError):
    """Raised when a declarative rule violates schema or safety invariants."""


@dataclass(frozen=True)
class RuleTargetSpec:
    name: str
    base_token: str
    pattern: str
    artifact_type: str
    category: ArtifactCategory
    recommended_action: RecommendedAction
    user_data_probability: UserDataProbability
    regenerability: Regenerability
    recovery_cost: RecoveryCost
    confidence: Confidence
    target_kind: str = "any"
    exclude_names: Tuple[str, ...] = ()
    exclude_subpaths: Tuple[str, ...] = ()
    description: str = ""


@dataclass(frozen=True)
class RuleBudgetSpec:
    max_depth: int = 4
    max_entries: int = 10_000
    max_candidates: int = 50
    timeout_sec: float = 5.0


@dataclass(frozen=True)
class DeclarativeRule:
    schema_version: str
    rule_id: str
    ecosystem: str
    capability_id: str
    domain: ArtifactDomain
    owner_app: str
    mode: str  # "cleanup_candidate" | "investigation_only"
    process_guard: Tuple[str, ...]
    targets: Tuple[RuleTargetSpec, ...]
    budget: RuleBudgetSpec = field(default_factory=RuleBudgetSpec)
    source_file: str = ""


@dataclass
class RuleLoadReport:
    rules_dir: str
    rules: List[DeclarativeRule] = field(default_factory=list)
    errors: List[Dict[str, str]] = field(default_factory=list)
