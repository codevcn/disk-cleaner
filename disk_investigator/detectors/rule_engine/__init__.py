"""
Stdlib-only JSON Declarative Rule Engine for safe storage discovery.
"""

from .detector import DeclarativeRuleDetector
from .loader import get_bundled_rules_dir, load_rules_from_dir
from .models import (
    ALLOWED_ROOT_TOKENS,
    FORBIDDEN_KEYS,
    SUPPORTED_SCHEMA_VERSION,
    DeclarativeRule,
    RuleBudgetSpec,
    RuleLoadReport,
    RuleTargetSpec,
    RuleValidationError,
)
from .validator import parse_strict_rule_json, validate_rule_dict

__all__ = [
    "ALLOWED_ROOT_TOKENS",
    "FORBIDDEN_KEYS",
    "SUPPORTED_SCHEMA_VERSION",
    "DeclarativeRule",
    "RuleBudgetSpec",
    "RuleLoadReport",
    "RuleTargetSpec",
    "RuleValidationError",
    "DeclarativeRuleDetector",
    "get_bundled_rules_dir",
    "load_rules_from_dir",
    "parse_strict_rule_json",
    "validate_rule_dict",
]
