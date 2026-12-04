"""
Detector adapter executing validated JSON declarative rules in DetectorRegistry.
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional

from ...models import ArtifactDomain, DetectionContext, StorageArtifact
from ..base import BaseDetector
from .loader import load_rules_from_dir
from .matcher import evaluate_rule
from .models import DeclarativeRule, RuleLoadReport


class DeclarativeRuleDetector(BaseDetector):
    """Runs bundled or explicitly scoped JSON declarative rules within bounded resources."""

    detector_id = "declarative.rules"
    domain = ArtifactDomain.GENERAL

    def __init__(
        self,
        rules_dir: Optional[Path] = None,
        additional_rules: Optional[List[DeclarativeRule]] = None,
    ) -> None:
        self.load_report: RuleLoadReport = load_rules_from_dir(rules_dir)
        self.rules: List[DeclarativeRule] = list(self.load_report.rules)
        if additional_rules:
            self.rules.extend(additional_rules)
        self.last_warnings: List[str] = []

    def applicable(self, context: DetectionContext) -> bool:
        return len(self.rules) > 0

    def detect(self, context: DetectionContext) -> List[StorageArtifact]:
        self.last_warnings = []
        deduped: Dict[str, StorageArtifact] = {}

        for rule in self.rules:
            artifacts, warnings = evaluate_rule(rule, context)
            self.last_warnings.extend(warnings)
            for art in artifacts:
                key = f"{art.canonical_path.lower()}|{art.artifact_type}"
                if key not in deduped:
                    deduped[key] = art

        return list(deduped.values())
