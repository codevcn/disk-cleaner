"""
Loader for bundled or test-provided JSON declarative rules.
Supports source tree mode and PyInstaller _MEIPASS frozen mode.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import List, Optional

from ...path_policy import canonicalize_path, has_reparse_point_ancestor, is_reparse_point
from .models import DeclarativeRule, RuleLoadReport
from .validator import parse_strict_rule_json, validate_rule_dict

logger = logging.getLogger(__name__)
MAX_RULE_FILES = 200


def get_bundled_rules_dir() -> Path:
    """Resolve the bundled declarative rules directory in frozen EXE or source mode."""
    if hasattr(sys, "_MEIPASS"):
        meipass = Path(sys._MEIPASS)  # type: ignore[attr-defined]
        for cand in (meipass / "disk_investigator" / "rules", meipass / "rules"):
            if cand.is_dir():
                return cand
    return Path(__file__).resolve().parents[2] / "rules"


def load_rules_from_dir(rules_dir: Optional[Path] = None) -> RuleLoadReport:
    """
    Safely load and validate all declarative JSON rules under `rules_dir`.
    Malformed or disallowed rules are recorded in report.errors and skipped.
    """
    target_dir = Path(rules_dir) if rules_dir is not None else get_bundled_rules_dir()
    canon_dir = canonicalize_path(str(target_dir))
    report = RuleLoadReport(rules_dir=canon_dir)

    if not target_dir.is_dir():
        report.errors.append({
            "file": canon_dir,
            "error": "Rules directory does not exist.",
        })
        return report

    if is_reparse_point(canon_dir) or has_reparse_point_ancestor(canon_dir):
        report.errors.append({
            "file": canon_dir,
            "error": "SECURITY REFUSAL: Rules directory or ancestor is a reparse point.",
        })
        return report

    json_files: List[Path] = []
    stack: List[Path] = [target_dir]
    while stack and len(json_files) < MAX_RULE_FILES:
        curr = stack.pop()
        try:
            for entry in sorted(curr.iterdir(), key=lambda p: p.name.lower()):
                entry_str = canonicalize_path(str(entry))
                if entry.is_symlink() or is_reparse_point(entry_str):
                    report.errors.append({
                        "file": entry_str,
                        "error": "Skipped reparse point inside rules directory.",
                    })
                    continue
                if entry.is_dir():
                    stack.append(entry)
                elif entry.is_file() and entry.suffix.lower() == ".json":
                    if entry.name.lower() == "schema.json":
                        continue
                    json_files.append(entry)
                    if len(json_files) >= MAX_RULE_FILES:
                        break
        except OSError as exc:
            report.errors.append({"file": str(curr), "error": str(exc)})

    seen_ids = set()
    for rf in sorted(json_files, key=lambda p: str(p).lower()):
        rf_str = canonicalize_path(str(rf))
        try:
            raw_text = rf.read_text(encoding="utf-8")
            raw_dict = parse_strict_rule_json(raw_text)
            rule = validate_rule_dict(raw_dict, source_file=rf_str)
            if rule.rule_id in seen_ids:
                raise ValueError(f"Duplicate rule_id '{rule.rule_id}'.")
            seen_ids.add(rule.rule_id)
            report.rules.append(rule)
        except Exception as exc:
            logger.warning("Rejected declarative rule '%s': %s", rf_str, exc)
            report.errors.append({"file": rf_str, "error": str(exc)})

    return report
