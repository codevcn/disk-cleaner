"""
Tests for W08 (Portable Multi-Agent Skill package & User-Preserving Lifecycle Sync).
"""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import installer
from disk_investigator import __version__ as PKG_VERSION
from disk_investigator.lifecycle import UninstallEngine, common as lifecycle_common, load_manifest


class TestV26PortableSkillLifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo_root = Path(__file__).resolve().parents[2]
        self.skill_src = self.repo_root / "skills" / "disk-cleanup"

    def tearDown(self):
        self.tmp.cleanup()

    def test_portable_skill_package_structure_and_guardrails(self):
        canonical_md = (self.skill_src / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("disk_investigator.exe", canonical_md)
        self.assertIn("Python 3.12+ (only when running from source)", canonical_md)
        self.assertIn("execute-plan", canonical_md)
        self.assertIn("NEVER** attempt to click, drive, dismiss, spoof, or automate", canonical_md)
        self.assertIn("INVESTIGATION_ONLY", canonical_md)

        openai_yaml = (self.skill_src / "agents" / "openai.yaml").read_text(encoding="utf-8")
        self.assertIn("allow_implicit_invocation: false", openai_yaml)

        claude_md = (self.skill_src / "adapters" / "claude-code" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("disable-model-invocation: true", claude_md)

        for rel in lifecycle_common.SKILL_BUNDLE_REL_FILES:
            p = self.skill_src / Path(rel)
            self.assertTrue(p.is_file(), f"Missing portable skill asset: {p}")

    def test_installer_and_uninstaller_preserve_user_edited_skill_assets(self):
        payload_dir = self.root / "payload"
        payload_dir.mkdir(parents=True)
        (payload_dir / "disk_investigator.exe").write_bytes(b"FAKE_EXE_PAYLOAD_V260")
        shutil.copy2(self.repo_root / "README.md", payload_dir / "README.md")
        shutil.copytree(self.skill_src, payload_dir / "skills" / "disk-cleanup")
        shutil.copy2(self.skill_src / "SKILL.md", payload_dir / "SKILL.md")

        install_dir = self.root / "install" / "DiskInvestigator"
        bin_dir = install_dir / "bin"
        skill_dir = self.root / "userprofile" / ".gemini" / "config" / "skills" / "disk-cleanup"
        skill_ref_dir = skill_dir / "references"

        def fake_get_res(name: str) -> Path:
            cand = payload_dir / name
            return cand

        # Pre-create user-modified file in references/safety-policy.md before install
        (skill_dir / "references").mkdir(parents=True, exist_ok=True)
        custom_policy = skill_dir / "references" / "safety-policy.md"
        custom_policy.write_text("# My local team override", encoding="utf-8")

        with (
            patch("installer.get_target_directories", return_value=(install_dir, bin_dir, skill_dir, skill_ref_dir)),
            patch("installer.get_resource_path", side_effect=fake_get_res),
            patch("installer.add_bin_to_user_path", return_value=(True, True)),
            patch("installer.run_smoke_test", return_value=True),
            patch("installer.get_installer_version", return_value="2.6.0"),
        ):
            ok = installer.install()
        self.assertTrue(ok)

        # User modification was backed up cleanly, and all tracked assets deployed
        backups = list((skill_dir / "references").glob("safety-policy.md.user-backup-*"))
        self.assertTrue(backups, "Expected user-backup for modified safety-policy.md")
        manifest = load_manifest(install_dir)
        self.assertIsNotNone(manifest)
        self.assertIn("installed_skill_assets", manifest)
        for rel in lifecycle_common.SKILL_BUNDLE_REL_FILES:
            self.assertIn(rel, manifest["installed_skill_assets"])
            self.assertTrue((skill_dir / Path(rel)).is_file())

        # Modify one deployed tracked asset (workflow.md) and add a custom user note before uninstall
        (skill_dir / "references" / "workflow.md").write_text("# User customized workflow", encoding="utf-8")
        custom_user_note = skill_dir / "my-notes.md"
        custom_user_note.write_text("personal notes", encoding="utf-8")

        with (
            patch(
                "disk_investigator.lifecycle.uninstall_core.remove_bin_from_user_path",
                return_value=True,
            ),
            patch(
                "disk_investigator.lifecycle.uninstall_core.check_process_state",
                return_value=lifecycle_common.ProcessState.NOT_RUNNING,
            ),
        ):
            res = UninstallEngine.execute(
                purge_data=False,
                silent=True,
                install_dir_override=install_dir,
                bin_dir_override=bin_dir,
                skill_dir_override=skill_dir,
            )

        self.assertEqual(res.status.name, "SUCCESS")
        # Modified workflow.md, user custom note, and backups MUST survive uninstall!
        self.assertTrue((skill_dir / "references" / "workflow.md").exists())
        self.assertTrue(custom_user_note.exists())
        self.assertTrue(backups[0].exists())
        # Unmodified tracked assets MUST be removed!
        self.assertFalse((skill_dir / "agents" / "openai.yaml").exists())
        self.assertFalse((skill_dir / "adapters" / "claude-code" / "SKILL.md").exists())
        self.assertFalse((skill_dir / "references" / "cli-contract.md").exists())

    def test_v26_version_consistency_across_package_and_docs(self):
        self.assertEqual(PKG_VERSION, "2.6.0")
        build_info = json.loads((self.repo_root / "build_info.json").read_text(encoding="utf-8"))
        self.assertEqual(build_info.get("version"), PKG_VERSION)
        self.assertEqual(build_info.get("release_tag"), f"v{PKG_VERSION}")

        skill_md = (self.skill_src / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn(f'version: "{PKG_VERSION}"', skill_md)

        changelog = (self.repo_root / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn(f"## [{PKG_VERSION}]", changelog)

        readme = (self.repo_root / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"version-{PKG_VERSION}", readme)

        proj_state = (self.repo_root / "PROJECT_STATE.md").read_text(encoding="utf-8")
        self.assertIn(PKG_VERSION, proj_state)

        for doc_rel in (
            "SECURITY.md",
            "docs/technical-debt.md",
            "docs/security/threat-model.md",
            "docs/security/approval-protocol.md",
            "docs/security/filesystem-safety.md",
            "docs/rules/rule-authoring-guide.md",
            "docs/compatibility/agent-support.md",
        ):
            self.assertTrue((self.repo_root / doc_rel).is_file(), f"Missing doc: {doc_rel}")


if __name__ == "__main__":
    unittest.main()
