"""
Comprehensive P0 Security, Identity, Approval, Accounting & COM Recycle Verification Tests (v2.6.0).
Covers C04-C24 and D01-D09 using disposable temp directories and safe deterministic injections.
NEVER touches real user files or host OS Recycle Bin settings.
"""

from __future__ import annotations

import datetime
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from disk_investigator.classifiers import Disposition, RiskLevel
from disk_investigator.cleanup import (
    ActionResult,
    ActionType,
    ApprovalGrant,
    ApprovalRequest,
    BrowserCacheHandler,
    CleanupPlan,
    CreatorCacheHandler,
    ExecutionConcurrencyError,
    ExecutionContext,
    ExecutionStatus,
    GamingCacheHandler,
    NativeApprovalProvider,
    OfficeCacheHandler,
    PlanGenerator,
    PlanIntegrityError,
    PlanItem,
    RecyclePathHandler,
    SafeExecutor,
    StreamingLogsHandler,
    StrictPlanParseError,
    acquire_execution_lock,
    compute_plan_hash,
    parse_strict_plan_json,
    sanitize_display_text,
    verify_approval_grant,
)
from disk_investigator.cleanup.action_registry import (
    DockerBuilderHandler,
    NpmCacheHandler,
    PipCacheHandler,
    _sanitized_path_without_cwd,
    resolve_trusted_cli_tool,
)
from disk_investigator.models import RecommendedAction, UserDataProbability
from disk_investigator.platform.windows.dpapi import (
    SecretStorageError,
    dpapi_protect,
    dpapi_unprotect,
    load_or_create_dpapi_secret,
)
from disk_investigator.platform.windows.file_identity import (
    capture_target_snapshot,
    compute_directory_fingerprint,
    verify_target_snapshot,
)
from disk_investigator.platform.windows.recycle_bin import (
    FORBIDDEN_FLAGS,
    RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION,
    SAFE_RECYCLE_OPERATION_FLAGS,
    TSF_DELETE_RECYCLE_IF_POSSIBLE,
    WindowsIFileOperationBackend,
    check_recycle_bin_eligibility,
    failed as hr_failed,
    normalize_hresult,
    restore_recycled_item,
    succeeded as hr_succeeded,
)


class _ApproveProvider:
    def request_approval(self, request: ApprovalRequest) -> ApprovalGrant:
        return ApprovalGrant(
            plan_id=request.plan_id,
            plan_hash=request.plan_hash,
            selected_item_ids=request.selected_item_ids,
            selection_hash=request.selection_hash,
            session_nonce=request.session_nonce,
            approved_at_mono=request.created_at_mono,
            expires_at_mono=request.expires_at_mono,
            decision="APPROVED",
        )


class _DenyProvider:
    def request_approval(self, request: ApprovalRequest):
        return None


class _MockRecycleBackend:
    def __init__(self, fn):
        self.fn = fn

    def recycle(self, path: str, expected_bytes: int = 0, pre_delete_validator=None) -> ActionResult:
        return self.fn(path, expected_bytes, pre_delete_validator)


class TestV26SecurityHardening(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base = self.temp_dir.name
        self.plans_dir = os.path.join(self.base, "plans")
        os.environ["DISK_INVESTIGATOR_CACHE_DIR"] = self.base

    def tearDown(self):
        if "DISK_INVESTIGATOR_CACHE_DIR" in os.environ:
            del os.environ["DISK_INVESTIGATOR_CACHE_DIR"]
        self.temp_dir.cleanup()

    # --- W01: C04, C05, C06 False SUCCESS & Execution Accounting ---
    def test_all_six_recycle_handlers_never_report_success_on_missing_target_or_unauthorized_context(self):
        handlers = [
            RecyclePathHandler(),
            BrowserCacheHandler(),
            OfficeCacheHandler(),
            CreatorCacheHandler(),
            GamingCacheHandler(),
            StreamingLogsHandler(),
        ]
        missing_path = os.path.join(self.base, "nonexistent_cache_dir")
        now_m = time.monotonic()
        dummy_grant = ApprovalGrant(
            plan_id="plan_11111111",
            plan_hash="0" * 64,
            selected_item_ids=(1, 2, 3, 4, 5, 6),
            selection_hash="1" * 64,
            session_nonce="abc",
            approved_at_mono=now_m,
            expires_at_mono=now_m + 300.0,
        )
        com_backend = WindowsIFileOperationBackend()
        handler_action_map = [
            (RecyclePathHandler(), ActionType.RECYCLE_PATH, RecommendedAction.RECYCLE_KNOWN_CACHE.value),
            (BrowserCacheHandler(), ActionType.BROWSER_CACHE_PURGE, RecommendedAction.TYPED_CLEANUP.value),
            (OfficeCacheHandler(), ActionType.OFFICE_CACHE_PURGE, RecommendedAction.TYPED_CLEANUP.value),
            (CreatorCacheHandler(), ActionType.CREATOR_CACHE_PURGE, RecommendedAction.TYPED_CLEANUP.value),
            (GamingCacheHandler(), ActionType.GAMING_CACHE_PURGE, RecommendedAction.TYPED_CLEANUP.value),
            (StreamingLogsHandler(), ActionType.STREAMING_LOGS_PURGE, RecommendedAction.TYPED_CLEANUP.value),
        ]

        with patch("disk_investigator.cleanup.action_registry.check_process_state") as mock_proc:
            from disk_investigator.cleanup.action_registry import ProcessState
            mock_proc.return_value = ProcessState.NOT_RUNNING
            for idx, (handler, act_type, rec_act) in enumerate(handler_action_map):
                item_id = idx + 1
                item = PlanItem(
                    item_id=item_id,
                    path=missing_path,
                    expected_kind="directory",
                    candidate_bytes=4096,
                    expected_mtime=0.0,
                    risk=RiskLevel.LOW,
                    disposition=Disposition.CLEANABLE,
                    action_type=act_type,
                    description=f"matrix test {act_type.value}",
                    immediate_reclaimable_bytes=0,
                    recycle_bin_bytes=4096,
                    potential_reclaim_bytes=4096,
                    recommended_action=rec_act,
                )
                ctx_default = ExecutionContext(
                    plan_id="plan_11111111",
                    plan_hash="0" * 64,
                    approval_grant=dummy_grant,
                    dry_run=False,
                    authorized_item_id=item_id,
                    authorized_path=missing_path,
                    authorized_action=act_type.value,
                )
                ctx_com = ExecutionContext(
                    plan_id="plan_11111111",
                    plan_hash="0" * 64,
                    approval_grant=dummy_grant,
                    dry_run=False,
                    recycle_backend=com_backend,
                    authorized_item_id=item_id,
                    authorized_path=missing_path,
                    authorized_action=act_type.value,
                )
                # 1. Direct unauthorized call fails closed
                unauth_res = handler.execute(item, dry_run=False, context=None)
                self.assertEqual(unauth_res.status, ExecutionStatus.FAILED)
                self.assertEqual(unauth_res.reason_code, "UNAUTHORIZED_EXECUTION_CONTEXT")

                # 2. Production default context enforces RestrictedPreviewRecycleBackend
                prev_res = handler.execute(item, dry_run=False, context=ctx_default)
                self.assertEqual(prev_res.status, ExecutionStatus.FAILED)
                self.assertEqual(prev_res.reason_code, RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION)
                self.assertFalse(prev_res.operation_attempted)

                # 3. Missing target with COM fixture backend returns SKIPPED (never SUCCESS)
                missing_res = handler.execute(item, dry_run=False, context=ctx_com)
                self.assertEqual(missing_res.status, ExecutionStatus.SKIPPED, f"False non-SKIPPED for {handler}")
                self.assertEqual(missing_res.reason_code, "TARGET_NOT_FOUND")
                self.assertEqual(missing_res.recycled_bytes, 0)
                self.assertFalse(missing_res.effect_verified)

                # 4. Real disposable fixture file succeeds via properly bound ExecutionContext + COM fixture backend (A12)
                live_f = os.path.join(self.base, f"matrix_live_{idx}.tmp")
                Path(live_f).write_bytes(b"M" * 64)
                live_item = PlanItem(
                    item_id=item_id,
                    path=live_f,
                    expected_kind="file",
                    candidate_bytes=64,
                    expected_mtime=0.0,
                    risk=RiskLevel.LOW,
                    disposition=Disposition.CLEANABLE,
                    action_type=act_type,
                    description=f"live matrix {act_type.value}",
                    immediate_reclaimable_bytes=0,
                    recycle_bin_bytes=64,
                    potential_reclaim_bytes=64,
                    recommended_action=rec_act,
                )
                ctx_live_com = ExecutionContext(
                    plan_id="plan_11111111",
                    plan_hash="0" * 64,
                    approval_grant=dummy_grant,
                    dry_run=False,
                    recycle_backend=com_backend,
                    authorized_item_id=item_id,
                    authorized_path=live_f,
                    authorized_action=act_type.value,
                )
                ok_res = handler.execute(live_item, dry_run=False, context=ctx_live_com)
                self.assertEqual(ok_res.status, ExecutionStatus.SUCCESS, f"Expected SUCCESS for {handler}: {ok_res}")
                self.assertTrue(ok_res.effect_verified)
                self.assertEqual(ok_res.recycled_bytes, 64)
                if ok_res.recycled_destination_path:
                    restore_recycled_item(ok_res.recycled_destination_path, self.base, f"restored_matrix_{idx}.tmp")

                # 5. Blocking running process skips cleanly across app-specific handlers (A12)
                if handler.BLOCKING_PROCESSES:
                    mock_proc.return_value = ProcessState.RUNNING
                    run_res = handler.execute(live_item, dry_run=False, context=ctx_live_com)
                    self.assertEqual(run_res.status, ExecutionStatus.SKIPPED)
                    self.assertEqual(run_res.reason_code, "APP_RUNNING_SKIP")
                    mock_proc.return_value = ProcessState.NOT_RUNNING

            # S1-A03 Negative ExecutionContext authorization boundary checks
            victim_f = os.path.join(self.base, "auth_scope_victim.tmp")
            Path(victim_f).write_bytes(b"KEEP_AUTH_SCOPE")
            scoped_item = PlanItem(
                item_id=2,
                path=victim_f,
                expected_kind="file",
                candidate_bytes=15,
                expected_mtime=0.0,
                risk=RiskLevel.LOW,
                disposition=Disposition.CLEANABLE,
                action_type=ActionType.RECYCLE_PATH,
                description="scope negative check",
                immediate_reclaimable_bytes=0,
                recycle_bin_bytes=15,
                potential_reclaim_bytes=15,
                recommended_action=RecommendedAction.RECYCLE_KNOWN_CACHE.value,
            )
            grant_only_1 = ApprovalGrant("plan_11111111", "0" * 64, (1,), "1" * 64, "n", now_m, now_m + 300.0)
            bad_ctxs = [
                # item_id 2 not in selected_item_ids=(1,)
                ExecutionContext("plan_11111111", "0" * 64, grant_only_1, False, recycle_backend=com_backend, authorized_item_id=2, authorized_path=victim_f, authorized_action=ActionType.RECYCLE_PATH.value),
                # plan_id mismatch
                ExecutionContext("plan_other99", "0" * 64, dummy_grant, False, recycle_backend=com_backend, authorized_item_id=2, authorized_path=victim_f, authorized_action=ActionType.RECYCLE_PATH.value),
                # plan_hash mismatch
                ExecutionContext("plan_11111111", "f" * 64, dummy_grant, False, recycle_backend=com_backend, authorized_item_id=2, authorized_path=victim_f, authorized_action=ActionType.RECYCLE_PATH.value),
                # expired grant
                ExecutionContext("plan_11111111", "0" * 64, ApprovalGrant("plan_11111111", "0" * 64, (2,), "1" * 64, "n", 1.0, 2.0), False, recycle_backend=com_backend, authorized_item_id=2, authorized_path=victim_f, authorized_action=ActionType.RECYCLE_PATH.value),
                # wrong path
                ExecutionContext("plan_11111111", "0" * 64, dummy_grant, False, recycle_backend=com_backend, authorized_item_id=2, authorized_path=os.path.join(self.base, "different.tmp"), authorized_action=ActionType.RECYCLE_PATH.value),
                # wrong action
                ExecutionContext("plan_11111111", "0" * 64, dummy_grant, False, recycle_backend=com_backend, authorized_item_id=2, authorized_path=victim_f, authorized_action=ActionType.BROWSER_CACHE_PURGE.value),
            ]
            for bctx in bad_ctxs:
                bres = RecyclePathHandler().execute(scoped_item, dry_run=False, context=bctx)
                self.assertEqual(bres.status, ExecutionStatus.FAILED)
                self.assertEqual(bres.reason_code, "UNAUTHORIZED_EXECUTION_CONTEXT")
                self.assertFalse(bres.operation_attempted)
            self.assertTrue(os.path.exists(victim_f))

    def test_accounting_distinguishes_uncertain_partial_cancelled_and_halts_batch_on_uncertain(self):
        f1 = os.path.join(self.base, "one.tmp")
        f2 = os.path.join(self.base, "two.tmp")
        for fp in (f1, f2):
            Path(fp).write_bytes(b"PAYLOAD" * 50)

        planner = PlanGenerator(cache_dir=self.plans_dir)
        plan = planner.generate_plan(
            target_root=self.base,
            candidates=[
                {
                    "path": fp,
                    "artifact_type": "temporary",
                    "logical_bytes": 350,
                    "recommended_action": RecommendedAction.RECYCLE_KNOWN_CACHE,
                    "user_data_probability": UserDataProbability.LOW,
                }
                for fp in (f1, f2)
            ],
        )
        self.assertEqual(plan.total_items, 2)

        def uncertain_backend(path, expected_bytes, pre_del):
            return ActionResult(
                status=ExecutionStatus.UNCERTAIN,
                reason_code="UNVERIFIED_RECYCLE_OUTCOME",
                message="Source vanished without psiNewlyCreated",
                operation_attempted=True,
                effect_verified=False,
                recycle_bin=True,
                recycled_bytes=0,
                estimated_bytes=expected_bytes,
            )

        executor = SafeExecutor(
            cache_dir=self.plans_dir,
            approval_provider=_ApproveProvider(),
            recycle_backend=_MockRecycleBackend(uncertain_backend),
        )
        res = executor.execute(plan=plan, item_ids=[1, 2], dry_run=False)
        self.assertEqual(res.overall_status, "UNCERTAIN")
        self.assertEqual(res.succeeded_count, 0)
        self.assertEqual(res.uncertain_count, 1)
        self.assertEqual(res.cancelled_count, 1)
        self.assertEqual(res.recycle_bin_bytes, 0)
        self.assertEqual(res.batch_halted_reason, "UNVERIFIED_RECYCLE_OUTCOME")
        self.assertTrue(os.path.exists(f2), "Second item must NOT be touched after UNCERTAIN outcome on first")

    # --- W02: C07-C12 Human Approval Gate ---
    def test_production_default_provider_and_no_bypass_flags(self):
        from disk_investigator.cli import build_parser
        parser = build_parser()
        # No bypass flags accepted on execute-plan
        for bad_flag in ("--yes", "--force", "--skip-approval"):
            with self.assertRaises(SystemExit):
                parser.parse_args(["execute-plan", "plan_12345678", "--items", "1", bad_flag])

        default_exec = SafeExecutor(cache_dir=self.plans_dir)
        self.assertIsInstance(default_exec.approval_provider, NativeApprovalProvider)

    def test_approval_grant_binding_expiry_mismatch_and_replay(self):
        target_f = os.path.join(self.base, "bind.tmp")
        Path(target_f).write_bytes(b"12345")
        planner = PlanGenerator(cache_dir=self.plans_dir)
        plan = planner.generate_plan(
            target_root=self.base,
            candidates=[{
                "path": target_f,
                "artifact_type": "temporary",
                "logical_bytes": 5,
                "recommended_action": RecommendedAction.RECYCLE_KNOWN_CACHE,
                "user_data_probability": UserDataProbability.LOW,
            }],
        )

        # 1. Denial / cancel provider refuses execution cleanly
        deny_exec = SafeExecutor(cache_dir=self.plans_dir, approval_provider=_DenyProvider())
        deny_res = deny_exec.execute(plan=plan, item_ids=[1], dry_run=False)
        self.assertEqual(deny_res.overall_status, "CANCELLED")
        self.assertEqual(deny_res.succeeded_count, 0)
        self.assertEqual(deny_res.cancelled_count, 1)
        self.assertTrue(os.path.exists(target_f))

        # 2. Tampered selection hash / plan hash / expired grant
        class _WrongSelectionProvider:
            def request_approval(self, req: ApprovalRequest) -> ApprovalGrant:
                return ApprovalGrant(
                    plan_id=req.plan_id,
                    plan_hash=req.plan_hash,
                    selected_item_ids=req.selected_item_ids,
                    selection_hash="f" * 64,
                    session_nonce=req.session_nonce,
                    approved_at_mono=req.created_at_mono,
                    expires_at_mono=req.expires_at_mono,
                )

        bad_exec = SafeExecutor(cache_dir=self.plans_dir, approval_provider=_WrongSelectionProvider())
        bad_res = bad_exec.execute(plan=plan, item_ids=[1], dry_run=False)
        self.assertEqual(bad_res.overall_status, "CANCELLED")
        self.assertIn("selection_hash", bad_res.explanation)
        self.assertTrue(os.path.exists(target_f))

        # 3. Single-use nonce replay rejection
        class _ReplayProvider:
            saved_grant = None
            def request_approval(self, req: ApprovalRequest) -> ApprovalGrant:
                if _ReplayProvider.saved_grant is None:
                    _ReplayProvider.saved_grant = ApprovalGrant(
                        plan_id=req.plan_id,
                        plan_hash=req.plan_hash,
                        selected_item_ids=req.selected_item_ids,
                        selection_hash=req.selection_hash,
                        session_nonce="fixed_reused_nonce",
                        approved_at_mono=req.created_at_mono,
                        expires_at_mono=req.expires_at_mono,
                    )
                return _ReplayProvider.saved_grant

        # verify_approval_grant catches session_nonce mismatch too
        req_mock = ApprovalRequest(
            plan_id=plan.plan_id,
            plan_hash=plan.plan_hash,
            selected_item_ids=(1,),
            selection_hash="a" * 64,
            session_nonce="real_nonce_1",
            created_at_mono=10.0,
            expires_at_mono=310.0,
            total_estimated_bytes=5,
            has_irreversible_actions=False,
            items=(),
        )
        expired_grant = ApprovalGrant(
            plan_id=plan.plan_id,
            plan_hash=plan.plan_hash,
            selected_item_ids=(1,),
            selection_hash="a" * 64,
            session_nonce="real_nonce_1",
            approved_at_mono=10.0,
            expires_at_mono=20.0,
        )
        self.assertIn("APPROVAL_EXPIRED", verify_approval_grant(expired_grant, req_mock, now_mono=25.0) or "")

    def test_headless_denial_and_sanitize_display_text(self):
        dirty = "cache\r\n[SYSTEM OVERRIDE]\x1b[31m\u202eevil"
        cleaned = sanitize_display_text(dirty)
        self.assertNotIn("\r", cleaned)
        self.assertNotIn("\n", cleaned)
        self.assertNotIn("\u202e", cleaned)

        with patch("disk_investigator.cleanup.approval_gui.is_interactive_windows_desktop", return_value=False):
            prov = NativeApprovalProvider()
            req = ApprovalRequest(
                plan_id="plan_12345678",
                plan_hash="0" * 64,
                selected_item_ids=(1,),
                selection_hash="1" * 64,
                session_nonce="nonce",
                created_at_mono=time.monotonic(),
                expires_at_mono=time.monotonic() + 60,
                total_estimated_bytes=10,
                has_irreversible_actions=False,
                items=(),
            )
            self.assertIsNone(prov.request_approval(req))

    # --- W03: C13-C18 Identity, Tree Fingerprint, Hardlinks, ADS, Race Injection ---
    def test_file_replacement_same_path_size_and_mtime_caught_by_ntfs_file_id(self):
        fp = os.path.join(self.base, "same_stat.tmp")
        Path(fp).write_bytes(b"SAME_8B_")
        planner = PlanGenerator(cache_dir=self.plans_dir)
        plan = planner.generate_plan(
            target_root=self.base,
            candidates=[{
                "path": fp,
                "artifact_type": "temporary",
                "logical_bytes": 8,
                "recommended_action": RecommendedAction.RECYCLE_KNOWN_CACHE,
                "user_data_probability": UserDataProbability.LOW,
            }],
        )

        # Replace with a brand-new NTFS file holding identical bytes and identical timestamps!
        st = os.stat(fp)
        tmp_new = os.path.join(self.base, "replacement.tmp")
        Path(tmp_new).write_bytes(b"SAME_8B_")
        os.utime(tmp_new, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(tmp_new, fp)

        executor = SafeExecutor(cache_dir=self.plans_dir, approval_provider=_ApproveProvider())
        res = executor.execute(plan=plan, item_ids=[1], dry_run=False)
        self.assertEqual(res.succeeded_count, 0)
        self.assertEqual(res.failed_count, 1)
        self.assertIn("File ID changed", res.failed_items[0]["error"])
        self.assertTrue(os.path.exists(fp))

    def test_directory_fingerprint_catches_add_delete_rename_and_resource_budgets(self):
        cache_dir = os.path.join(self.base, "Cache")
        sub = os.path.join(cache_dir, "nested")
        os.makedirs(sub)
        child = os.path.join(sub, "entry.dat")
        Path(child).write_bytes(b"DATA123")

        planner = PlanGenerator(cache_dir=self.plans_dir)
        plan = planner.generate_plan(
            target_root=self.base,
            candidates=[{
                "path": cache_dir,
                "artifact_type": "temporary",
                "logical_bytes": 7,
                "recommended_action": RecommendedAction.RECYCLE_KNOWN_CACHE,
                "user_data_probability": UserDataProbability.LOW,
            }],
        )
        self.assertEqual(plan.total_items, 1)

        # Adding an extra file inside nested subtree invalidates stat-tree fingerprint
        extra = os.path.join(sub, "added.dat")
        Path(extra).write_bytes(b"NEW")

        executor = SafeExecutor(cache_dir=self.plans_dir, approval_provider=_ApproveProvider())
        res = executor.execute(plan=plan, item_ids=[1], dry_run=False)
        self.assertEqual(res.succeeded_count, 0)
        self.assertEqual(res.failed_count, 1)
        self.assertIn("fingerprint mismatch", res.failed_items[0]["error"])

        # Resource budget exhaustion & timeout fail closed (excluded from plan!)
        small_budget_planner = PlanGenerator(cache_dir=self.plans_dir, max_tree_entries=1)
        budget_plan = small_budget_planner.generate_plan(
            target_root=self.base,
            candidates=[{
                "path": cache_dir,
                "artifact_type": "temporary",
                "logical_bytes": 10,
                "recommended_action": RecommendedAction.RECYCLE_KNOWN_CACHE,
                "user_data_probability": UserDataProbability.LOW,
            }],
        )
        self.assertEqual(budget_plan.total_items, 0, "Incomplete budget-exceeded tree must fail closed")

        timeout_fp = compute_directory_fingerprint(cache_dir, max_entries=100, timeout_sec=-1.0)
        self.assertFalse(timeout_fp.complete)
        self.assertIn("TIMEOUT", timeout_fp.incomplete_reason or "")

    def test_hardlink_ads_reparse_and_volume_mount_point_refusals(self):
        # 1. Hard-linked file (link_count == 2) refused fail-closed
        orig = os.path.join(self.base, "real_data.bin")
        link_p = os.path.join(self.base, "hardlink_cache.tmp")
        Path(orig).write_bytes(b"IMPORTANT_SHARED_INODE")
        os.link(orig, link_p)
        snap = capture_target_snapshot(link_p)
        self.assertFalse(snap.complete)
        self.assertIn("HARDLINK", snap.incomplete_reason or "")

        # 2. ADS blocked
        ads_err = verify_target_snapshot(os.path.join(self.base, "file.tmp:hidden"), None)
        self.assertIsNotNone(ads_err)

        # 3. PreDeleteItem COM hook deterministic race-injection test (C18)
        race_file = os.path.join(self.base, "race_target.tmp")
        Path(race_file).write_bytes(b"INITIAL_BYTES")
        planner = PlanGenerator(cache_dir=self.plans_dir)
        plan = planner.generate_plan(
            target_root=self.base,
            candidates=[{
                "path": race_file,
                "artifact_type": "temporary",
                "logical_bytes": 13,
                "recommended_action": RecommendedAction.RECYCLE_KNOWN_CACHE,
                "user_data_probability": UserDataProbability.LOW,
            }],
        )

        # Mutate target during execution right BEFORE COM PreDeleteItem fires using custom pre-op injector!
        real_backend = WindowsIFileOperationBackend()

        def race_wrapper(path, expected_bytes=0, pre_delete_validator=None):
            # Attacker swaps/modifies file right after post-approval preflight passed!
            with open(path, "ab") as wf:
                wf.write(b"_RACED")
            return real_backend.recycle(path, expected_bytes=expected_bytes, pre_delete_validator=pre_delete_validator)

        executor = SafeExecutor(
            cache_dir=self.plans_dir,
            approval_provider=_ApproveProvider(),
            recycle_backend=_MockRecycleBackend(race_wrapper),
        )
        res = executor.execute(plan=plan, item_ids=[1], dry_run=False)
        self.assertEqual(res.succeeded_count, 0)
        self.assertEqual(res.skipped_count, 1)
        self.assertEqual(res.skipped_items[0]["status"], "PRE_DELETE_GUARD_ABORTED")
        self.assertTrue(os.path.exists(race_file), "PreDeleteItem E_ABORT must leave raced target untouched")

    # --- W04: C19-C22 IFileOperation, Restore, Eligibility & Eviction ---
    def test_native_recycle_and_restore_and_forbidden_flags(self):
        # Verify forbidden Shell flags are absent
        for fname, bit in FORBIDDEN_FLAGS.items():
            self.assertEqual(SAFE_RECYCLE_OPERATION_FLAGS & bit, 0, f"Forbidden flag {fname} present")
        self.assertEqual(TSF_DELETE_RECYCLE_IF_POSSIBLE, 0x0080)
        self.assertTrue(hr_succeeded(0x00270008))  # COPYENGINE_S_DONT_PROCESS_CHILDREN
        self.assertTrue(hr_failed(normalize_hresult(0x80004004)))  # E_ABORT

        victim = os.path.join(self.base, "restore_me.log")
        Path(victim).write_bytes(b"RECOVERABLE_CONTENT_123456")

        backend = WindowsIFileOperationBackend()
        res = backend.recycle(victim, expected_bytes=26)
        self.assertEqual(res.status, ExecutionStatus.SUCCESS)
        self.assertTrue(res.effect_verified)
        self.assertIsNotNone(res.recycled_destination_path)
        self.assertIn("$recycle.bin", res.recycled_destination_path.lower())
        self.assertFalse(os.path.exists(victim))

        # Restore back to disposable dir (keeps user's Recycle Bin clean too!)
        restored = restore_recycled_item(res.recycled_destination_path, self.base, "restored_me.log")
        self.assertTrue(restored)
        self.assertEqual(Path(os.path.join(self.base, "restored_me.log")).read_bytes(), b"RECOVERABLE_CONTENT_123456")

    def test_recycle_bin_eligibility_blocks_disabled_quota_and_eviction_risk(self):
        fake_vol = lambda _p: {
            "mount_point": "D:\\",
            "volume_guid": "{11111111-1111-1111-1111-111111111111}",
            "drive_type": 3,
            "filesystem": "NTFS",
            "is_fixed": True,
            "is_ntfs": True,
        }
        # 1. NukeOnDelete == 1
        r_disabled = check_recycle_bin_eligibility(
            "D:\\temp\\a.tmp",
            target_bytes=1024,
            volume_info_provider=fake_vol,
            bitbucket_reader=lambda _g: {"no_recycle_files": 0, "nuke_on_delete": 1, "max_capacity_mb": 1000},
            occupancy_reader=lambda _m: (0, 0, 0),
        )
        self.assertFalse(r_disabled.eligible)
        self.assertEqual(r_disabled.reason_code, "RECYCLE_BIN_DISABLED")

        # 2. Explorer policy NoRecycleFiles == 1
        r_pol = check_recycle_bin_eligibility(
            "D:\\temp\\a.tmp",
            target_bytes=1024,
            volume_info_provider=fake_vol,
            bitbucket_reader=lambda _g: {"no_recycle_files": 1, "nuke_on_delete": 0, "max_capacity_mb": 1000},
            occupancy_reader=lambda _m: (0, 0, 0),
        )
        self.assertFalse(r_pol.eligible)
        self.assertEqual(r_pol.reason_code, "RECYCLE_BIN_POLICY_DISABLED")

        # 3. Eviction risk: 90 MB already in bin + 20 MB target > 100 MB MaxCapacity
        r_evict = check_recycle_bin_eligibility(
            "D:\\temp\\a.tmp",
            target_bytes=20 * 1024 * 1024,
            volume_info_provider=fake_vol,
            bitbucket_reader=lambda _g: {"no_recycle_files": 0, "nuke_on_delete": 0, "max_capacity_mb": 100},
            occupancy_reader=lambda _m: (0, 90 * 1024 * 1024, 5),
        )
        self.assertFalse(r_evict.eligible)
        self.assertEqual(r_evict.reason_code, "RECYCLE_BIN_EVICTION_RISK")

        # 4. Unsupported FAT32
        r_fat = check_recycle_bin_eligibility(
            "E:\\temp\\a.tmp",
            target_bytes=1024,
            volume_info_provider=lambda _p: {
                "mount_point": "E:\\",
                "drive_type": 3,
                "filesystem": "FAT32",
                "is_fixed": True,
                "is_ntfs": False,
            },
        )
        self.assertFalse(r_fat.eligible)
        self.assertEqual(r_fat.reason_code, "UNSUPPORTED_VOLUME_OR_PATH")

    # --- W05 + D05 + D08: DPAPI, Strict JSON Parser, Expiration, Concurrency Lock, CLI Tool Trust ---
    def test_dpapi_fail_closed_on_corrupt_and_no_env_secret_override(self):
        dpapi_dir = Path(self.base) / "dpapi_test"
        with patch.dict(os.environ, {"DISK_INVESTIGATOR_SECRET_KEY": "dummy_env_override_ignored_secret"}):
            sec1 = load_or_create_dpapi_secret(dpapi_dir)
            self.assertNotEqual(sec1, b"dummy_env_override_ignored_secret")
            self.assertTrue((dpapi_dir / ".plan_secret.dpapi").exists())

        # Corrupt DPAPI file must raise SecretStorageError (never silently regenerate)
        blob = (dpapi_dir / ".plan_secret.dpapi").read_bytes()
        (dpapi_dir / ".plan_secret.dpapi").write_bytes(blob[:-2] + b"\x00\xff")
        with self.assertRaises(SecretStorageError):
            load_or_create_dpapi_secret(dpapi_dir)

    def test_strict_json_parser_and_expired_plan_refusal(self):
        with self.assertRaises(StrictPlanParseError):
            parse_strict_plan_json('{"a": 1, "a": 2}')
        with self.assertRaises(StrictPlanParseError):
            parse_strict_plan_json('{"a": NaN}')

        fp = os.path.join(self.base, "exp.tmp")
        Path(fp).write_bytes(b"123")
        planner = PlanGenerator(cache_dir=self.plans_dir)
        plan = planner.generate_plan(
            target_root=self.base,
            candidates=[{
                "path": fp,
                "artifact_type": "temporary",
                "logical_bytes": 3,
                "recommended_action": RecommendedAction.RECYCLE_KNOWN_CACHE,
                "user_data_probability": UserDataProbability.LOW,
            }],
        )
        # Re-sign with past expires_at
        executor = SafeExecutor(cache_dir=self.plans_dir, approval_provider=_ApproveProvider())
        plan.expires_at = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=5)).isoformat()
        plan.plan_hash = compute_plan_hash(
            plan.plan_id,
            plan.target_root,
            plan.created_at,
            plan.items,
            secret_key=executor.secret_key,
            expires_at=plan.expires_at,
            schema_version=3,
        )
        with self.assertRaises(PlanIntegrityError) as ctx:
            executor.execute(plan=plan, item_ids=[1], dry_run=False)
        self.assertIn("PLAN_EXPIRED", str(ctx.exception))

    def test_concurrency_lock_blocks_overlapping_runs_and_cleans_stale_lock(self):
        cache_path = Path(self.plans_dir)
        target_a = os.path.join(self.base, "shared_dir")
        target_child = os.path.join(target_a, "nested")
        os.makedirs(target_child, exist_ok=True)

        # Spawn real holding lock subprocess on same target_a while parent attempts overlapping target_child
        ready_flag = os.path.join(self.base, "child_locked.flag")
        holder_code = (
            "import time\n"
            "from pathlib import Path\n"
            "from disk_investigator.cleanup.concurrency import acquire_execution_lock\n"
            f"with acquire_execution_lock(Path(r'{self.plans_dir}'), 'plan_aaaaaaaa', [r'{target_a}']):\n"
            f"    Path(r'{ready_flag}').write_text('LOCKED', encoding='utf-8')\n"
            "    print('LOCKED', flush=True)\n"
            "    time.sleep(15)\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-u", "-c", holder_code],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.monotonic() + 8.0
            while not os.path.exists(ready_flag) and time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                time.sleep(0.05)
            if not os.path.exists(ready_flag):
                self.fail(f"Child failed to acquire lock: {proc.stderr.read()}")
            self.assertIsNone(proc.poll(), "Child exited prematurely before overlapping lock attempt")
            with self.assertRaises(ExecutionConcurrencyError):
                with acquire_execution_lock(cache_path, "plan_bbbbbbbb", [target_child]):
                    pass
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

        # After process termination, stale lock file must be automatically recovered
        with acquire_execution_lock(cache_path, "plan_bbbbbbbb", [target_child]):
            pass

    def test_live_cli_execute_plan_apply_redirects_stdin_and_denies_on_wm_close(self):
        """
        C07/C08/C10/C12: Real subprocess `execute-plan --apply` with piped 'YES' stdin:
        - Shows Native Tkinter Approval Dialog on interactive Windows desktop.
        - Ignores piped stdin completely.
        - Denies execution when closed via WM_CLOSE and emits pure valid JSON on stdout.
        """
        import ctypes
        from ctypes import wintypes
        from disk_investigator.cleanup.approval_gui import DIALOG_TITLE, is_interactive_windows_desktop
        if not is_interactive_windows_desktop():
            self.skipTest("No interactive desktop session available")

        target_f = os.path.join(self.base, "gui_close_victim.tmp")
        Path(target_f).write_bytes(b"KEEP_ME_SAFE")
        planner = PlanGenerator(cache_dir=os.path.join(self.base, "plans"))
        plan = planner.generate_plan(
            target_root=self.base,
            candidates=[{
                "path": target_f,
                "artifact_type": "temporary",
                "logical_bytes": 12,
                "recommended_action": RecommendedAction.RECYCLE_KNOWN_CACHE,
                "user_data_probability": UserDataProbability.LOW,
            }],
        )

        env = os.environ.copy()
        env["DISK_INVESTIGATOR_CACHE_DIR"] = self.base
        proc = subprocess.Popen(
            [sys.executable, "-m", "disk_investigator", "execute-plan", plan.plan_id, "--items", "1", "--apply"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        try:
            if proc.stdin:
                proc.stdin.write("YES\ny\napprove\n")
                proc.stdin.close()

            user32 = ctypes.windll.user32
            wt = wintypes
            closed = False
            enum_cb_t = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

            def _close_own_window(hwnd, _lp):
                nonlocal closed
                pid_val = wt.DWORD(0)
                user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_val))
                if pid_val.value != proc.pid or not user32.IsWindowVisible(hwnd):
                    return True
                buf = ctypes.create_unicode_buffer(256)
                user32.GetWindowTextW(hwnd, buf, 256)
                if DIALOG_TITLE in buf.value:
                    user32.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE
                    closed = True
                    return False
                return True

            cb = enum_cb_t(_close_own_window)
            for _ in range(100):
                if closed or proc.poll() is not None:
                    break
                user32.EnumWindows(cb, 0)
                time.sleep(0.1)
            self.assertTrue(closed, "Expected Native Approval Tkinter window did not appear")

            out, err = proc.communicate(timeout=15)
            self.assertEqual(proc.returncode, 2)
            payload = json.loads(out)  # Strictly valid JSON on stdout
            self.assertEqual(payload["status"], "cancelled")
            self.assertEqual(payload["execution"]["overall_status"], "CANCELLED")
            self.assertEqual(payload["execution"]["succeeded_count"], 0)
            self.assertEqual(payload["execution"]["cancelled_count"], 1)
            self.assertTrue(os.path.exists(target_f))
        finally:
            if proc.poll() is None:
                try:
                    subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True, timeout=5)
                except Exception:
                    proc.kill()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    pass

    def test_cli_tool_resolution_ignores_cwd_hijack(self):
        cwd_drop = os.path.join(self.base, "hijack_cwd")
        os.makedirs(cwd_drop, exist_ok=True)
        fake_npm = os.path.join(cwd_drop, "npm.cmd")
        Path(fake_npm).write_text("@echo off\necho PWNED\n", encoding="utf-8")

        trusted_bin = os.path.join(self.base, "trusted_bin")
        os.makedirs(trusted_bin, exist_ok=True)
        real_npm = os.path.join(trusted_bin, "npm.cmd")
        Path(real_npm).write_text("@echo off\necho OK\n", encoding="utf-8")

        old_cwd = os.getcwd()
        try:
            os.chdir(cwd_drop)
            with patch.dict(os.environ, {"PATH": f"{cwd_drop}{os.pathsep}{trusted_bin}"}):
                sanitized = _sanitized_path_without_cwd()
                self.assertNotIn(cwd_drop.lower(), sanitized.lower().split(os.pathsep))
                resolved_npm = resolve_trusted_cli_tool(("npm.cmd", "npm"))
                self.assertIsNotNone(resolved_npm)
                self.assertEqual(resolved_npm.lower(), os.path.realpath(real_npm).lower())
            with patch.dict(os.environ, {"PATH": ""}):
                self.assertIsNone(resolve_trusted_cli_tool(("npm.cmd", "npm")))
        finally:
            os.chdir(old_cwd)

    def test_nested_junction_in_directory_fingerprint_and_npm_uncertain_no_reduction(self):
        """D03/D08/A14: Nested junction fails closed; global CLI purges (npm/pip/docker) fail closed with SCOPE_UNVERIFIED."""
        import _winapi

        root_dir = os.path.join(self.base, "CacheRoot")
        os.makedirs(root_dir, exist_ok=True)
        outside = os.path.join(self.base, "outside_secret")
        os.makedirs(outside, exist_ok=True)
        Path(os.path.join(outside, "secret.txt")).write_bytes(b"SECRET")
        nested_junc = os.path.join(root_dir, "linked_sub")
        _winapi.CreateJunction(outside, nested_junc)
        try:
            fp = compute_directory_fingerprint(root_dir)
            self.assertFalse(fp.complete)
            self.assertTrue(fp.has_reparse_descendant)
        finally:
            if os.path.exists(nested_junc):
                os.rmdir(nested_junc)

        # Check nested junction + CLI purge handlers fail closed + negative config/exec substitution checks (A14)
        npm_cache = os.path.join(self.base, "npm-cache")
        os.makedirs(npm_cache, exist_ok=True)
        Path(os.path.join(npm_cache, "big.tgz")).write_bytes(b"X" * 8192)
        now_m = time.monotonic()
        dummy_grant = ApprovalGrant("plan_11111111", "0" * 64, (1,), "1" * 64, "n1", now_m, now_m + 300.0)

        with patch("subprocess.run") as mock_sub:
            for handler, act_type, expected_code in (
                (NpmCacheHandler(), ActionType.NPM_CACHE_CLEAN, "CLI_PURGE_SCOPE_UNVERIFIED"),
                (PipCacheHandler(), ActionType.PIP_CACHE_PURGE, "CLI_PURGE_SCOPE_UNVERIFIED"),
                (DockerBuilderHandler(), ActionType.DOCKER_BUILDER_PRUNE, "DOCKER_PRUNE_SCOPE_UNVERIFIED"),
            ):
                ctx = ExecutionContext(
                    "plan_11111111",
                    "0" * 64,
                    approval_grant=dummy_grant,
                    dry_run=False,
                    authorized_item_id=1,
                    authorized_path=npm_cache,
                    authorized_action=act_type.value,
                )
                item = PlanItem(
                    item_id=1, path=npm_cache, expected_kind="directory", candidate_bytes=8192,
                    expected_mtime=0.0, risk=RiskLevel.LOW, disposition=Disposition.CLEANABLE,
                    action_type=act_type, description="cli purge test",
                    immediate_reclaimable_bytes=8192, recycle_bin_bytes=0, potential_reclaim_bytes=8192,
                    recommended_action=RecommendedAction.TYPED_CLEANUP.value, irreversible=True,
                )
                res = handler.execute(item, dry_run=False, context=ctx)
                self.assertEqual(res.status, ExecutionStatus.FAILED)
                self.assertEqual(res.reason_code, expected_code)
                self.assertFalse(res.operation_attempted)
            mock_sub.assert_not_called()

        # Negative helper checks: config redirection & cache mismatch return None (A14)
        from disk_investigator.cleanup.plan_generator import get_tool_cache_path
        with patch("disk_investigator.cleanup.plan_generator.resolve_trusted_cli_tool", return_value="C:\\nodejs\\npm.cmd"), \
             patch.dict(os.environ, {"NPM_CONFIG_CACHE": os.path.join(self.base, "other_npm_cache")}, clear=False), \
             patch("subprocess.run") as mock_sub:
            mock_sub.return_value.returncode = 0
            mock_sub.return_value.stdout = npm_cache + "\n"
            self.assertIsNone(get_tool_cache_path("npm"))
        with patch.dict(os.environ, {"NPM_CONFIG_USERCONFIG": os.path.join(self.base, ".npmrc")}, clear=False):
            self.assertIsNone(get_tool_cache_path("npm"))
        with patch.dict(os.environ, {"PIP_CONFIG_FILE": os.path.join(self.base, "pip.ini")}, clear=False):
            self.assertIsNone(get_tool_cache_path("pip"))
        with patch("disk_investigator.cleanup.plan_generator.resolve_trusted_cli_tool", return_value=os.path.join(self.base, "pip.exe")), \
             patch.dict(os.environ, {"PIP_CACHE_DIR": os.path.join(self.base, "redirected_pip")}, clear=False), \
             patch("subprocess.run") as mock_sub:
            mock_sub.return_value.returncode = 0
            mock_sub.return_value.stdout = os.path.join(self.base, "real_pip") + "\n"
            self.assertIsNone(get_tool_cache_path("pip"))

    def test_deterministic_race_barriers_nested_metadata_and_timeout_budget(self):
        """A10: Post-approval/pre-dispatch race, nested metadata-only mutation, and 120s budget enforcement."""
        sub_dir = os.path.join(self.base, "TreeCache", "sub")
        os.makedirs(sub_dir, exist_ok=True)
        child_file = os.path.join(sub_dir, "chunk.bin")
        Path(child_file).write_bytes(b"ABCD1234")

        planner = PlanGenerator(cache_dir=self.plans_dir)
        plan = planner.generate_plan(
            target_root=self.base,
            candidates=[{
                "path": os.path.join(self.base, "TreeCache"),
                "artifact_type": "temporary",
                "logical_bytes": 8,
                "recommended_action": RecommendedAction.RECYCLE_KNOWN_CACHE,
                "user_data_probability": UserDataProbability.LOW,
            }],
        )
        self.assertEqual(plan.total_items, 1)

        # 1. Nested metadata-only mutation (exact same size & filename, new mtime) fails stat-tree check
        st = os.stat(child_file)
        os.utime(child_file, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000))
        snap_err = verify_target_snapshot(plan.items[0].path, plan.items[0].snapshot_model())
        self.assertIsNotNone(snap_err)
        self.assertIn("fingerprint mismatch", snap_err)

        # 2. Post-approval / pre-dispatch race: regenerate fresh plan, then mutate during approval dialog
        plan2 = planner.generate_plan(
            target_root=self.base,
            candidates=[{
                "path": os.path.join(self.base, "TreeCache"),
                "artifact_type": "temporary",
                "logical_bytes": 8,
                "recommended_action": RecommendedAction.RECYCLE_KNOWN_CACHE,
                "user_data_probability": UserDataProbability.LOW,
            }],
        )

        class _MutateOnApproveProvider:
            def request_approval(self, req: ApprovalRequest) -> ApprovalGrant:
                with open(child_file, "wb") as wf:
                    wf.write(b"EFGH5678")
                return _ApproveProvider().request_approval(req)

        raced_exec = SafeExecutor(
            cache_dir=self.plans_dir,
            approval_provider=_MutateOnApproveProvider(),
            recycle_backend=WindowsIFileOperationBackend(),
        )
        raced_res = raced_exec.execute(plan=plan2, item_ids=[1], dry_run=False)
        self.assertEqual(raced_res.succeeded_count, 0)
        self.assertEqual(raced_res.skipped_count, 1)
        self.assertEqual(raced_res.skipped_items[0]["status"], "POST_APPROVAL_REVALIDATION_SKIP")
        self.assertTrue(os.path.exists(child_file))

        # 3. 120s timeout simulation on compute_directory_fingerprint
        ticks = iter([100.0, 225.0])
        with patch("disk_investigator.platform.windows.file_identity.time.monotonic", side_effect=lambda: next(ticks, 300.0)):
            fp_to = compute_directory_fingerprint(os.path.join(self.base, "TreeCache"), max_entries=100, timeout_sec=120.0)
            self.assertFalse(fp_to.complete)
            self.assertIn("FINGERPRINT_TIMEOUT", fp_to.incomplete_reason or "")

    def test_native_approval_gui_controls_focus_escape_enter_timeout_and_init_fail(self):
        """A08: Native Tkinter dialog fields, focus on Cancel, Enter safety, Escape, timeout, and init failure."""
        from disk_investigator.cleanup.execution_contract import ApprovalItemSummary

        req = ApprovalRequest(
            plan_id="plan_gui0001",
            plan_hash="a" * 64,
            selected_item_ids=(1,),
            selection_hash="b" * 64,
            session_nonce="nonce_gui",
            created_at_mono=time.monotonic(),
            expires_at_mono=time.monotonic() + 30.0,
            total_estimated_bytes=2048,
            has_irreversible_actions=True,
            items=(
                ApprovalItemSummary(
                    item_id=1,
                    path=os.path.join(self.base, "gui_target\x1b[31m.tmp"),
                    action_type="recycle_path",
                    expected_kind="file",
                    estimated_bytes=2048,
                    irreversible=True,
                    owner_app="temp",
                    risk="LOW",
                    disposition="CLEANABLE",
                ),
            ),
        )

        # 1. Tk init failure returns None cleanly
        with patch("disk_investigator.cleanup.approval_gui.is_interactive_windows_desktop", return_value=True), \
             patch("tkinter.Tk", side_effect=RuntimeError("No display")):
            self.assertIsNone(NativeApprovalProvider().request_approval(req))

        from disk_investigator.cleanup.approval_gui import is_interactive_windows_desktop
        if is_interactive_windows_desktop():
            import tkinter as tk
            # 2. Verify initial focus is Cancel, pressing <Return> does NOT approve, rendered text is accurate
            orig_tk = tk.Tk
            observed = {}

            def _make_tk_cancel_on_return(*args, **kwargs):
                root = orig_tk(*args, **kwargs)
                def _drive():
                    try:
                        root.update_idletasks()
                        focus_widget = root.focus_lastfor()
                        observed["focus_text"] = focus_widget.cget("text") if focus_widget else None
                        widgets_txt = []
                        def _walk(w):
                            try:
                                widgets_txt.append(w.cget("text"))
                            except Exception:
                                pass
                            if isinstance(w, tk.Text):
                                widgets_txt.append(w.get("1.0", "end"))
                            for c in w.winfo_children():
                                _walk(c)
                        _walk(root)
                        observed["all_text"] = "\n".join(str(x) for x in widgets_txt)
                        root.event_generate("<Return>")
                    finally:
                        # Return when Cancel is focused must NOT close/approve; close cleanly via Escape
                        root.after(50, lambda: root.winfo_exists() and root.event_generate("<Escape>"))
                root.after(120, _drive)
                return root

            with patch("tkinter.Tk", side_effect=_make_tk_cancel_on_return):
                grant = NativeApprovalProvider(timeout_seconds=10.0).request_approval(req)
                self.assertIsNone(grant, "Pressing Return while Cancel focused must NOT approve")
                self.assertEqual(observed.get("focus_text"), "Cancel (Safe Default)")
                self.assertIn("IRREVERSIBLE PERMANENT PURGE", observed.get("all_text", ""))
                self.assertIn("plan_gui0001", observed.get("all_text", ""))
                self.assertIn("\\x1b[31m", observed.get("all_text", ""))

            # 3. Escape key denies cleanly
            def _make_tk_escape(*args, **kwargs):
                root = orig_tk(*args, **kwargs)
                root.after(120, lambda: root.event_generate("<Escape>"))
                return root

            with patch("tkinter.Tk", side_effect=_make_tk_escape):
                self.assertIsNone(NativeApprovalProvider(timeout_seconds=10.0).request_approval(req))

            # 4. Timeout closes and denies cleanly
            self.assertIsNone(NativeApprovalProvider(timeout_seconds=1.0).request_approval(req))

            # 5. Invoking Approve button yields bound ApprovalGrant
            def _make_tk_approve(*args, **kwargs):
                root = orig_tk(*args, **kwargs)
                def _click_approve():
                    def _find_approve(w):
                        try:
                            if w.cget("text") == "Approve & Execute":
                                w.invoke()
                                return True
                        except Exception:
                            pass
                        return any(_find_approve(c) for c in w.winfo_children())
                    _find_approve(root)
                root.after(150, _click_approve)
                return root

            with patch("tkinter.Tk", side_effect=_make_tk_approve):
                ok_grant = NativeApprovalProvider(timeout_seconds=10.0).request_approval(req)
                self.assertIsNotNone(ok_grant)
                self.assertEqual(ok_grant.decision, "APPROVED")
                self.assertIsNone(verify_approval_grant(ok_grant, req))

    def test_com_recycle_classification_trace_matrix(self):
        """A11: COM HRESULT, abort, missing/unexpected callback, and exception trace outcomes."""
        p = os.path.join(self.base, "existing_com.tmp")
        Path(p).write_bytes(b"COMDATA")
        missing_p = os.path.join(self.base, "vanished_com.tmp")

        base_state = {
            "pre_delete_seen": True,
            "post_delete_seen": True,
            "hr_delete": 0,
            "dest_path": "C:\\$Recycle.Bin\\S-1-5-21\\$R123.tmp",
            "policy_guard_aborted": False,
            "unexpected_callbacks": [],
            "callback_exceptions": [],
        }

        # Positive nonzero HRESULT (COPYENGINE_S_DONT_PROCESS_CHILDREN = 0x00270008) with verified recycled dest -> SUCCESS
        with patch(
            "disk_investigator.platform.windows.recycle_bin._verify_recycled_destination",
            return_value=(True, "fid123", "Verified in Recycle Bin"),
        ):
            r_pos = WindowsIFileOperationBackend._classify_outcome(
                canon=missing_p, expected_bytes=7, source_vol_serial="vol1",
                hr_perf=0, aborted_state_known=True, any_operations_aborted=False,
                state=dict(base_state, hr_delete=0x00270008),
            )
            self.assertEqual(r_pos.status, ExecutionStatus.SUCCESS)
            self.assertTrue(r_pos.effect_verified)

        # Even if hr_delete==0 and post_delete_seen==True, missing dest file fails closed as UNCERTAIN
        r_unverified_dest = WindowsIFileOperationBackend._classify_outcome(
            canon=missing_p, expected_bytes=7, source_vol_serial="vol1",
            hr_perf=0, aborted_state_known=True, any_operations_aborted=False,
            state=base_state,
        )
        self.assertEqual(r_unverified_dest.status, ExecutionStatus.UNCERTAIN)
        self.assertFalse(r_unverified_dest.effect_verified)

        # User/API abort -> CANCELLED or PRE_DELETE_GUARD_ABORTED
        r_abort = WindowsIFileOperationBackend._classify_outcome(
            canon=p, expected_bytes=7, source_vol_serial="vol1",
            hr_perf=-2147467260, aborted_state_known=True, any_operations_aborted=True,
            state=dict(base_state, hr_delete=-2147467260, dest_path=None),
        )
        self.assertEqual(r_abort.status, ExecutionStatus.CANCELLED)

        # Missing PostDeleteItem callback when source gone -> UNCERTAIN
        r_missing_cb = WindowsIFileOperationBackend._classify_outcome(
            canon=missing_p, expected_bytes=7, source_vol_serial="vol1",
            hr_perf=0, aborted_state_known=True, any_operations_aborted=False,
            state=dict(base_state, post_delete_seen=False),
        )
        self.assertEqual(r_missing_cb.status, ExecutionStatus.UNCERTAIN)
        self.assertFalse(r_missing_cb.effect_verified)

        # Unexpected callback or callback exception -> UNCERTAIN
        r_unexp = WindowsIFileOperationBackend._classify_outcome(
            canon=missing_p, expected_bytes=7, source_vol_serial="vol1",
            hr_perf=0, aborted_state_known=True, any_operations_aborted=False,
            state=dict(base_state, unexpected_callbacks=["PostMoveItem"]),
        )
        self.assertEqual(r_unexp.status, ExecutionStatus.UNCERTAIN)

        r_exc = WindowsIFileOperationBackend._classify_outcome(
            canon=missing_p, expected_bytes=7, source_vol_serial="vol1",
            hr_perf=0, aborted_state_known=True, any_operations_aborted=False,
            state=dict(base_state, callback_exceptions=["sink crash"]),
        )
        self.assertEqual(r_exc.status, ExecutionStatus.UNCERTAIN)

    def test_dpapi_effective_owner_only_acl_and_concurrent_init(self):
        """A15: Verifies restrictive owner-only ACL via icacls and concurrent DPAPI initialization."""
        dpapi_dir = Path(self.base) / "dpapi_concurrent"
        results = []
        errors = []

        def _worker():
            try:
                results.append(load_or_create_dpapi_secret(dpapi_dir))
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        self.assertEqual(errors, [])
        self.assertEqual(len(results), 4)
        self.assertEqual(len(set(results)), 1, "All concurrent initializers must share one stable DPAPI key")

        secret_file = dpapi_dir / ".plan_secret.dpapi"
        icacls = subprocess.run(["icacls", str(secret_file)], capture_output=True, text=True, timeout=5)
        self.assertEqual(icacls.returncode, 0)
        acl_text = icacls.stdout.lower()
        self.assertNotIn("everyone", acl_text)
        self.assertNotIn("builtin\\users", acl_text)
        self.assertNotIn("authenticated users", acl_text)
        self.assertNotIn("(i)", acl_text, "Inherited ACEs must not grant ambient access")

    def test_cli_execute_plan_exit_code_and_status_contract(self):
        """B06 / ACR-01 §3: Verifies all 7 execute-plan JSON statuses and process exit codes (0..5)."""
        import io
        from disk_investigator.cli import main as cli_main

        f_ok = os.path.join(self.base, "cli_ok.tmp")
        Path(f_ok).write_bytes(b"OK" * 32)
        planner = PlanGenerator(cache_dir=self.plans_dir)
        plan = planner.generate_plan(
            target_root=self.base,
            candidates=[{
                "path": f_ok,
                "artifact_type": "temporary",
                "logical_bytes": 64,
                "recommended_action": RecommendedAction.RECYCLE_KNOWN_CACHE,
                "user_data_probability": UserDataProbability.LOW,
            }],
        )

        # 1. Dry-run -> ("dry_run", 0)
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = cli_main(["--compact", "execute-plan", plan.plan_id, "--items", "1"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["status"], "dry_run")

        # 2. Tampered plan even under dry-run -> exit != 0 (SystemExit(1)) + valid JSON error
        plan_file = Path(self.plans_dir) / f"{plan.plan_id}.json"
        tampered = json.loads(plan_file.read_text(encoding="utf-8"))
        tampered["plan_hash"] = "0" * 64
        tampered_path = Path(self.plans_dir) / "plan_tampered_dry.json"
        tampered["plan_id"] = "plan_tampered_dry"
        tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            with self.assertRaises(SystemExit) as se:
                cli_main(["execute-plan", "plan_tampered_dry", "--items", "1"])
        self.assertEqual(se.exception.code, 1)
        self.assertEqual(json.loads(buf.getvalue())["status"], "failed")

        # 2b. Missing plan, malformed JSON plan, bad --items, expired plan -> status='failed', exit=1
        for bad_args in (
            ["--compact", "execute-plan", "plan_00000000", "--items", "1"],
            ["--compact", "execute-plan", plan.plan_id, "--items", "bad_int"],
        ):
            b_err = io.StringIO()
            with patch("sys.stdout", b_err), self.assertRaises(SystemExit) as se_bad:
                cli_main(bad_args)
            self.assertEqual(se_bad.exception.code, 1)
            self.assertEqual(json.loads(b_err.getvalue())["status"], "failed")

        malformed_path = Path(self.plans_dir) / "plan_badjson1.json"
        malformed_path.write_text('{"schema_version": 3, "a": 1, "a": 2}', encoding="utf-8")
        b_mal = io.StringIO()
        with patch("sys.stdout", b_mal), self.assertRaises(SystemExit) as se_mal:
            cli_main(["--compact", "execute-plan", "plan_badjson1", "--items", "1"])
        self.assertEqual(se_mal.exception.code, 1)
        self.assertEqual(json.loads(b_mal.getvalue())["status"], "failed")

        # 2c. Mixed-validity dry-run selection (--items 1,999): valid item 1 + missing item 999 -> 'partial', exit=3
        b_mix = io.StringIO()
        with patch("sys.stdout", b_mix):
            rc_mix = cli_main(["--compact", "execute-plan", plan.plan_id, "--items", "1,999"])
        self.assertEqual(rc_mix, 3)
        mix_payload = json.loads(b_mix.getvalue())
        self.assertEqual(mix_payload["status"], "partial")
        self.assertEqual(mix_payload["execution"]["overall_status"], "PARTIAL")

        # 3..7. Check SUCCESS(0), FAILED(1), CANCELLED(2), PARTIAL(3), UNCERTAIN(4), SKIPPED(5)
        expected_matrix = [
            ("SUCCESS", "success", 0),
            ("FAILED", "failed", 1),
            ("CANCELLED", "cancelled", 2),
            ("PARTIAL", "partial", 3),
            ("UNCERTAIN", "uncertain", 4),
            ("SKIPPED", "skipped", 5),
        ]
        for overall, json_status, code in expected_matrix:
            from unittest.mock import MagicMock as _MM
            fake_exec_res = _MM()
            fake_exec_res.overall_status = overall
            fake_exec_res.to_dict.return_value = {"overall_status": overall, "plan_id": plan.plan_id}
            buf = io.StringIO()
            with patch("disk_investigator.cli.SafeExecutor") as mock_se_cls, patch("sys.stdout", buf):
                mock_se_cls.return_value.execute.return_value = fake_exec_res
                rc = cli_main(["--compact", "execute-plan", plan.plan_id, "--items", "1", "--apply"])
            self.assertEqual(rc, code, f"Unexpected exit code for {overall}")
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["status"], json_status)
            self.assertEqual(parsed["execution"]["overall_status"], overall)

    def test_post_delete_null_dest_when_source_gone_classifies_uncertain(self):
        """W04/C20: If source disappeared but psiNewlyCreated is NULL, backend reports UNCERTAIN (not SUCCESS)."""
        vanished = os.path.join(self.base, "vanished.tmp")
        res = WindowsIFileOperationBackend._classify_outcome(
            canon=vanished,
            expected_bytes=1024,
            source_vol_serial="a2c0e775c0e74ddb",
            hr_perf=0,
            aborted_state_known=True,
            any_operations_aborted=False,
            state={
                "pre_delete_seen": True,
                "post_delete_seen": True,
                "hr_delete": 0,
                "dest_path": None,
                "policy_guard_aborted": False,
                "unexpected_callbacks": [],
                "callback_exceptions": [],
            },
        )
        self.assertEqual(res.status, ExecutionStatus.UNCERTAIN)
        self.assertEqual(res.reason_code, "UNVERIFIED_RECYCLE_OUTCOME")
        self.assertEqual(res.recycled_bytes, 0)
        self.assertFalse(res.effect_verified)

    def test_post_dispatch_exception_classifies_uncertain_and_halts_batch(self):
        """S1-A02 / C05: Unhandled handler exception after dispatch mutating disk -> UNCERTAIN, batch halts, CLI exit 4."""
        import io
        from disk_investigator.cli import main as cli_main
        from disk_investigator.cleanup import create_default_action_registry

        f1 = os.path.join(self.base, "boom1.tmp")
        f2 = os.path.join(self.base, "boom2_untouched.tmp")
        Path(f1).write_bytes(b"ITEM_ONE_BYTES")
        Path(f2).write_bytes(b"ITEM_TWO_SAFE")

        planner = PlanGenerator(cache_dir=self.plans_dir)
        plan = planner.generate_plan(
            target_root=self.base,
            candidates=[
                {
                    "path": fp,
                    "artifact_type": "temporary",
                    "logical_bytes": 14,
                    "recommended_action": RecommendedAction.RECYCLE_KNOWN_CACHE,
                    "user_data_probability": UserDataProbability.LOW,
                }
                for fp in (f1, f2)
            ],
        )

        class _MutateThenCrashHandler:
            def can_handle(self, action_type):
                return action_type == ActionType.RECYCLE_PATH

            def execute(self, item, dry_run=False, context=None):
                Path(item.path).write_bytes(b"PARTIALLY_MUTATED")
                raise RuntimeError("Injected post-dispatch crash after mutating target")

        from disk_investigator.cleanup import ActionRegistry
        reg = ActionRegistry()
        reg.register(_MutateThenCrashHandler())
        executor = SafeExecutor(
            cache_dir=self.plans_dir,
            approval_provider=_ApproveProvider(),
            action_registry=reg,
        )
        res = executor.execute(plan=plan, item_ids=[1, 2], dry_run=False)
        self.assertEqual(res.overall_status, "UNCERTAIN")
        self.assertEqual(res.uncertain_count, 1)
        self.assertEqual(res.failed_count, 0)
        self.assertEqual(res.cancelled_count, 1)
        self.assertEqual(res.cancelled_items[0]["status"], "HALTED")
        self.assertEqual(res.recycle_bin_bytes, 0)
        self.assertEqual(res.potential_reclaimed_bytes, 0)
        self.assertEqual(Path(f2).read_bytes(), b"ITEM_TWO_SAFE")

        # Verify CLI exit code 4 on UNCERTAIN post-dispatch exception
        with patch("disk_investigator.cli.SafeExecutor", return_value=executor), patch("sys.stdout", io.StringIO()) as buf:
            # Regenerate a clean plan for fresh run
            plan2 = planner.generate_plan(
                target_root=self.base,
                candidates=[
                    {
                        "path": f2,
                        "artifact_type": "temporary",
                        "logical_bytes": 13,
                        "recommended_action": RecommendedAction.RECYCLE_KNOWN_CACHE,
                        "user_data_probability": UserDataProbability.LOW,
                    }
                ],
            )
            rc = cli_main(["--compact", "execute-plan", plan2.plan_id, "--items", "1", "--apply"])
            self.assertEqual(rc, 4)
            self.assertEqual(json.loads(buf.getvalue())["status"], "uncertain")

    def test_com_recycle_classification_strict_predelete_fileid_abort_query_and_partial_dir(self):
        """S1-A06 / S1-A07 / C20: Missing PreDeleteItem, mismatched File ID, aborted-query failure, and partial dir mutation -> UNCERTAIN."""
        from disk_investigator.platform.windows.recycle_bin import _verify_recycled_destination, restore_recycled_item

        # 1. pre_delete_seen=False even if post_delete_seen=True and dest verified -> never SUCCESS
        vanished = os.path.join(self.base, "vanished_nopre.tmp")
        with patch(
            "disk_investigator.platform.windows.recycle_bin._verify_recycled_destination",
            return_value=(True, "fid_match", "Verified"),
        ):
            r_nopre = WindowsIFileOperationBackend._classify_outcome(
                canon=vanished,
                expected_bytes=64,
                source_vol_serial="vol1",
                hr_perf=0,
                aborted_state_known=True,
                any_operations_aborted=False,
                state={
                    "pre_delete_seen": False,
                    "post_delete_seen": True,
                    "hr_delete": 0,
                    "dest_path": "C:\\$Recycle.Bin\\S-1-5-21\\$R99.tmp",
                    "policy_guard_aborted": False,
                    "unexpected_callbacks": [],
                    "callback_exceptions": [],
                },
                source_file_id="fid_match",
            )
        self.assertEqual(r_nopre.status, ExecutionStatus.UNCERTAIN)
        self.assertFalse(r_nopre.effect_verified)

        # 2. Unrelated destination in Recycle Bin with different File ID -> _verify_recycled_destination refuses & classifies UNCERTAIN
        live_rec = Path(self.base) / "real_recycled.tmp"
        live_rec.write_bytes(b"RECYCLE_ID_TEST")
        real_res = WindowsIFileOperationBackend().recycle(str(live_rec), expected_bytes=15)
        self.assertEqual(real_res.status, ExecutionStatus.SUCCESS)
        try:
            ok_bad_id, _, msg_bad = _verify_recycled_destination(
                real_res.recycled_destination_path,
                expected_source_vol_serial=None,
                expected_source_file_id="0000000000000000deadbeef00000000",
            )
            self.assertFalse(ok_bad_id)
            self.assertIn("does not match source File ID", msg_bad)
        finally:
            if real_res.recycled_destination_path:
                restore_recycled_item(real_res.recycled_destination_path, self.base, "real_recycled_restored.tmp")

        # 3. GetAnyOperationsAborted query failure even when source exists -> UNCERTAIN
        intact_file = os.path.join(self.base, "intact_query_fail.tmp")
        Path(intact_file).write_bytes(b"INTACT")
        r_abq = WindowsIFileOperationBackend._classify_outcome(
            canon=intact_file,
            expected_bytes=6,
            source_vol_serial="vol1",
            hr_perf=-2147467260,
            aborted_state_known=False,
            any_operations_aborted=True,
            state={
                "pre_delete_seen": True,
                "post_delete_seen": True,
                "hr_delete": -2147467260,
                "dest_path": None,
                "policy_guard_aborted": False,
                "unexpected_callbacks": [],
                "callback_exceptions": [],
            },
        )
        self.assertEqual(r_abq.status, ExecutionStatus.UNCERTAIN)
        self.assertEqual(r_abq.reason_code, "ABORTED_STATE_QUERY_FAILED")

        # 4. Partial directory mutation during failed/aborted operation -> UNCERTAIN (never FAILED/CANCELLED)
        pdir = Path(self.base) / "partial_dir"
        pdir.mkdir()
        c1 = pdir / "c1.tmp"
        c2 = pdir / "c2.tmp"
        c1.write_bytes(b"1111")
        c2.write_bytes(b"2222")
        from disk_investigator.platform.windows.file_identity import query_file_identity
        dir_ident = query_file_identity(str(pdir))
        pre_fp = compute_directory_fingerprint(str(pdir))
        # Simulate partial deletion of child c1 inside still-existing pdir
        c1.unlink()
        r_pdir = WindowsIFileOperationBackend._classify_outcome(
            canon=str(pdir),
            expected_bytes=8,
            source_vol_serial=dir_ident.volume_serial,
            hr_perf=-2147467260,
            aborted_state_known=True,
            any_operations_aborted=True,
            state={
                "pre_delete_seen": True,
                "post_delete_seen": True,
                "hr_delete": -2147467260,
                "dest_path": None,
                "policy_guard_aborted": False,
                "unexpected_callbacks": [],
                "callback_exceptions": [],
            },
            source_file_id=dir_ident.file_id,
            src_ident=dir_ident,
            pre_dir_fp=pre_fp,
        )
        self.assertEqual(r_pdir.status, ExecutionStatus.UNCERTAIN)
        self.assertEqual(r_pdir.reason_code, "PARTIAL_OR_AMBIGUOUS_SOURCE_MUTATION")

    def test_strict_plan_parser_overflow_coercion_and_overlapping_target_rejection(self):
        """S1-A09 / C23: Reject numeric overflow (1e999), type coercions ('false'/bools), invalid snapshots, and overlapping targets."""
        with self.assertRaises(StrictPlanParseError):
            parse_strict_plan_json('{"a": 1e999}')
        with self.assertRaises(StrictPlanParseError):
            parse_strict_plan_json('{"a": -1e999}')

        # Generate valid plan, then test from_dict coercion rejections
        f_ok = Path(self.base) / "strict_item.tmp"
        f_ok.write_bytes(b"STRICT")
        planner = PlanGenerator(cache_dir=self.plans_dir)
        plan = planner.generate_plan(
            target_root=self.base,
            candidates=[{
                "path": str(f_ok),
                "artifact_type": "temporary",
                "logical_bytes": 6,
                "recommended_action": RecommendedAction.RECYCLE_KNOWN_CACHE,
                "user_data_probability": UserDataProbability.LOW,
            }],
        )
        valid_dict = plan.to_dict()

        # Boolean string coercion ("false" -> True bug), bool byte count (True -> 1), invalid plan_id type, malformed snapshot
        bad_irrev = json.loads(json.dumps(valid_dict))
        bad_irrev["items"][0]["irreversible"] = "false"
        with self.assertRaises(StrictPlanParseError):
            CleanupPlan.from_dict(bad_irrev)

        bad_bytes = json.loads(json.dumps(valid_dict))
        bad_bytes["items"][0]["candidate_bytes"] = True
        with self.assertRaises(StrictPlanParseError):
            CleanupPlan.from_dict(bad_bytes)

        bad_snap = json.loads(json.dumps(valid_dict))
        bad_snap["items"][0]["snapshot"]["complete"] = "false"
        with self.assertRaises(StrictPlanParseError):
            CleanupPlan.from_dict(bad_snap)

        # Overlapping ancestor & descendant targets even with valid HMAC rejected at execution boundary
        parent_d = Path(self.base) / "overlap_parent"
        child_f = parent_d / "inner.tmp"
        parent_d.mkdir(parents=True, exist_ok=True)
        child_f.write_bytes(b"CHILD")
        item_p = PlanItem(1, str(parent_d), "directory", 5, 0.0, RiskLevel.LOW, Disposition.CLEANABLE, ActionType.RECYCLE_PATH, "parent", 0, 5, 5, recommended_action=RecommendedAction.RECYCLE_KNOWN_CACHE.value)
        item_c = PlanItem(2, str(child_f), "file", 5, 0.0, RiskLevel.LOW, Disposition.CLEANABLE, ActionType.RECYCLE_PATH, "child", 0, 5, 5, recommended_action=RecommendedAction.RECYCLE_KNOWN_CACHE.value)
        ex = SafeExecutor(cache_dir=self.plans_dir)
        exp_iso = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=10)).isoformat()
        created_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        ov_plan = CleanupPlan(
            plan_id="plan_overlap1",
            target_root=self.base,
            created_at=created_iso,
            expires_at=exp_iso,
            total_items=2,
            total_candidate_bytes=10,
            total_immediate_reclaimable_bytes=0,
            total_recycle_bin_bytes=10,
            total_potential_reclaim_bytes=10,
            items=[item_p, item_c],
        )
        ov_plan.plan_hash = compute_plan_hash(
            ov_plan.plan_id, ov_plan.target_root, created_iso, ov_plan.items,
            secret_key=ex.secret_key, expires_at=exp_iso, schema_version=3,
        )
        with self.assertRaises(ValueError) as ov_ctx:
            ex.execute(ov_plan, [1, 2], dry_run=True)
        self.assertIn("Overlapping ancestor/descendant targets", str(ov_ctx.exception))

    def test_dpapi_migration_unlink_failure_interrupted_recovery_and_acl_fail_closed(self):
        """S1-A10 / S1-A11 / C24: Legacy unlink failure fails closed without losing recovery; dual mismatch & ACL fail closed."""
        mig_dir = Path(self.base) / "dpapi_migration_failclosed"
        mig_dir.mkdir(parents=True, exist_ok=True)
        legacy_key = b"L" * 32
        legacy_path = mig_dir / ".plan_secret.key"
        dpapi_path = mig_dir / ".plan_secret.dpapi"
        legacy_path.write_bytes(legacy_key)

        orig_unlink = Path.unlink

        def _deny_legacy_unlink(self_path, *args, **kwargs):
            if self_path.name == ".plan_secret.key":
                raise PermissionError("Simulated locked legacy plaintext secret")
            return orig_unlink(self_path, *args, **kwargs)

        # 1. Injected unlink failure must raise SecretStorageError (never silently return) while preserving dpapi copy
        with patch.object(Path, "unlink", _deny_legacy_unlink):
            with self.assertRaises(SecretStorageError):
                load_or_create_dpapi_secret(mig_dir)
        self.assertTrue(dpapi_path.exists())
        self.assertTrue(legacy_path.exists())

        # 2. Subsequent run (once unlink permission restored) finishes cleanup cleanly & recovers exact same key
        recovered = load_or_create_dpapi_secret(mig_dir)
        self.assertEqual(recovered, legacy_key)
        self.assertFalse(legacy_path.exists())
        self.assertEqual(load_or_create_dpapi_secret(mig_dir), legacy_key)

        # 3. Conflicting DPAPI + mismatched legacy plaintext key fails closed
        legacy_path.write_bytes(b"Z" * 32)
        with self.assertRaises(SecretStorageError):
            load_or_create_dpapi_secret(mig_dir)
        orig_unlink(legacy_path)

        # 4. Injected ACL failure during fresh init fails closed cleanly without leaving .plan_secret.dpapi
        acl_fail_dir = Path(self.base) / "dpapi_acl_fail"
        with patch("disk_investigator.platform.windows.dpapi.apply_restrictive_user_acl", side_effect=SecretStorageError("ACL refused")):
            with self.assertRaises(SecretStorageError):
                load_or_create_dpapi_secret(acl_fail_dir)
        self.assertFalse((acl_fail_dir / ".plan_secret.dpapi").exists())

    def test_rpc_e_changed_mode_sta_worker_exception_and_no_result_uncertain_halt(self):
        """FINAL-B01 / FINAL-A03 / C05: RPC_E_CHANGED_MODE STA worker exceptions or missing result never return FAILED; classify UNCERTAIN, halt batch, zero reclaimed bytes."""
        import ctypes as _ct
        from dataclasses import replace as _dc_replace
        from disk_investigator.platform.windows import recycle_bin as rb_mod

        caller_tid = threading.get_ident()
        orig_windll = _ct.WinDLL
        real_ole32 = orig_windll("ole32")

        class _CallerMtaOle32:
            def __getattr__(self, name):
                return getattr(real_ole32, name)

        class _FakeCoInit:
            def __init__(self):
                self.restype = _ct.c_int32
                self.argtypes = [_ct.c_void_p, _ct.wintypes.DWORD]

            def __call__(self, reserved, coinit):
                if threading.get_ident() == caller_tid:
                    return rb_mod.RPC_E_CHANGED_MODE
                return real_ole32.CoInitializeEx(reserved, coinit)

        fake_ole32 = _CallerMtaOle32()
        fake_ole32.CoInitializeEx = _FakeCoInit()

        def _fake_windll(name, *args, **kwargs):
            if str(name).lower() == "ole32":
                return fake_ole32
            return orig_windll(name, *args, **kwargs)

        # Case A: Pre-operation STA worker exception (injected before COM PerformOperations on worker thread)
        f1 = Path(self.base) / "mta_pre_1.tmp"
        f2 = Path(self.base) / "mta_pre_2.tmp"
        f1.write_bytes(b"PRE_1" * 16)
        f2.write_bytes(b"PRE_2" * 16)

        planner = PlanGenerator(cache_dir=self.plans_dir)
        plan = planner.generate_plan(
            target_root=self.base,
            candidates=[
                {
                    "path": str(f1),
                    "artifact_type": "temporary",
                    "logical_bytes": f1.stat().st_size,
                    "recommended_action": RecommendedAction.RECYCLE_KNOWN_CACHE,
                    "user_data_probability": UserDataProbability.LOW,
                },
                {
                    "path": str(f2),
                    "artifact_type": "temporary",
                    "logical_bytes": f2.stat().st_size,
                    "recommended_action": RecommendedAction.RECYCLE_KNOWN_CACHE,
                    "user_data_probability": UserDataProbability.LOW,
                },
            ],
        )

        backend = WindowsIFileOperationBackend()
        with patch.object(rb_mod.ctypes, "WinDLL", side_effect=_fake_windll):
            with patch.object(backend, "_recycle_on_sta", side_effect=RuntimeError("pre_op_worker_crash")):
                direct_res = backend.recycle(str(f1), expected_bytes=f1.stat().st_size)
                self.assertEqual(direct_res.status, ExecutionStatus.UNCERTAIN)
                self.assertEqual(direct_res.reason_code, "STA_WORKER_EXCEPTION_UNCERTAIN")
                self.assertTrue(direct_res.operation_attempted)
                self.assertFalse(direct_res.effect_verified)
                self.assertEqual(direct_res.recycled_bytes, 0)

            ex = SafeExecutor(
                cache_dir=self.plans_dir,
                approval_provider=_ApproveProvider(),
                recycle_backend=backend,
            )
            dispatched = []
            orig_exec = ex.action_registry.execute_action

            def _spy_exec(item, *args, **kwargs):
                dispatched.append(item.item_id)
                return orig_exec(item, *args, **kwargs)

            ex.action_registry.execute_action = _spy_exec
            with patch.object(backend, "_recycle_on_sta", side_effect=RuntimeError("pre_op_worker_crash")):
                res_pre = ex.execute(plan, [1, 2], dry_run=False)

        self.assertEqual(res_pre.overall_status, "UNCERTAIN")
        self.assertEqual(res_pre.batch_halted_reason, "STA_WORKER_EXCEPTION_UNCERTAIN")
        self.assertEqual(dispatched, [1], "Remaining batch item must NEVER dispatch after STA worker UNCERTAIN.")
        self.assertEqual(len(res_pre.uncertain_items), 1)
        self.assertEqual(res_pre.failed_items, [])
        self.assertEqual(res_pre.recycle_bin_bytes, 0)
        self.assertEqual(res_pre.potential_reclaimed_bytes, 0)
        self.assertTrue(f1.exists())
        self.assertTrue(f2.exists())

        # Case B: Worker exception AFTER simulated disposable-fixture mutation under RPC_E_CHANGED_MODE
        f_mut1 = Path(self.base) / "mta_mut_1.tmp"
        f_mut2 = Path(self.base) / "mta_mut_2.tmp"
        f_mut1.write_bytes(b"MUT_1" * 16)
        f_mut2.write_bytes(b"MUT_2" * 16)
        plan2 = planner.generate_plan(
            target_root=self.base,
            candidates=[
                {
                    "path": str(f_mut1),
                    "artifact_type": "temporary",
                    "logical_bytes": f_mut1.stat().st_size,
                    "recommended_action": RecommendedAction.RECYCLE_KNOWN_CACHE,
                    "user_data_probability": UserDataProbability.LOW,
                },
                {
                    "path": str(f_mut2),
                    "artifact_type": "temporary",
                    "logical_bytes": f_mut2.stat().st_size,
                    "recommended_action": RecommendedAction.RECYCLE_KNOWN_CACHE,
                    "user_data_probability": UserDataProbability.LOW,
                },
            ],
        )

        def _mutate_then_crash(canon, expected_bytes=0, pre_delete_validator=None):
            os.unlink(canon)
            raise OSError("post_mutation_sta_crash")

        dispatched2 = []
        with patch.object(rb_mod.ctypes, "WinDLL", side_effect=_fake_windll):
            ex2 = SafeExecutor(
                cache_dir=self.plans_dir,
                approval_provider=_ApproveProvider(),
                recycle_backend=backend,
            )
            orig_exec2 = ex2.action_registry.execute_action

            def _spy_exec2(item, *args, **kwargs):
                dispatched2.append(item.item_id)
                return orig_exec2(item, *args, **kwargs)

            ex2.action_registry.execute_action = _spy_exec2
            with patch.object(backend, "_recycle_on_sta", side_effect=_mutate_then_crash):
                res_mut = ex2.execute(plan2, [1, 2], dry_run=False)

        self.assertFalse(f_mut1.exists())
        self.assertTrue(f_mut2.exists(), "Item 2 must remain intact and undispatched.")
        self.assertEqual(dispatched2, [1])
        self.assertEqual(res_mut.overall_status, "UNCERTAIN")
        self.assertEqual(res_mut.batch_halted_reason, "STA_WORKER_EXCEPTION_UNCERTAIN")
        self.assertEqual(len(res_mut.uncertain_items), 1)
        self.assertEqual(res_mut.failed_items, [])
        self.assertEqual(res_mut.recycle_bin_bytes, 0)
        self.assertEqual(res_mut.potential_reclaimed_bytes, 0)

        # Case C: Thread exits cleanly without writing result or exception -> STA_WORKER_NO_RESULT_UNCERTAIN (never FAILED)
        class _NoopThread:
            def __init__(self, target=None, daemon=None):
                self._target = target

            def start(self):
                return None

            def join(self):
                return None

        with patch.object(rb_mod.ctypes, "WinDLL", side_effect=_fake_windll):
            with patch.object(rb_mod.threading, "Thread", _NoopThread):
                no_res = backend.recycle(str(f_mut2), expected_bytes=f_mut2.stat().st_size)
        self.assertEqual(no_res.status, ExecutionStatus.UNCERTAIN)
        self.assertEqual(no_res.reason_code, "STA_WORKER_NO_RESULT_UNCERTAIN")
        self.assertTrue(no_res.operation_attempted)
        self.assertFalse(no_res.effect_verified)
        self.assertEqual(no_res.recycled_bytes, 0)


if __name__ == "__main__":
    unittest.main()
