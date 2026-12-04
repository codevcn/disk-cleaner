"""
Unit tests for CleanupPlan generation and SafeExecutor pre-flight checks.
"""

import os
import tempfile
import unittest
from unittest.mock import patch
from disk_investigator.cleanup import PlanGenerator, SafeExecutor, ActionType
from disk_investigator.classifiers import RiskLevel, Disposition
from disk_investigator.models import RecommendedAction, UserDataProbability
from disk_investigator.path_policy import canonicalize_path


class TestCleanup(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base = self.temp_dir.name
        self.plans_dir = os.path.join(self.base, "plans")
        os.environ["DISK_INVESTIGATOR_CACHE_DIR"] = self.base

        self.cache_item = os.path.join(self.base, "temp_cache")
        os.makedirs(self.cache_item)
        with open(os.path.join(self.cache_item, "cached.bin"), "wb") as f:
            f.write(b"1" * 1024)

    def tearDown(self):
        if "DISK_INVESTIGATOR_CACHE_DIR" in os.environ:
            del os.environ["DISK_INVESTIGATOR_CACHE_DIR"]
        self.temp_dir.cleanup()

    def test_plan_generation_typed_action_binding(self):
        planner = PlanGenerator(cache_dir=os.path.join(self.base, "plans"))
        candidates = [
            {
                "path": self.cache_item,
                "artifact_type": "package_cache",
                "owner_app": "npm",
                "logical_bytes": 1024,
                "recommended_action": RecommendedAction.TYPED_CLEANUP,
                "user_data_probability": UserDataProbability.LOW,
            },
            {
                "path": self.cache_item,
                "artifact_type": "package_cache",
                "owner_app": "pip",
                "logical_bytes": 1024,
                "recommended_action": RecommendedAction.TYPED_CLEANUP,
                "user_data_probability": UserDataProbability.LOW,
            },
            {
                "path": self.cache_item,
                "artifact_type": "docker_builder",
                "owner_app": "docker",
                "logical_bytes": 1024,
                "recommended_action": RecommendedAction.TYPED_CLEANUP,
                "user_data_probability": UserDataProbability.LOW,
            },
        ]
        # ACR-01 §4: docker/npm/pip global CLI caches are excluded from automated CleanupPlan
        plan = planner.generate_plan(target_root=self.base, candidates=candidates)
        self.assertEqual(plan.total_items, 0)
        self.assertEqual(plan.items, [])

        # Standard cache targets still produce RECYCLE_PATH plan items
        temp_plan = planner.generate_plan(
            target_root=self.base,
            candidates=[{
                "path": self.cache_item,
                "artifact_type": "pycache",
                "logical_bytes": 1024,
                "recommended_action": RecommendedAction.RECYCLE_KNOWN_CACHE,
                "user_data_probability": UserDataProbability.LOW,
            }],
        )
        self.assertEqual(temp_plan.total_items, 1)
        self.assertEqual(temp_plan.items[0].action_type, ActionType.RECYCLE_PATH)
        self.assertEqual(temp_plan.items[0].immediate_reclaimable_bytes, 0)
        self.assertEqual(temp_plan.items[0].recycle_bin_bytes, 1024)
        self.assertEqual(temp_plan.items[0].risk, RiskLevel.LOW)

    def test_safe_executor_preflight_and_dryrun(self):
        from disk_investigator.cleanup import CleanupPlan, PlanItem, compute_plan_hash
        import datetime

        planner = PlanGenerator(cache_dir=os.path.join(self.base, "plans"))
        candidates = [
            {
                "path": self.cache_item,
                "artifact_type": "temporary",
                "logical_bytes": 1024,
                "recommended_action": RecommendedAction.RECYCLE_KNOWN_CACHE,
                "user_data_probability": UserDataProbability.LOW,
            }
        ]

        # Test dry-run with RECYCLE_PATH: confirms projected recycle bin bytes while actual immediate is 0
        plan_recycle = planner.generate_plan(target_root=self.base, candidates=candidates)
        executor = SafeExecutor()
        res_recycle = executor.execute(plan=plan_recycle, item_ids=[1], dry_run=True)
        self.assertTrue(res_recycle.dry_run)
        self.assertEqual(res_recycle.overall_status, "DRY_RUN")
        self.assertEqual(res_recycle.succeeded_count, 1)
        self.assertEqual(res_recycle.projected_recycle_bin_bytes, 1024)
        self.assertEqual(res_recycle.projected_immediate_reclaimable_bytes, 0)
        self.assertEqual(res_recycle.immediate_reclaimed_bytes, 0)

        # Crafted/stale DOCKER_BUILDER_PRUNE plan fails closed even in dry-run (ACR-01 §3.2 & §4.1)
        exp = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=10)).isoformat()
        docker_item = PlanItem(
            item_id=1,
            path=self.cache_item,
            expected_kind="directory",
            candidate_bytes=1024,
            expected_mtime=0.0,
            risk=RiskLevel.LOW,
            disposition=Disposition.CLEANABLE,
            action_type=ActionType.DOCKER_BUILDER_PRUNE,
            description="Crafted docker prune",
            immediate_reclaimable_bytes=1024,
            recycle_bin_bytes=0,
            potential_reclaim_bytes=1024,
            recommended_action=RecommendedAction.TYPED_CLEANUP.value,
            irreversible=True,
        )
        crafted_plan = CleanupPlan(
            plan_id="plan_crafted1",
            target_root=self.base,
            created_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            expires_at=exp,
            total_items=1,
            total_candidate_bytes=1024,
            total_immediate_reclaimable_bytes=1024,
            total_recycle_bin_bytes=0,
            total_potential_reclaim_bytes=1024,
            items=[docker_item],
        )
        crafted_plan.plan_hash = compute_plan_hash(
            crafted_plan.plan_id, crafted_plan.target_root, crafted_plan.created_at,
            crafted_plan.items, secret_key=executor.secret_key, expires_at=exp,
        )
        res_docker_dry = executor.execute(plan=crafted_plan, item_ids=[1], dry_run=True)
        self.assertEqual(res_docker_dry.overall_status, "FAILED")
        self.assertEqual(res_docker_dry.failed_count, 1)
        self.assertIn("DOCKER_PRUNE_SCOPE_UNVERIFIED", res_docker_dry.failed_items[0]["error"])

        # Ensure empty items raises ValueError (defense-in-depth against bulk deletion)
        with self.assertRaises(ValueError):
            executor.execute(plan=plan_recycle, item_ids=[], dry_run=True)

    def test_plan_id_traversal_refusal(self):
        planner = PlanGenerator(cache_dir=os.path.join(self.base, "plans"))
        # Must refuse path traversal patterns
        with self.assertRaises(ValueError):
            planner.load_plan("../../etc/passwd")
        with self.assertRaises(ValueError):
            planner.load_plan("..\\..\\secret")
        with self.assertRaises(ValueError):
            planner.load_plan("plan_invalid#name")


if __name__ == "__main__":
    unittest.main()
