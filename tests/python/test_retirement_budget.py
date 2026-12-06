"""Pure transaction persistence controls: no provider, Cargo, lsof or unlink."""
import contextlib
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import build_cache_retirement as cache


class FixtureProviderHold(RuntimeError):
    def __init__(self, code="PRESERVATION_BUSY", **details):
        super().__init__("synthetic provider hold; wording is not a reason source")
        self.code = code
        self.details = {"schema": "disk-guard-preservation/v1", "status": "HOLD", "reason": code, **details}


class PersistenceBudgetTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="retirement-budget-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name).resolve()
        self.root = self.repo / "target"
        self.root.mkdir()
        self.policy = self.repo / "policy.json"
        self.plan = self.repo / "plan.json"
        self.journal = self.repo / "journal.jsonl"
        self.receipt = self.repo / "receipt.json"
        self.row = dict(device=1, inode=2, bytes=10, mtime_ns=3, mode=33188,
                        nlink=1, allocated=4096, type="regular")
        self.files = {"debug/payload": self.row}
        self.selected = {n: dict(r, kind="payload", sha256="a" * 64) for n, r in self.files.items()}
        self.held = types.SimpleNamespace(before_effect=mock.Mock(), targets=[{"fd": -1}])
        self.observers = {}
        patches = {
            "bindings": lambda *a: self.root,
            "workspace_targets": lambda *a: [],
            "inventory": lambda *a: (self.files, {}),
            "cargo_locks": lambda *a: contextlib.nullcontext(),
            "exclusion": lambda *a: contextlib.nullcontext(self.held),
            "git_state": lambda *a: {"synthetic": "source"},
            "select_payload": lambda *a: (self.selected, {}, {}),
            "open_users": lambda *a: {"status": "QUALIFIED_NO_CONSUMERS"},
            "contents": lambda root, files: {n: "a" * 64 for n in files},
            "external_products": lambda *a: {},
            "provider": lambda: (None, "fixture-provider"),
            "metadata": lambda *a: dict(self.row),
            "measure": lambda *a: dict(target_allocated_bytes=4096, filesystem_free_bytes=8192),
        }
        for name, implementation in patches.items():
            patcher = mock.patch.object(cache, name, side_effect=implementation)
            self.observers[name] = patcher.start()
            self.addCleanup(patcher.stop)
        original_sha = cache.sha
        patcher = mock.patch.object(cache, "sha", side_effect=lambda p: original_sha(p) if Path(p) == self.plan else "a" * 64)
        patcher.start(); self.addCleanup(patcher.stop)

    def prepare(self, limit=1024 * 1024):
        return cache.prepare(self.repo, self.policy, self.plan, "synthetic authorization",
                             transaction_limit_bytes=limit)

    def apply(self, unlink=None):
        self.observers["inventory"].side_effect = [(self.files, {}), ({}, {})]
        unlink = unlink or mock.Mock()
        result = cache.apply(self.plan, hashlib.sha256(self.plan.read_bytes()).hexdigest(),
                             self.journal, self.receipt, unlink=unlink)
        return result, unlink

    def assert_bounded(self, limit):
        self.assertLessEqual(sum(p.stat().st_size for p in (self.plan, self.journal, self.receipt)), limit)
        self.assertEqual(json.loads(self.receipt.read_bytes())["status"], self.result["status"])

    def test_default_plan_remains_v2(self):
        self.prepare(None)
        value = json.loads(self.plan.read_bytes())
        self.assertEqual(value["schema"], "maildesk-build-cache-retirement/v2")
        self.assertNotIn("transaction_limit_bytes", value)

    def test_compact_v3_preserves_the_complete_v2_graph(self):
        products = {"generated/\0\"\\\n\U0010ffff": "fixture\n\U0010ffff"}
        self.observers["external_products"].side_effect = None
        self.observers["external_products"].return_value = products
        self.prepare(None)
        old = json.loads(self.plan.read_bytes())
        self.plan = self.repo / "plan-v3.json"
        self.prepare()
        raw = self.plan.read_bytes()
        value = json.loads(raw)
        self.assertEqual(raw, cache.encoded(value, cache.PLAN_LIMIT_BYTES, compact=True))
        self.assertLess(len(raw), len(cache.encoded(value, cache.PLAN_LIMIT_BYTES)))
        value.pop("transaction_limit_bytes")
        value["schema"] = old["schema"]
        self.assertEqual(value, old)
        self.assertEqual(value["external_products"], products)

    def test_compact_graph_fits_without_raising_reader_or_transaction_limits(self):
        self.observers["git_state"].side_effect = lambda *a: {"fixture": [{"n": str(i), "h": "abc"} for i in range(300)]}
        # Scale only this fixture's reader bound to distinguish pretty vs compact.
        with mock.patch.object(cache, "PLAN_LIMIT_BYTES", 17000):
            self.prepare()
            value = json.loads(self.plan.read_bytes())
            self.assertLessEqual(self.plan.stat().st_size, 17000)
            with self.assertRaisesRegex(RuntimeError, "byte limit"):
                cache.encoded(value, 17000)
            self.result, _ = self.apply()
            self.assertEqual(self.result["status"], "COMPLETE")
            self.assert_bounded(1024 * 1024)

    def test_actual_provider_holds_have_finite_reason_without_details(self):
        api = types.SimpleNamespace(Hold=FixtureProviderHold)
        for code in ("PRESERVATION_BUSY", "PRESERVATION_LEASED", "PRESERVATION_UNKNOWN"):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as directory:
                base = Path(directory)
                self.plan, self.journal, self.receipt = [base / n for n in ("plan", "journal", "receipt")]
                self.observers["inventory"].side_effect = lambda *a: (self.files, {})
                self.prepare()
                error = FixtureProviderHold(code, unbounded="x" * 1000000)
                with mock.patch.object(cache, "_PROVIDER", (api, "fixture-provider", None)), mock.patch.object(cache, "exclusion", side_effect=error):
                    self.result, unlink = self.apply()
                unlink.assert_not_called()
                self.assertEqual(self.result["provider_reason"], code)
                self.assertEqual(self.result["status"], "HELD_NO_EFFECT")
                self.assertFalse(self.result["effect_dispatched"])
                self.assertEqual(self.result["removed"], [])
                self.assertIsNone(self.result["provider_details"])
                self.assertEqual([json.loads(line)["event"] for line in self.journal.read_bytes().splitlines()], ["STARTED", "STOPPED"])
                self.assert_bounded(1024 * 1024)

    def test_reason_requires_verified_hold_type_and_matching_structured_fields(self):
        api = types.SimpleNamespace(Hold=FixtureProviderHold)
        fake = RuntimeError("PRESERVATION_BUSY")
        fake.code = "PRESERVATION_BUSY"
        fake.details = FixtureProviderHold().details
        cases = [fake, FixtureProviderHold(reason="PRESERVATION_LEASED"),
                 FixtureProviderHold(schema="other/v1"), FixtureProviderHold(status="AVAILABLE"),
                 FixtureProviderHold("PRESERVATION_" + "X" * 49), FixtureProviderHold("PRESERVATION_busy")]
        with mock.patch.object(cache, "_PROVIDER", (api, "fixture-provider", None)):
            for error in cases:
                with self.subTest(error=error):
                    self.assertIsNone(cache.provider_reason(error))
        with mock.patch.object(cache, "_PROVIDER", None):
            self.assertIsNone(cache.provider_reason(FixtureProviderHold()))

    def test_default_v2_does_not_add_provider_reason_or_drop_provider_details(self):
        self.prepare(None)
        error = FixtureProviderHold()
        with mock.patch.object(cache, "exclusion", side_effect=error):
            self.result, unlink = self.apply()
        unlink.assert_not_called()
        self.assertNotIn("provider_reason", self.result)
        self.assertEqual(self.result["provider_details"], error.details)

    def test_provider_reason_never_promotes_uncertain_effect_to_no_effect(self):
        self.prepare()
        api = types.SimpleNamespace(Hold=FixtureProviderHold)
        with mock.patch.object(cache, "_PROVIDER", (api, "fixture-provider", None)):
            self.result, _ = self.apply(mock.Mock(side_effect=FixtureProviderHold()))
        self.assertEqual(self.result["provider_reason"], "PRESERVATION_BUSY")
        self.assertEqual(self.result["status"], "EFFECT_UNCERTAIN_REQUIRES_RECONCILIATION")
        self.assertTrue(self.result["effect_dispatched"])
        self.assert_bounded(1024 * 1024)

    def test_provider_reason_never_promotes_partial_effect_to_no_effect(self):
        self.files["debug/second"] = dict(self.row, inode=7)
        self.selected["debug/second"] = dict(self.files["debug/second"], kind="payload", sha256="a" * 64)
        self.observers["metadata"].side_effect = [dict(self.row), dict(self.files["debug/second"])]
        self.prepare()
        api = types.SimpleNamespace(Hold=FixtureProviderHold)
        with mock.patch.object(cache, "_PROVIDER", (api, "fixture-provider", None)):
            self.result, _ = self.apply(mock.Mock(side_effect=[None, FixtureProviderHold()]))
        self.assertEqual(self.result["provider_reason"], "PRESERVATION_BUSY")
        self.assertEqual(self.result["status"], "PARTIAL_REQUIRES_RECONCILIATION")
        self.assertTrue(self.result["effect_dispatched"])
        self.assertEqual(self.result["removed"], ["debug/payload"])
        self.assert_bounded(1024 * 1024)

    def test_invalid_limits_create_nothing(self):
        for value in (True, 0, -1, 1.5, "1024", 2 ** 63):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.prepare(value)
            self.assertFalse(self.plan.exists())

    def test_smaller_finite_budget_accepts_normal_complete_snapshot(self):
        self.prepare(512 * 1024)
        self.result, _ = self.apply()
        self.assertEqual(self.result["status"], "COMPLETE")
        self.assert_bounded(512 * 1024)

    def test_reader_cap_is_a_prewrite_cap_even_with_larger_transaction_limit(self):
        self.observers["external_products"].return_value = {"generated/fixture": "x" * cache.PLAN_LIMIT_BYTES}
        self.observers["external_products"].side_effect = None
        with self.assertRaisesRegex(RuntimeError, "byte limit"):
            self.prepare(64 * 1024 * 1024)
        self.assertFalse(self.plan.exists())

    def test_oversize_external_products_refuse_before_write(self):
        self.observers["external_products"].return_value = {"build/" + "x" * 4000: "h" * 300000}
        self.observers["external_products"].side_effect = None
        with self.assertRaisesRegex(RuntimeError, "byte limit"):
            self.prepare(512 * 1024)
        self.assertFalse(self.plan.exists())
        self.held.before_effect.assert_called_once()

    def test_actual_exclusion_snapshot_growth_is_charged(self):
        self.assertEqual(len(self.files), 1)  # Hypothetical earlier caller observation.
        @contextlib.contextmanager
        def growth(*args):
            self.files.update({"debug/" + str(i) + "x" * 300: dict(self.row, inode=i + 10) for i in range(1000)})
            yield self.held
        self.observers["exclusion"].side_effect = growth
        with self.assertRaisesRegex(RuntimeError, "byte limit"):
            self.prepare(512 * 1024)
        self.assertFalse(self.plan.exists())
        self.observers["exclusion"].assert_called_once()

    def test_all_snapshot_consumers_are_included_in_prewrite_budget(self):
        for field, value in (("git_state", {"tracked": "\0" * 50000}),
                             ("workspace_targets", [{"source": "x" * 300000}]),
                             ("external_products", {"generated/fixture": "x" * 300000})):
            with self.subTest(field=field), mock.patch.object(cache, field, return_value=value):
                with self.assertRaisesRegex(RuntimeError, "byte limit"):
                    self.prepare(512 * 1024)
                self.assertFalse(self.plan.exists())
        with self.assertRaisesRegex(RuntimeError, "byte limit"):
            cache.prepare(self.repo, self.policy, self.plan, "synthetic authorization",
                          ["keep/" + "\0" * 50000], transaction_limit_bytes=512 * 1024)
        self.assertFalse(self.plan.exists())

    def test_escaping_counts_encoded_bytes(self):
        value = {"\0\"\\\n": "\0" * 1000}
        raw = json.dumps(value, indent=2).encode("ascii")
        self.assertEqual(cache.encoded(value, len(raw)), raw)
        with self.assertRaisesRegex(RuntimeError, "byte limit"):
            cache.encoded(value, len(raw) - 1)

    def test_whole_transaction_near_limit(self):
        self.prepare()
        plan = json.loads(self.plan.read_bytes())
        # Find the exact integer fixed point, including the limit's own digits.
        limit = 150000
        for _ in range(10):
            plan["transaction_limit_bytes"] = limit
            reserves = sum(cache.transaction_reserves(plan))
            new = len(cache.encoded(plan, cache.PLAN_LIMIT_BYTES, compact=True)) + reserves
            if new == limit:
                break
            limit = new
        self.plan.write_bytes(cache.encoded(plan, cache.PLAN_LIMIT_BYTES, compact=True))
        self.result, unlink = self.apply()
        self.assertEqual(self.result["status"], "COMPLETE")
        unlink.assert_called_once_with(-1, "debug/payload", {})
        self.assert_bounded(limit)

    def test_insufficient_bound_refuses_before_journal_or_effect(self):
        self.prepare()
        plan = json.loads(self.plan.read_bytes())
        plan["transaction_limit_bytes"] = len(self.plan.read_bytes()) + 10
        self.plan.write_text(json.dumps(plan, indent=2))
        unlink = mock.Mock()
        with self.assertRaisesRegex(RuntimeError, "before journal"):
            self.apply(unlink)
        unlink.assert_not_called()
        self.assertFalse(self.journal.exists())
        self.assertFalse(self.receipt.exists())

    def test_unacknowledged_effect_gets_uncertain_bounded_receipt(self):
        self.prepare()
        error = RuntimeError("\U0010ffff" * 100000)
        error.details = {"unbounded": "x" * 1000000}
        error.__cause__ = error
        self.result, unlink = self.apply(mock.Mock(side_effect=error))
        self.assertEqual(self.result["status"], "EFFECT_UNCERTAIN_REQUIRES_RECONCILIATION")
        self.assertTrue(self.result["error_truncated"])
        self.assertTrue(self.result["cause_chain_truncated"])
        self.assertIsNone(self.result["provider_details"])
        self.assertEqual(len(self.result["cause_chain"]), 8)
        self.assertTrue(all(cause["error_truncated"] for cause in self.result["cause_chain"]))
        self.assert_bounded(1024 * 1024)

    def test_partial_effect_preserves_acknowledged_paths(self):
        second = "debug/second"
        self.files[second] = dict(self.row, inode=7)
        self.selected[second] = dict(self.files[second], kind="payload", sha256="a" * 64)
        self.observers["metadata"].side_effect = [dict(self.row), dict(self.files[second])]
        self.prepare()
        self.result, unlink = self.apply(mock.Mock(side_effect=[None, RuntimeError("second uncertain")]))
        self.assertEqual(self.result["status"], "PARTIAL_REQUIRES_RECONCILIATION")
        self.assertEqual(self.result["removed"], ["debug/payload"])
        self.assertEqual(unlink.call_count, 2)
        self.assert_bounded(1024 * 1024)

    def test_after_measurement_failure_does_not_erase_terminal_receipt(self):
        self.prepare()
        self.observers["measure"].side_effect = [dict(target_allocated_bytes=1, filesystem_free_bytes=2), OSError("unavailable")]
        self.result, _ = self.apply()
        self.assertEqual(self.result["status"], "COMPLETE")
        self.assertIsNone(self.result["after"])
        self.assertEqual(self.result["measurement_error"], "unavailable")
        self.assert_bounded(1024 * 1024)

    def test_allocation_growth_is_reserved_without_changing_identity(self):
        self.prepare()
        self.observers["metadata"].side_effect = lambda *a: dict(self.row, allocated=2 ** 128 - 1)
        self.result, _ = self.apply()
        self.assertEqual(self.result["status"], "COMPLETE")
        self.assertEqual(self.result["removed_allocated_bytes"], 2 ** 128 - 1)
        self.assert_bounded(1024 * 1024)

    def test_out_of_range_allocation_holds_before_intent(self):
        self.prepare()
        self.observers["metadata"].side_effect = lambda *a: dict(self.row, allocated=2 ** 128)
        self.result, unlink = self.apply()
        unlink.assert_not_called()
        self.assertEqual(self.result["status"], "HELD_NO_EFFECT")
        self.assertNotIn(b"UNLINK_INTENT", self.journal.read_bytes())
        self.assert_bounded(1024 * 1024)

    def test_existing_journal_never_replays(self):
        self.prepare()
        self.journal.write_text("incomplete")
        unlink = mock.Mock()
        with self.assertRaisesRegex(RuntimeError, "never replay"):
            self.apply(unlink)
        unlink.assert_not_called()
        self.assertEqual(self.journal.read_text(), "incomplete")

    def test_failed_intent_fsync_prevents_unlink(self):
        self.prepare()
        with mock.patch.object(cache.os, "fsync", side_effect=[None, OSError("intent sync"), None, None]):
            self.result, unlink = self.apply()
        unlink.assert_not_called()
        self.assertEqual(self.result["status"], "HELD_NO_EFFECT")
        self.assert_bounded(1024 * 1024)

    def test_failed_completion_fsync_preserves_partial_status(self):
        self.prepare()
        with mock.patch.object(cache.os, "fsync", side_effect=[None, None, OSError("completion sync"), None, None]):
            self.result, unlink = self.apply()
        unlink.assert_called_once()
        self.assertEqual(self.result["status"], "PARTIAL_REQUIRES_RECONCILIATION")
        self.assertEqual(self.result["removed"], ["debug/payload"])
        self.assert_bounded(1024 * 1024)

    def test_failed_receipt_write_leaves_spent_journal(self):
        self.prepare()
        with mock.patch.object(cache, "save_bytes", side_effect=OSError("receipt unavailable")):
            with self.assertRaisesRegex(OSError, "receipt unavailable"):
                self.apply()
        self.assertFalse(self.receipt.exists())
        events = [json.loads(line) for line in self.journal.read_bytes().splitlines()]
        self.assertEqual(events[-1]["event"], "VERIFIED")
        unlink = mock.Mock()
        with self.assertRaisesRegex(RuntimeError, "never replay"):
            self.apply(unlink)
        unlink.assert_not_called()

    def test_terminal_receipt_reserve_includes_nested_path_indentation(self):
        # More than 64K entries exposes a two-byte-per-path under-reservation.
        plan = {"authorization": "fixture", "selected": {
            "\0" + str(i): {"allocated": 1, "nlink": 1, "sha256": "a" * 64}
            for i in range(66000)}}
        _, receipt_reserve = cache.transaction_reserves(plan)
        receipt = {"removed": list(plan["selected"]), "status": "COMPLETE"}
        self.assertLess(len(cache.encoded(receipt, cache.PLAN_LIMIT_BYTES)), receipt_reserve)


if __name__ == "__main__":
    unittest.main()
