"""Ten discrimination cases, pure typed data; no native or OS operations."""
from dataclasses import replace
import errno
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from native_population_ledger import Birth, Identity, Read, Candidate, Scan, Layout, Origin, PopulationLedger, GATES

OBSERVER = Identity(Birth(900001, 100, 5), 501, 1, 90)
OTHER = Identity(Birth(900002, 101, 6), 501, 900001, 90)
SDK_BYTES, EXIT_FLAG = 648, 8192  # Explicit fixture contract, not queried from this host.


def resolved(row):
    return Candidate(row, (Read("S1", 90, 0, function="getsid"),
                           Read("B2", 0, 0, SDK_BYTES, row, expected_bytes=SDK_BYTES),
                           Read("S2", 90, 0, function="getsid"),
                           Read("B3", 0, 0, SDK_BYTES, row, expected_bytes=SDK_BYTES)))


def denied(row, native_errno=errno.EPERM):
    # Byte-count API failure, not an invented underlying sysctl return value.
    return Candidate(None, (Read("B1", 0, native_errno, 0, function="proc_pidinfo",
                                expected_bytes=136, flavor=3),), listed_pid=row.birth.pid)


def ledger(**kwargs):
    return PopulationLedger("a"*64, "b"*64, OBSERVER, record_bytes=SDK_BYTES,
                            exiting_flag=EXIT_FLAG, identity_layouts=(Layout("sysctl", None, SDK_BYTES), Layout("proc_pidinfo", 3, 136)),
                            candidate_limit=8, **kwargs)


def scan(*rows, **changes):
    return Scan(0, 0, len(rows)*SDK_BYTES, 9*SDK_BYTES, tuple(rows), **changes)


class PopulationDiscriminationTests(unittest.TestCase):
    def assert_unproved(self, value):
        self.assertEqual(value["operation_state"], "UNPROVED")
        self.assertNotIn("status", value)
        for key in ("runtime_permission_qualified", "host_qualified", "containment_qualified", "settlement_qualified"):
            self.assertIs(value[key], False)

    def test_01_unbound_eperm_after_many_complete_scans(self):
        # Exercise the actual supplied boundary count, without a history-count
        # setter, fast-forward marker or fake sampling receipt. Constant storage.
        for n in (0, 1, 48638):
            with self.subTest(complete_scans=n):
                value = ledger()
                good = scan(resolved(OBSERVER))
                for _ in range(n):
                    state = value.observe(good)
                if n:
                    self.assertEqual(state["latest_population"]["state"], "complete_scoped_acquisition")
                    self.assertEqual(state["retained_gaps"], [])
                    self.assertEqual(len(state["candidate_history"]), 1)
                state = value.observe(scan(resolved(OBSERVER), denied(OTHER)))
                self.assertEqual(state["scan_count"], n+1)
                row = state["latest_population"]["candidates"][1]
                self.assertFalse(row["in_admitted_history"])
                self.assertEqual((row["ownership"], row["nonownership"]), ("unknown", "unknown"))
                self.assertEqual(row["reads"][0]["native_errno"], errno.EPERM)
                native = state["first_native_failure"]
                self.assertEqual((native["function"], native["result"], native["returned_bytes"],
                                  native["expected_bytes"], native["native_errno"], native["flavor"]),
                                 ("proc_pidinfo", 0, 0, 136, 1, 3))
                self.assertFalse(state["authorizes_native_query"])
                self.assertFalse(state["authorizes_ACK"])
                self.assertFalse(state["authorizes_path_callback"])
                self.assertEqual(state["latest_population"]["state"], "unknown")
                self.assertTrue(any(g["native_errno"] == errno.EPERM for g in state["retained_gaps"]))
                self.assert_unproved(state)

    def test_02_old_history_absence_does_not_identify_errno_or_nonownership(self):
        admitted = tuple(Birth(910000+i, 200+i, 0) for i in range(256))
        value = ledger(admitted_history=admitted)
        value.note_gap("historical_failure", "synthetic-old-candidate", native_errno=None, source="c"*64)
        old = value.snapshot()["retained_gaps"][0]
        value.note_gap("historical_failure", "synthetic-separate-known-origin", native_errno=None,
                       source="d"*64, origin=Origin("9"*64, "8"*64, 7))
        value.observe(scan(resolved(OBSERVER), denied(OTHER)))
        state = value.snapshot()
        self.assertEqual(state["retained_gaps"][0], old)
        self.assertIsNone(old["native_errno"])
        self.assertEqual(old["origin"], {"operation": None, "backend": None, "observer_epoch": None})
        self.assertEqual(state["retained_gaps"][1]["origin"], {"operation": "9"*64, "backend": "8"*64, "observer_epoch": 7})
        self.assertNotIn(OTHER.birth, admitted)
        self.assertEqual(state["latest_population"]["candidates"][1]["nonownership"], "unknown")
        self.assert_unproved(state)

    def test_03_all_terminal_references_do_not_discharge_unbound_denial(self):
        value = ledger(admitted_history=(OBSERVER.birth,))
        value.observe(scan(resolved(OBSERVER), denied(OTHER)))
        before = value.snapshot()["retained_gaps"]
        first_native = value.snapshot()["first_native_failure"]
        value.note_terminal(OBSERVER.birth, "d"*64)
        value.note_terminal(OTHER.birth, "e"*64)
        value.note_gates(dict.fromkeys(GATES, True))
        after = value.snapshot()
        self.assertEqual(after["retained_gaps"], before)
        self.assertEqual(after["first_native_failure"], first_native)
        self.assertEqual(len(after["terminal_references"]), 2)
        self.assertIn("no_uncertainty", after["unmet_prerequisites"])
        self.assert_unproved(after)

    def test_04_parent_terminal_does_not_exclude_foreign_uid_descendant(self):
        value = ledger(admitted_history=(OBSERVER.birth,))
        foreign = replace(OTHER, uid=0)
        value.observe(scan(resolved(OBSERVER), Candidate(foreign)))
        value.note_terminal(OBSERVER.birth, "d"*64)
        state = value.snapshot(); row = state["latest_population"]["candidates"][1]
        self.assertEqual(row["listed"]["uid"], 0)
        self.assertEqual(row["reads"], [])  # No alternate foreign-UID query.
        self.assertEqual(row["nonownership"], "unknown")
        self.assert_unproved(state)

    def test_05_later_good_scan_preserves_first_and_distinct_native_errors(self):
        value = ledger()
        value.observe(scan(resolved(OBSERVER), denied(OTHER)))
        before = value.snapshot()["retained_gaps"]
        first_native = value.snapshot()["first_native_failure"]
        # A distinct failure at B2 must not be deduplicated into the earlier B1.
        later = Candidate(OTHER, (Read("S1", 90, 0, function="getsid"),
                                 Read("B2", 0, errno.EPERM, function="proc_pidinfo", expected_bytes=136, flavor=3)))
        value.observe(scan(resolved(OBSERVER), later))
        value.observe(scan(resolved(OBSERVER)))
        state = value.snapshot()
        self.assertEqual(state["latest_population"]["state"], "complete_scoped_acquisition")
        self.assertEqual(state["retained_gaps"][:len(before)], before)
        self.assertEqual(state["first_native_failure"], first_native)
        denied_records = [g for g in state["retained_gaps"] if g["kind"] == "native_denied_or_failed" and g["raw"]]
        self.assertEqual(len(denied_records), 2)
        self.assertEqual(denied_records[0]["raw"]["reads"][0]["stage"], "B1")
        self.assertEqual(denied_records[1]["raw"]["reads"][-1]["stage"], "B2")
        state["retained_gaps"].clear()
        self.assertTrue(value.snapshot()["retained_gaps"])
        self.assert_unproved(value.snapshot())

    def test_06_new_epoch_cannot_repair_old_gap(self):
        value = ledger()
        value.observe(scan(resolved(OBSERVER), denied(OTHER)))
        old = value.snapshot()["retained_gaps"]
        replacement = replace(OBSERVER, birth=Birth(900003, 300, 0))
        value.start_epoch("f"*64, replacement)
        reused = replace(OTHER, birth=Birth(OTHER.birth.pid, 400, 0))
        value.observe(scan(resolved(replacement), resolved(reused)))
        state = value.snapshot()
        self.assertEqual(state["retained_gaps"][:len(old)], old)
        self.assertEqual(len(state["epochs"]), 2)
        self.assertEqual(state["latest_population"]["epoch"], 2)
        self.assert_unproved(state)

    def test_07_table_accounting_integrity_lineage_and_bounds(self):
        normal = scan(resolved(OBSERVER), resolved(OTHER))
        mutations = [scan(), replace(normal, returned_bytes=normal.returned_bytes-1),
                     replace(normal, returned_bytes=normal.capacity_bytes),
                     replace(normal, returned_bytes=normal.capacity_bytes+SDK_BYTES),
                     scan(resolved(OBSERVER), resolved(OBSERVER)), scan(resolved(OTHER)),
                     scan(resolved(OBSERVER), resolved(replace(OTHER, birth=Birth(0, 0, 0)))),
                     scan(resolved(OBSERVER), Candidate(OTHER)),
                     replace(normal, result=-1, native_errno=errno.EPERM),
                     replace(normal, native_errno=True)]
        changed = replace(OTHER, birth=Birth(OTHER.birth.pid, 102, 0))
        mutations.append(scan(resolved(OBSERVER), Candidate(OTHER, (Read("S1", 90, 0, function="getsid"),
                         Read("B2", 0, 0, SDK_BYTES, changed, expected_bytes=SDK_BYTES)))))
        relationship = resolved(OTHER)
        mutations.append(scan(resolved(OBSERVER), replace(relationship, reads=(*relationship.reads[:3],
                         replace(relationship.reads[3], row=replace(OTHER, ppid=7))))))
        mutations.append(scan(resolved(OBSERVER), replace(relationship, reads=relationship.reads[:2])))
        mutations.append(scan(resolved(OBSERVER), replace(resolved(OTHER), listed_pid=OTHER.birth.pid + 1)))
        for candidate in mutations:
            with self.subTest(candidate=candidate):
                state = ledger().observe(candidate)
                self.assertEqual(state["latest_population"]["state"], "unknown")
                self.assertEqual(state["latest_population"]["accounted_candidates"] + state["latest_population"]["omitted_by_bound"],
                                 state["latest_population"]["supplied_candidates"])
                counts = state["latest_population"]
                self.assertEqual(counts["attempted_candidates"], counts["resolved_candidates"] + counts["unresolved_candidates"])
                self.assertEqual(counts["accounted_candidates"], counts["attempted_candidates"] + counts["unexamined_candidates"])
                self.assert_unproved(state)
        # Exhaust each finite ledger without losing the original denial.
        value = ledger(error_limit=1, history_limit=1, terminal_limit=1, epoch_limit=1)
        value.observe(scan(resolved(OBSERVER), denied(OTHER)))
        first = value.snapshot()["retained_gaps"][0]
        value.note_terminal(OBSERVER.birth, "d"*64); value.note_terminal(OTHER.birth, "e"*64)
        value.start_epoch("f"*64, OBSERVER)
        state = value.snapshot()
        self.assertEqual(state["retained_gaps"][0], first)
        self.assertEqual(state["storage_exhausted"], ["epochs", "errors", "history", "terminals"])
        state = ledger().observe(scan(*(resolved(replace(OTHER, birth=Birth(920000+i, 400+i, 0))) for i in range(9))))
        self.assertEqual(state["latest_population"]["omitted_by_bound"], 1)
        self.assertEqual(state["latest_population"]["accounted_candidates"], 8)
        self.assert_unproved(state)

    def test_08_each_independent_gate_survives_terminal_references(self):
        for broken in GATES:
            with self.subTest(gate=broken):
                value = ledger(admitted_history=(OBSERVER.birth,))
                value.observe(scan(resolved(OBSERVER)))
                value.note_terminal(OBSERVER.birth, "d"*64)
                gates = dict.fromkeys(GATES, True); gates[broken] = False
                value.note_gates(gates)
                self.assertIn(broken, value.snapshot()["unmet_prerequisites"])
                self.assert_unproved(value.snapshot())

    def test_09_es_coverage_loss_is_not_cleared_by_samples_or_terminals(self):
        for reason in ("sequence_gap", "unknown_start_sequence", "mute_unqualified", "subscription_gap",
                       "unsupported_message_version", "sync_after_delete", "NULL_client_sync", "unknown_bootstrap",
                       "observer_restart", "broker_outside_subtree"):
            with self.subTest(reason=reason):
                value = ledger()
                value.note_gap(reason, "supplied synthetic ES observation", source="c"*64)
                first = value.snapshot()["retained_gaps"][0]
                value.observe(scan(resolved(OBSERVER))); value.note_terminal(OBSERVER.birth, "d"*64)
                self.assertEqual(value.snapshot()["retained_gaps"][0], first)
                self.assert_unproved(value.snapshot())

    def test_10_sdk_presence_is_not_permission_or_activation(self):
        value = ledger()
        value.note_gap("runtime_permission_unproved", "SDK declares API; entitlement/creation receipts absent")
        value.observe(scan(resolved(OBSERVER)))
        state = value.snapshot()
        self.assertFalse(state["runtime_permission_qualified"])
        self.assertFalse(hasattr(value, "activate"))
        self.assertFalse(hasattr(value, "prepare"))
        self.assertFalse(hasattr(value, "run"))
        self.assert_unproved(state)

    def test_11_positive_scoped_acquisition_for_new_operation_is_not_settlement(self):
        # A second listing/identity API model verifies positive byte-count
        # semantics without querying that API or changing any live consumer.
        value = PopulationLedger("1"*64, "2"*64, OBSERVER, record_bytes=4, exiting_flag=EXIT_FLAG,
                                 identity_layouts=(Layout("proc_pidinfo", 3, 136),), listing_function="proc_listpids", candidate_limit=8)
        bsd = lambda stage, row: Read(stage, 136, 0, 136, row, "proc_pidinfo", 136, 3)
        row = Candidate(None, (bsd("B1", OBSERVER), Read("S1", 90, 0, function="getsid"), bsd("B2", OBSERVER),
                               Read("S2", 90, 0, function="getsid"), bsd("B3", OBSERVER)), listed_pid=OBSERVER.birth.pid)
        state = value.observe(Scan(4, 0, 4, 36, (row,), function="proc_listpids", producer_sha256="3"*64))
        self.assertEqual(state["latest_population"]["state"], "complete_scoped_acquisition")
        self.assertEqual(state["retained_gaps"], [])
        self.assertEqual(state["latest_population"]["resolved_candidates"], 1)
        self.assertEqual(state["operation"], "1"*64)
        self.assertEqual(state["epochs"][0]["backend"], "2"*64)
        self.assertFalse(state["first_uncertainty_latched"])
        self.assert_unproved(state)

    def test_12_terminal_reference_and_rejection_remain_separate_without_callbacks(self):
        import ast
        import native_population_ledger as module
        value = ledger()
        value.note_terminal(OBSERVER.birth, "d"*64)
        accepted = value.snapshot()["terminal_references"]
        value.note_gap("rejected_terminal_event", "unknown token", source="e"*64)
        value.observe(scan(resolved(OBSERVER)))
        state = value.snapshot()
        self.assertEqual(state["terminal_references"], accepted)
        self.assertTrue(state["first_uncertainty_latched"])
        self.assertTrue(any(g["kind"] == "rejected_terminal_event" for g in state["retained_gaps"]))
        self.assertFalse(state["authorizes_native_query"])
        self.assertFalse(state["authorizes_ACK"])
        self.assertFalse(state["authorizes_path_callback"])
        # Pure standard-library data imports, no callback executor or IO loader.
        tree = ast.parse(Path(module.__file__).read_text())
        imports = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        imports |= {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        self.assertEqual(imports, {"copy", "dataclasses", "hashlib", "json"})
        class CallbackTrap:
            def __eq__(self, other):
                raise AssertionError("A malformed supplied field executed a callback")
        value.observe(replace(scan(resolved(OBSERVER)), function=CallbackTrap()))
        self.assertTrue(value.snapshot()["first_uncertainty_latched"])
        self.assert_unproved(state)

    def test_13_shape_rejection_does_not_occupy_first_native_failure(self):
        value = ledger()
        successful_call = replace(scan(resolved(OBSERVER)), returned_bytes=9*SDK_BYTES)
        state = value.observe(successful_call)
        self.assertIsNone(state["first_native_failure"])
        first = state["first_acquisition_diagnostic"]
        self.assertEqual((first["kind"], first["native_errno"], first["raw"]["result"]),
                         ("table_bytes_or_capacity", 0, 0))
        state = value.observe(scan(resolved(OBSERVER), denied(OTHER)))
        self.assertEqual(state["first_acquisition_diagnostic"], first)
        native = state["first_native_failure"]
        self.assertEqual((native["function"], native["result"], native["returned_bytes"], native["expected_bytes"], native["native_errno"]),
                         ("proc_pidinfo", 0, 0, 136, 1))
        self.assertTrue(any(g["kind"] == "native_denied_or_failed" for g in state["retained_gaps"]))
        self.assert_unproved(state)

    def test_14_oversized_invalid_function_keeps_bounded_diagnostics(self):
        import json
        value = ledger()
        oversized = "invalid-function-" * 100000
        invalid = replace(scan(resolved(OBSERVER)), function=oversized)
        state = value.observe(invalid)
        self.assertEqual(state["first_acquisition_diagnostic"]["kind"], "malformed_table_result")
        self.assertIsNone(state["first_acquisition_diagnostic"]["raw"]["function"])
        self.assertIsNone(state["first_native_failure"])
        self.assertNotIn(oversized, json.dumps(state))
        self.assertLess(len(json.dumps(state)), 16000)
        state = value.observe(scan(resolved(OBSERVER), denied(OTHER)))
        first = state["first_native_failure"]
        self.assertEqual((first["function"], first["result"], first["returned_bytes"], first["expected_bytes"], first["native_errno"]),
                         ("proc_pidinfo", 0, 0, 136, 1))
        value.observe(invalid)
        self.assertEqual(value.snapshot()["first_native_failure"], first)
        self.assert_unproved(value.snapshot())


if __name__ == "__main__": unittest.main()
