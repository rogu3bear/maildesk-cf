"""Fourteen finite groups of pure supplied data; no host/backend execution."""
from dataclasses import asdict, replace
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from native_positive_event_model import (
    Birth, Process, Binding, FileIdentity, Configuration, Member, Genesis,
    Fork, Exec, Exit, Close, TransitionFact, Message, Receipt, Barrier, Premise,
    HistoricalUnknown, Diagnostic, PositiveEventModel, SUBSCRIPTIONS, GATES, EFFECTS,
)

OBSERVER = Process(Birth(900001, 100, 1), 1, "1"*64, 501, 501, None, 90, 90)
ROOT = Process(Birth(900002, 101, 2), 1, "2"*64, 501, 501, OBSERVER.birth, 90, 90)
CHILD = Process(Birth(900003, 102, 3), 1, "3"*64, 501, 501, ROOT.birth, 90, 90)
BINDING = Binding("a"*64, "b"*64, 7, OBSERVER)
START = FileIdentity(1, 101, 1001, "5"*64)
END = FileIdentity(1, 102, 1002, "6"*64)
OTHER_FILE = FileIdentity(1, 103, 1003, "7"*64)
CONFIG = Configuration("c"*64, 5, SUBSCRIPTIONS, False, False, START, END)
GENESIS = Genesis(BINDING, "d"*64, True, True, True, (Member(ROOT, OBSERVER.birth),))
RECEIPT = Receipt(BINDING, "e"*64)
HISTORY = (HistoricalUnknown("9"*64, None, None, None),
           HistoricalUnknown("8"*64, "7"*64, "6"*64, 2))


def premises(names, false=None):
    return tuple(Premise(n, n != false, "f"*64, BINDING) for n in names)


class Fixture:
    def __init__(self, *, ready=True, **bounds):
        self.model = PositiveEventModel(BINDING, CONFIG, **bounds)
        self.seq = 100
        self.types = {}
        if ready:
            self.model.admit_genesis(GENESIS)
            self.send(OBSERVER, Close(START, "start"))
            self.barrier("start")
            self.model.release(RECEIPT)

    def message(self, process, payload, **changes):
        kind = {Fork: "FORK", Exec: "EXEC", Exit: "EXIT", Close: "CLOSE"}[type(payload)]
        self.seq += 1
        # Nonzero first counters are anchors, not invented zero-based OS state.
        self.types[kind] = self.types.get(kind, 19) + 1
        return replace(Message(BINDING, self.seq, self.types[kind], 5, process, payload), **changes)

    def send(self, process, payload, **changes):
        return self.model.observe(self.message(process, payload, **changes))

    def transition(self, process, target, **changes):
        return self.model.note_transition(replace(TransitionFact(BINDING, process, target, self.seq, "e"*64), **changes))

    def barrier(self, slot, **changes):
        return self.model.note_barrier(replace(Barrier(BINDING, slot, "LIVE", 0, self.seq, True, True, "e"*64), **changes))

    def finish(self, *, root=ROOT, effects=True, gates=True):
        self.send(root, Exit(0))
        self.model.close_creation(RECEIPT)
        self.send(OBSERVER, Close(END, "end"))
        self.barrier("end")
        if effects and gates:
            self.model.note_premises(premises(EFFECTS), premises(GATES))
        return self.model.snapshot()


class PositiveEventModelTests(unittest.TestCase):
    def assert_never_evidence(self, state):
        self.assertEqual(state["evidence_class"], "MODEL/SYNTHETIC ELIGIBILITY")
        self.assertEqual(state["operation_state"], "UNPROVED")
        self.assertEqual(state["operative_scope"], "G")
        self.assertNotIn("status", state)
        for key in ("global_obligation_resolved", "runtime_permission_qualified", "host_qualified",
                    "population_qualified", "containment_qualified", "settlement_qualified",
                    "publication_qualified", "transition_mapping_qualified", "authorizes_native_query", "authorizes_ACK", "authorizes_path_callback"):
            self.assertIs(state[key], False, key)

    def assert_latched(self, f):
        state = f.model.snapshot()
        self.assertIsNotNone(state["first_uncertainty"])
        self.assertTrue(state["model_no_query_ACK_path_latch"])
        self.assertFalse(state["model_eligible"])
        self.assert_never_evidence(state)
        return state

    def test_01_hypothetical_complete_span_is_never_evidence(self):
        f = Fixture()
        f.send(ROOT, Fork(CHILD))
        target = replace(ROOT, exec_epoch=2, audit_token="4"*64, uid=502, gid=502)
        f.send(ROOT, Exec(target))
        f.send(CHILD, Exit(9))
        state = f.finish(root=target)
        self.assertTrue(state["model_eligible"])
        self.assertTrue(state["model_coverage_eligible"])
        self.assertEqual(state["accepted_events"], 6)
        self.assertEqual(state["type_counts"], {"CLOSE": 2, "FORK": 1, "EXEC": 1, "EXIT": 2})
        self.assertEqual(state["members"][0]["current"]["birth"], asdict(ROOT.birth))
        self.assertEqual(state["members"][0]["current"]["exec_epoch"], 2)
        self.assertIsNone(state["first_uncertainty"])
        self.assert_never_evidence(state)
        state["members"][0]["terminal"]["payload"]["wait_status"] = 99
        self.assertEqual(f.model.snapshot()["members"][0]["terminal"]["payload"]["wait_status"], 0)

    def test_02_missing_genesis_and_prebaseline_activity(self):
        for g in (replace(GENESIS, complete=False), replace(GENESIS, before_release=False),
                  replace(GENESIS, no_prebaseline_activity=False), replace(GENESIS, members=()),
                  replace(GENESIS, members=(GENESIS.members[0],)*2),
                  replace(GENESIS, members=(Member(ROOT, None),)),
                  replace(GENESIS, members=(Member(replace(ROOT, birth=Birth(900002, 99, 1)), OBSERVER.birth),)),
                  replace(GENESIS, members=(Member(replace(ROOT, parent=ROOT.birth), ROOT.birth),))):
            with self.subTest(g=g):
                f = Fixture(ready=False)
                f.model.admit_genesis(g)
                self.assert_latched(f)
        for action in (lambda f: f.model.release(RECEIPT),
                       lambda f: f.send(OBSERVER, Close(START, "start")),
                       lambda f: f.send(ROOT, Fork(CHILD))):
            f = Fixture(ready=False)
            action(f)
            first = self.assert_latched(f)["first_uncertainty"]
            f.model.admit_genesis(GENESIS)
            self.assertEqual(self.assert_latched(f)["first_uncertainty"], first)
        f = Fixture(ready=False)
        f.model.admit_genesis(GENESIS)
        f.send(ROOT, Fork(CHILD))  # Activity before the delivered start baseline.
        self.assert_latched(f)

    def test_03_fork_exec_exit_birth_and_epoch_integrity(self):
        for child in (ROOT, replace(CHILD, parent=OBSERVER.birth), replace(CHILD, exec_epoch=2),
                      replace(CHILD, birth=Birth(900003, 100, 1)),
                      replace(CHILD, birth=Birth(ROOT.birth.pid, 103, 1))):
            f = Fixture()
            f.send(ROOT, Fork(child))
            self.assert_latched(f)
        for target in (replace(ROOT, birth=CHILD.birth, exec_epoch=2), ROOT,
                       replace(ROOT, exec_epoch=3), replace(ROOT, exec_epoch=2, parent=ROOT.birth)):
            f = Fixture()
            f.send(ROOT, Exec(target))
            self.assert_latched(f)
        f = Fixture()
        f.send(ROOT, Fork(CHILD))
        f.send(ROOT, Fork(CHILD))
        self.assert_latched(f)
        f = Fixture()
        f.send(CHILD, Exit(0))  # Listed-looking PID without enrolled birth.
        self.assert_latched(f)
        f = Fixture()
        f.send(ROOT, Exit(13))
        terminal = f.model.snapshot()["members"][0]["terminal"]
        f.send(ROOT, Exit(0))
        self.assert_latched(f)
        self.assertEqual(f.model.snapshot()["members"][0]["terminal"], terminal)
        for wait_status in (0x7f, 0x117f, 0x137f, 0xffff, 0x80, 0x109, 32, -1, 2**31):
            f = Fixture()
            f.send(ROOT, Exit(wait_status))
            self.assert_latched(f)
            self.assertIsNone(f.model.snapshot()["members"][0]["terminal"])
        for wait_status in (0, 255 << 8, 9, 9 | 0x80):
            f = Fixture()
            f.send(ROOT, Exit(wait_status))
            self.assertIsNone(f.model.snapshot()["first_uncertainty"])
            self.assertEqual(f.model.snapshot()["members"][0]["terminal"]["payload"]["wait_status"], wait_status)
        f = Fixture()
        f.send(ROOT, Fork(CHILD))
        f.send(CHILD, Exit(0))
        reused = replace(CHILD, birth=Birth(CHILD.birth.pid, 103, 1), audit_token="8"*64)
        f.send(ROOT, Fork(reused))
        f.send(reused, Exit(0))
        self.assertTrue(f.finish()["model_eligible"])

    def test_04_reparent_credential_and_parent_exit_preserve_membership(self):
        f = Fixture()
        f.send(ROOT, Fork(CHILD))
        moved = replace(CHILD, parent=Birth(999001, 90, 1), uid=502, gid=503,
                        audit_token="8"*64, pgid=99, session=99)
        f.transition(CHILD, moved)
        f.send(ROOT, Exit(0))
        state = f.model.snapshot()
        self.assertEqual(state["members"][1]["lineage_parent"], asdict(ROOT.birth))
        self.assertEqual(state["members"][1]["current"], asdict(moved))
        self.assertIsNone(state["members"][1]["terminal"])
        f.model.close_creation(RECEIPT)
        self.assert_latched(f)
        f = Fixture()
        f.send(ROOT, Fork(CHILD))
        f.transition(CHILD, moved)
        f.send(moved, Exit(9))  # Models killed exec as supplied EXIT, never invented EXEC.
        self.assertTrue(f.finish()["model_eligible"])
        self.assertEqual(f.model.snapshot()["accepted_synthetic_transitions"], 1)
        self.assertNotIn("CHANGE", f.model.snapshot()["type_counts"])
        self.assertEqual(f.model.snapshot()["members"][1]["last_synthetic_transition"]["source_kind"],
                         "UNQUALIFIED_MODEL_SOURCE")
        for changes in ({"source_kind": "ES_EVENT_TYPE_NOTIFY_CHANGE"}, {"after_global": 0}):
            f = Fixture()
            f.send(ROOT, Fork(CHILD))
            f.transition(CHILD, moved, **changes)
            self.assert_latched(f)
        f = Fixture()
        f.send(ROOT, Fork(CHILD))
        f.transition(CHILD, replace(moved, exec_epoch=2))
        self.assert_latched(f)
        f = Fixture()
        f.send(ROOT, Fork(CHILD))
        f.send(ROOT, Exit(0))
        f.transition(CHILD, moved)
        f.send(moved, Exit(0))
        f.model.close_creation(RECEIPT)
        f.send(OBSERVER, Close(END, "end"))
        f.barrier("end")
        f.model.note_premises(premises(EFFECTS), premises(GATES))
        self.assertTrue(f.model.snapshot()["model_eligible"])
        f = Fixture()
        f.send(ROOT, Exit(0))
        f.model.close_creation(RECEIPT)
        f.send(ROOT, Fork(CHILD))
        self.assert_latched(f)

    def test_05_global_type_gaps_reorder_and_dropped_tail(self):
        for change in ({"global_seq": 103}, {"global_seq": 101}, {"global_seq": 99}):
            f = Fixture()
            f.send(ROOT, Fork(CHILD), **change)
            self.assert_latched(f)
        f = Fixture()
        f.send(ROOT, Fork(CHILD))
        f.send(CHILD, Exit(0))
        f.send(ROOT, Exit(0), type_seq=22)  # Expected21, regardless of global continuity.
        self.assert_latched(f)
        f = Fixture()
        f.send(ROOT, Exit(0))
        f.model.close_creation(RECEIPT)
        f.send(OBSERVER, Close(END, "end"), global_seq=f.seq+2)  # Missing fork at tail.
        self.assert_latched(f)
        f = Fixture()
        f.send(ROOT, Exit(0))
        f.model.close_creation(RECEIPT)
        f.send(OBSERVER, Close(END, "end"), type_seq=22)
        self.assert_latched(f)

    def test_06_delivered_sentinel_identity_and_timing(self):
        for process, payload in ((ROOT, Close(END, "end")), (OBSERVER, Close(OTHER_FILE, "end")),
                                 (OBSERVER, Close(END, "end")), (OBSERVER, Close(END)),
                                 (OBSERVER, Close(replace(END, ctime_ns=777), "end")),
                                 (OBSERVER, Close(START, "start"))):
            f = Fixture()
            f.send(process, payload)
            self.assert_latched(f)
        f = Fixture()
        f.send(ROOT, Close(OTHER_FILE))
        self.assertTrue(f.finish()["model_eligible"])
        for file in (replace(START, truncated=True), replace(START, links=2)):
            f = Fixture(ready=False)
            f.model.admit_genesis(GENESIS)
            f.send(OBSERVER, Close(file, "start"))
            self.assert_latched(f)

    def test_07_live_barrier_and_missing_witness_fail_closed(self):
        for changes in ({"client": "NULL"}, {"client": "DESTROYED"}, {"result": -1},
                        {"result": True}, {"outside_handler": False}, {"after_syscall_return": False},
                        {"through_global": 0}):
            f = Fixture(ready=False)
            f.model.admit_genesis(GENESIS)
            f.send(OBSERVER, Close(START, "start"))
            f.barrier("start", **changes)
            self.assert_latched(f)
        f = Fixture(ready=False)
        f.model.admit_genesis(GENESIS)
        f.barrier("start")  # SUCCESS without actual witness is inadequate.
        self.assert_latched(f)
        f = Fixture()
        f.barrier("start")
        self.assert_latched(f)
        f = Fixture()
        f.send(ROOT, Exit(0))
        f.model.close_creation(RECEIPT)
        self.assertFalse(f.model.snapshot()["model_eligible"])
        f.model.expire_span()
        first = self.assert_latched(f)["first_uncertainty"]
        f.send(OBSERVER, Close(END, "end"))
        f.barrier("end")
        self.assertEqual(self.assert_latched(f)["first_uncertainty"], first)

    def test_08_configuration_version_and_malformed_inputs(self):
        for config in (replace(CONFIG, muted=True), replace(CONFIG, inverted=True),
                       replace(CONFIG, subscriptions=SUBSCRIPTIONS[:-1]), replace(CONFIG, subscriptions=("FORK",)*4),
                       replace(CONFIG, subscriptions=SUBSCRIPTIONS+("ES_EVENT_TYPE_NOTIFY_CHANGE",)),
                       replace(CONFIG, message_version=4), replace(CONFIG, end_file=START)):
            with self.assertRaises(ValueError):
                PositiveEventModel(BINDING, config)
            f = Fixture()
            f.model.note_configuration(config)
            self.assert_latched(f)
        f = Fixture()
        f.send(ROOT, Exit(0), version=6)
        self.assert_latched(f)
        for bad in (None, {}, object(), replace(Message(BINDING, 102, 1, 5, ROOT, Exit(0)), global_seq=True),
                    replace(Message(BINDING, 102, 1, 5, ROOT, Exit(0)), payload=Exit("x"*1000000))):
            f = Fixture()
            f.model.observe(bad)
            self.assert_latched(f)
            self.assertEqual(f.model.snapshot()["first_rejected_input"], {"reason": "malformed_message"})
        f = Fixture()
        f.model.note_configuration(CONFIG)
        self.assertTrue(f.finish()["model_eligible"])
        class EqualityTrap:
            calls = 0

            def __eq__(self, other):
                EqualityTrap.calls += 1
                raise AssertionError("malformed input invoked equality callback")

        trap = EqualityTrap()
        for config in (replace(CONFIG, source_sha256=trap), replace(CONFIG, message_version=trap),
                       replace(CONFIG, subscriptions=(trap,)*4), replace(CONFIG, muted=trap),
                       replace(CONFIG, inverted=trap), replace(CONFIG, start_file=trap),
                       replace(CONFIG, end_file=replace(END, path_sha256=trap)),
                       replace(CONFIG, start_file=replace(START, inode=trap))):
            f = Fixture()
            f.model.note_configuration(config)
            self.assert_latched(f)
            with self.assertRaises(ValueError):
                PositiveEventModel(BINDING, config)
        self.assertEqual(EqualityTrap.calls, 0)

    def test_09_finite_event_birth_and_input_bounds(self):
        f = Fixture(event_limit=1)
        f.send(ROOT, Exit(0))
        self.assertEqual(self.assert_latched(f)["accepted_events"], 1)
        f = Fixture(birth_limit=1)
        f.send(ROOT, Fork(CHILD))
        self.assertEqual(len(self.assert_latched(f)["members"]), 1)
        for kw in ({"event_limit": 4097}, {"birth_limit": 65}, {"event_limit": True},
                   {"historical_unknowns": HISTORY*33}):
            with self.assertRaises(ValueError):
                Fixture(**kw)
        f = Fixture(ready=False)
        f.model.admit_genesis(replace(GENESIS, members=GENESIS.members*65))
        self.assert_latched(f)
        f = Fixture(event_limit=2)
        moved = replace(ROOT, pgid=99)
        f.transition(ROOT, moved)
        f.transition(moved, ROOT)
        f.transition(ROOT, moved)
        state = self.assert_latched(f)
        self.assertEqual(state["accepted_synthetic_transitions"], 2)
        self.assertEqual(state["accepted_events"], 1)

    def test_10_raw_diagnostics_and_immutable_first_uncertainty(self):
        partial = Diagnostic("proc_pidinfo", 0, None, 64, 136, 3, None, None)
        denied = replace(partial, native_errno=1, returned_bytes=0, source_sha256="4"*64, origin=BINDING)
        f = Fixture()
        f.model.note_uncertainty(partial)
        first = self.assert_latched(f)["first_uncertainty"]
        self.assertIsNone(f.model.snapshot()["first_native_failure"])
        f.model.note_uncertainty(denied)
        f.model.note_uncertainty(replace(denied, function="sysctl", result=-1, native_errno=13))
        state = self.assert_latched(f)
        self.assertEqual(state["first_uncertainty"], first)
        self.assertEqual(state["first_supplied_diagnostic"], asdict(partial))
        self.assertEqual(state["first_native_failure"], asdict(denied))
        self.assertEqual(state["first_native_failure"]["result"], 0)
        f.model.note_premises(premises(EFFECTS), premises(GATES))
        f.finish()
        self.assertEqual(self.assert_latched(f)["first_uncertainty"], first)
        f = Fixture()
        negative = replace(partial, function="sysctl", result=-1, returned_bytes=0)
        f.model.note_uncertainty(negative)
        self.assertIsNone(self.assert_latched(f)["first_native_failure"]["native_errno"])
        self.assertIsNone(f.model.snapshot()["first_native_failure"]["origin"])
        f = Fixture()
        f.model.note_uncertainty(replace(partial, function="x"*1000000))
        self.assertIsNone(self.assert_latched(f)["first_supplied_diagnostic"])
        self.assertLess(len(str(f.model.snapshot()["first_uncertainty"])), 2000)

    def test_11_independent_gates_never_follow_from_lifecycle(self):
        f = Fixture()
        state = f.finish(effects=False)
        self.assertTrue(state["model_coverage_eligible"])
        self.assertFalse(state["model_eligible"])
        for name in GATES:
            f = Fixture()
            f.finish(effects=False)
            f.model.note_premises(premises(EFFECTS), premises(GATES, name))
            state = f.model.snapshot()
            self.assertTrue(state["model_coverage_eligible"])
            self.assertFalse(state["model_independent_gates_eligible"])
            self.assertFalse(state["model_eligible"])
            f.model.note_premises(premises(EFFECTS), premises(GATES))
            self.assert_latched(f)

    def test_12_external_broker_legacy_and_same_uid_closure_are_separate(self):
        for name in EFFECTS:
            f = Fixture()
            f.finish(effects=False)
            f.model.note_premises(premises(EFFECTS, name), premises(GATES))
            state = f.model.snapshot()
            self.assertTrue(state["model_coverage_eligible"])
            self.assertTrue(state["model_independent_gates_eligible"])
            self.assertFalse(state["model_effects_eligible"])
            self.assertFalse(state["model_eligible"])
            self.assert_never_evidence(state)
        f = Fixture()
        f.finish(effects=False)
        f.model.note_premises(premises(EFFECTS)[:-1], premises(GATES))
        self.assert_latched(f)

    def test_13_exact_binding_operation_backend_observer_and_exec_epochs(self):
        alternatives = (replace(BINDING, operation="0"*64), replace(BINDING, backend="0"*64),
                        replace(BINDING, observer_epoch=8),
                        replace(BINDING, observer=replace(OBSERVER, exec_epoch=2, audit_token="0"*64)))
        for binding in alternatives:
            f = Fixture()
            f.send(ROOT, Exit(0), binding=binding)
            self.assert_latched(f)
            f = Fixture()
            f.model.close_creation(replace(RECEIPT, binding=binding))
            self.assert_latched(f)
            f = Fixture()
            effects = list(premises(EFFECTS))
            effects[0] = replace(effects[0], binding=binding)
            f.model.note_premises(tuple(effects), premises(GATES))
            self.assert_latched(f)
            f = Fixture()
            gates = list(premises(GATES))
            gates[0] = replace(gates[0], binding=binding)
            f.model.note_premises(premises(EFFECTS), tuple(gates))
            self.assert_latched(f)
        f = Fixture()
        f.send(replace(ROOT, exec_epoch=2), Exit(0))
        self.assert_latched(f)

    def test_14_old_global_unknowns_survive_positive_hypothesis(self):
        f = Fixture(historical_unknowns=HISTORY)
        state = f.finish()
        self.assertTrue(state["model_eligible"])
        self.assertEqual(state["historical_unknowns"], [asdict(h) for h in HISTORY])
        self.assert_never_evidence(state)
        state["historical_unknowns"][0]["operation"] = "f"*64
        self.assertIsNone(f.model.snapshot()["historical_unknowns"][0]["operation"])
        f.model.note_uncertainty(Diagnostic("proc_pidinfo", 0, 1, 0, 136, 3, None, None))
        f.model.admit_genesis(GENESIS)
        self.assertEqual(self.assert_latched(f)["historical_unknowns"], [asdict(h) for h in HISTORY])


if __name__ == "__main__":
    unittest.main()
