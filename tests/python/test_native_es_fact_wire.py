"""Injected bytes only. Does not execute or authenticate the native emitter."""
from dataclasses import astuple, replace
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from native_es_fact_wire import (
    HEADER, PROCESS, FOOTER, FRAME_BYTES, NativeProcess, Origin, PriorExecution, decode,
    fork_fields, logical_exec_step, snapshot_delta, require_enrollment, UnsupportedGenesis,
)


def process(pid, tag, parent_pid=0, parent_audit=bytes(32), parent_version=0):
    # Opaque fixture bytes are not real audit tokens. The pure decoder cannot
    # verify libbsm accessor consistency; that proof is explicitly absent.
    return NativeProcess(pid, 70, bytes([tag])*32, parent_audit, 100+tag, tag,
                         parent_pid, parent_pid, 90, 90, parent_pid, parent_version, 501, 501)


OBSERVER = process(900001, 1)
ACTOR = process(900002, 2, OBSERVER.pid, OBSERVER.audit, OBSERVER.pidversion)
CHILD = process(900003, 3, ACTOR.pid, ACTOR.audit, ACTOR.pidversion)
ORIGIN = Origin(b"a"*32, b"b"*32, 7, OBSERVER)
POST = replace(ACTOR, pidversion=-5, audit=b"4"*32, euid=502, egid=503)
FILE = (1, 123, 100, 200, 0o100600, 1, 0, 0)


def frame(kind=1, *, actor=ACTOR, related=CHILD, origin=ORIGIN, file=None, status=0,
          version=5, proof=0, reserved=0, global_seq=100, type_seq=20):
    head = HEADER.pack(b"MDESF001", 1, kind, version, proof, global_seq, type_seq,
                       origin.operation, origin.backend, origin.observer_epoch)
    return (head + PROCESS.pack(*astuple(origin.observer)) + PROCESS.pack(*astuple(actor)) +
            (PROCESS.pack(*astuple(related)) if related is not None else bytes(PROCESS.size)) +
            FOOTER.pack(*(file if file is not None else (0,)*8), status, reserved))


class FactWireTests(unittest.TestCase):
    def assert_unproved(self, value):
        q = value.qualification()
        self.assertEqual(q.pop("evidence_class"), "SUPPLIED_SDK_FIELD_FRAME_ONLY")
        self.assertEqual(q.pop("operation_state"), "UNPROVED")
        self.assertTrue(all(v is False for v in q.values()))

    def test_01_fixed_wire_fields_and_no_proof(self):
        self.assertEqual((HEADER.size, PROCESS.size, FOOTER.size, FRAME_BYTES), (112, 116, 56, 516))
        value = decode(frame(), ORIGIN)
        self.assertEqual(value.actor, ACTOR)
        self.assertEqual(value.related, CHILD)
        self.assertEqual(value.origin, ORIGIN)
        self.assertEqual((value.global_seq, value.type_seq), (100, 20))
        self.assertEqual(value.actor.original_ppid, OBSERVER.pid)
        self.assertEqual(value.actor.parent_audit, OBSERVER.audit)
        self.assert_unproved(value)

    def test_02_exact_origin_operation_backend_observer_epochs(self):
        for changed in (replace(ORIGIN, operation=b"c"*32), replace(ORIGIN, backend=b"c"*32),
                        replace(ORIGIN, observer_epoch=8), replace(ORIGIN, observer=replace(OBSERVER, pidversion=71))):
            with self.assertRaises(ValueError):
                decode(frame(origin=changed), ORIGIN)

    def test_03_version_event_proof_reserved_and_canonical_unused_fields(self):
        for bad in (frame(version=4), frame(version=6), frame(kind=5), frame(proof=1),
                    frame(reserved=1), frame(kind=1, status=9), frame(file=FILE),
                    frame(kind=3, related=CHILD), frame(kind=4, related=CHILD, file=FILE)):
            with self.assertRaises(ValueError):
                decode(bad, ORIGIN)
        bad = bytearray(frame()); bad[0] = 0
        with self.assertRaises(ValueError):
            decode(bytes(bad), ORIGIN)

    def test_04_fork_parent_execution_is_not_parent_birth_or_enrollment(self):
        mapped = fork_fields(decode(frame(), ORIGIN))
        self.assertEqual(mapped["mapping"], "MATCHING_FIELDS_ONLY")
        self.assertIsNone(mapped["parent_birth_from_token"])
        self.assertIsNone(mapped["logical_child_epoch"])
        self.assertFalse(mapped["enrollment_qualified"])
        for child in (replace(CHILD, parent_audit=b"x"*32), replace(CHILD, parent_pidversion=999),
                      replace(CHILD, parent_pid=123), replace(CHILD, birth_seconds=1),
                      replace(CHILD, pid=ACTOR.pid)):
            mapped = fork_fields(decode(frame(related=child), ORIGIN))
            self.assertEqual(mapped["mapping"], "UNRESOLVED_PARENT_OR_BIRTH")
            self.assertFalse(mapped["enrollment_qualified"])

    def test_05_exec_pair_preserves_birth_and_never_copies_native_epoch(self):
        value = decode(frame(kind=2, related=POST), ORIGIN)
        mapped = logical_exec_step(value, PriorExecution(ORIGIN, ACTOR, 3))
        self.assertEqual(mapped["birth"], ACTOR.birth)
        self.assertEqual(mapped["pre_native_pidversion"], 70)
        self.assertEqual(mapped["post_native_pidversion"], -5)
        self.assertEqual(mapped["logical_epoch_from_supplied_prior"], 4)
        self.assertFalse(mapped["coverage_qualified"])
        self.assertEqual(value.related.euid, 502)
        self.assertEqual(value.related.egid, 503)
        for prior, epoch in ((replace(ACTOR, pidversion=69), 3), (ACTOR, 0), (ACTOR, True), (ACTOR, 2**63-1)):
            with self.assertRaises(ValueError):
                logical_exec_step(value, PriorExecution(ORIGIN, prior, epoch))
        for origin in (replace(ORIGIN, operation=b"x"*32), replace(ORIGIN, backend=b"x"*32),
                       replace(ORIGIN, observer_epoch=8), replace(ORIGIN, observer=replace(OBSERVER, pidversion=71))):
            with self.assertRaises(ValueError):
                logical_exec_step(value, PriorExecution(origin, ACTOR, 3))
        for post in (ACTOR, replace(POST, audit=ACTOR.audit), replace(POST, pidversion=70),
                     replace(POST, birth_seconds=200), replace(POST, pid=900009)):
            with self.assertRaises(ValueError):
                decode(frame(kind=2, related=post), ORIGIN)

    def test_06_snapshot_transitions_have_no_coverage_or_lineage_inference(self):
        changed = replace(ACTOR, audit=b"x"*32, euid=502, egid=503,
                          ppid=1, parent_pid=1, parent_audit=b"y"*32, pgid=99, session=99)
        delta = snapshot_delta(ACTOR, changed)
        self.assertTrue(delta["credentials_changed"])
        self.assertTrue(delta["relationship_changed"])
        self.assertIsNone(delta["parent_birth"])
        self.assertFalse(delta["transition_mapping_qualified"])
        for new in (POST, replace(changed, birth_seconds=999), replace(changed, pid=999)):
            with self.assertRaises(ValueError):
                snapshot_delta(ACTOR, new)

    def test_07_exit_refuses_stop_continue_mixed_and_unknown_encodings(self):
        for status in (0, 255 << 8, 9, 9 | 0x80):
            value = decode(frame(kind=3, related=None, status=status), ORIGIN)
            self.assertEqual(value.wait_status, status)
            self.assert_unproved(value)
        for status in (0x7f, 0x117f, 0x137f, 0xffff, 0x80, 0x109, 32, -1, 2**31-1):
            with self.assertRaises(ValueError):
                decode(frame(kind=3, related=None, status=status), ORIGIN)

    def test_08_close_is_numeric_file_fact_not_matching_delivered_sentinel(self):
        for truncated in (0, 1):
            fields = (*FILE[:6], truncated, 1)
            value = decode(frame(kind=4, related=None, file=fields), ORIGIN)
            self.assertEqual(value.file.path_truncated, truncated)
            self.assertEqual(value.file.modified, 1)
            self.assert_unproved(value)
        for fields in ((1, 0, 100, 200, 0o100600, 1, 0, 0),
                       (1, 123, -1, 200, 0o100600, 1, 0, 0),
                       (1, 123, 100, 1000000000, 0o100600, 1, 0, 0),
                       (1, 123, 100, 200, 0o100600, 0, 0, 0),
                       (1, 123, 100, 200, 0o100600, 1, 2, 0)):
            with self.assertRaises(ValueError):
                decode(frame(kind=4, related=None, file=fields), ORIGIN)

    def test_09_malformed_processes_and_bounded_inert_input(self):
        for p in (replace(ACTOR, pid=0), replace(ACTOR, audit=bytes(32)),
                  replace(ACTOR, birth_microseconds=1000000), replace(ACTOR, pgid=0),
                  replace(ACTOR, original_ppid=-1)):
            with self.assertRaises(ValueError):
                decode(frame(actor=p), ORIGIN)
        for bad in (None, {}, bytearray(frame()), memoryview(frame()), b"x"*1000000, frame()[:-1], frame()+b"x"):
            with self.assertRaises(ValueError):
                decode(bad, ORIGIN)

    def test_10_origin_validation_does_not_invoke_nested_equality(self):
        class Trap:
            def __eq__(self, other):
                raise AssertionError("unvalidated equality executed")

        for origin in (replace(ORIGIN, operation=Trap()), replace(ORIGIN, observer_epoch=Trap()),
                       replace(ORIGIN, observer=replace(OBSERVER, pidversion=Trap())),
                       replace(ORIGIN, observer=replace(OBSERVER, audit=Trap()))):
            with self.assertRaises(ValueError):
                decode(frame(), origin)
        value = decode(frame(kind=2, related=POST), ORIGIN)
        with self.assertRaises(ValueError):
            logical_exec_step(replace(value, kind=Trap()), PriorExecution(ORIGIN, ACTOR, 3))
        with self.assertRaises(ValueError):
            logical_exec_step(value, PriorExecution(replace(ORIGIN, backend=Trap()), ACTOR, 3))

    def test_11_missing_genesis_cannot_be_replaced_by_supplied_frame(self):
        value = decode(frame(), ORIGIN)
        self.assert_unproved(value)
        with self.assertRaises(UnsupportedGenesis):
            require_enrollment()
        # Successful field parsing cannot change the unsupported enrollment path.
        decode(frame(kind=2, related=POST), ORIGIN)
        with self.assertRaises(UnsupportedGenesis):
            require_enrollment()

    def test_12_sequence_values_preserved_without_coverage_claim(self):
        for global_seq, type_seq in ((0, 0), (100, 20), (2**64-1, 2**64-1)):
            value = decode(frame(global_seq=global_seq, type_seq=type_seq), ORIGIN)
            self.assertEqual((value.global_seq, value.type_seq), (global_seq, type_seq))
            self.assert_unproved(value)
        # Stateless decoding intentionally supplies no ordering, gap, queue or
        # drain claim, and cannot reset the accepted model's immutable latch.
        self.assertEqual(decode(frame(global_seq=1), ORIGIN).global_seq, 1)


if __name__ == "__main__":
    unittest.main()
