"""Injected C/ctypes controls only: never prepare or invoke an OS observer."""
import copy
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import native_terminal_watch as watch
import source_qualification as qualification
from build_cache_retirement import inherited_fds


class FixtureTransport:
    def __init__(self, lib, artifact):
        self.lib = lib
        self.operation = hashlib.sha256(b"individual synthetic control operation").digest()
        self.backend = hashlib.sha256(artifact.read_bytes()).digest()
        error = ctypes.c_int()
        self.context = lib.fx_create(self.operation, self.backend, 16, ctypes.byref(error))
        if not self.context or error.value:
            raise RuntimeError("Fixture context creation failed")
        self.binding = {"operation": self.operation, "backend": self.backend, "ABI": {
            "version": lib.mw_version(), "receipt_bytes": lib.mw_receipt_size(),
            "sample_bytes": lib.mw_sample_size(), "kernel_bytes": lib.mw_kernel_size(),
            "rejection_bytes": lib.mw_rejection_size(), "rejection_limit": lib.mw_rejection_limit(),
            "exit_flag": lib.mw_exit_flag()}}

    def register(self, expected):
        out = watch.Receipt()
        code = self.lib.mw_register(self.context, ctypes.byref(expected), ctypes.byref(out))
        self.last_receipt = out
        return code, out

    def poll(self): return self.lib.mw_poll(self.context)

    def lookup(self, token):
        out = watch.Receipt()
        return self.lib.mw_lookup(self.context, token, ctypes.byref(out)), out

    def rejections(self):
        rows = (watch.Rejection * 1)(); count = ctypes.c_size_t()
        code = self.lib.mw_rejections(self.context, rows, 1, ctypes.byref(count))
        return code, list(rows[:count.value])

    def close(self):
        result = self.lib.mw_close(self.context)
        self.lib.mw_destroy(self.context)
        self.context = None
        return result


@unittest.skipUnless(sys.platform == "darwin", "SDK-compiled injected fixture")
class WatchPrototypeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Retain the compiled fixture and compiler streams in the admitted lane.
        cls.lane = Path(tempfile.mkdtemp(prefix="maildesk-injected-watch-"))
        cls.artifact = cls.lane / "fixture.dylib"
        command = ["disk-guard", "run", "--budget-gb", "0.05", "--volume", str(cls.lane),
                   "--volume", "/private/tmp", "--build-lane", str(cls.lane), "--",
                   "/usr/bin/xcrun", "clang", "-v", "-MD", "-MF", str(cls.lane / "fixture.d"),
                   "-std=c11", "-Wall", "-Wextra", "-Werror", "-dynamiclib",
                   str(Path(__file__).with_name("terminal_watch_fixture.c")), "-o", str(cls.artifact)]
        fds = tuple(inherited_fds(os.environ))
        explain = [command[0], "explain", "--format", "text", *command[2:]]
        admission = subprocess.run(explain, capture_output=True, text=True, pass_fds=fds)
        (cls.lane / "admission.stdout").write_text(admission.stdout)
        (cls.lane / "admission.stderr").write_text(admission.stderr)
        (cls.lane / "admission.json").write_text(json.dumps({"command": explain, "exit": admission.returncode}) + "\n")
        if admission.returncode or not admission.stdout.startswith("CAN RUN"):
            raise RuntimeError("Injected compiler admission held: " + admission.stdout + admission.stderr)
        result = subprocess.run(command, capture_output=True, text=True, pass_fds=fds)
        (cls.lane / "compile.stdout").write_text(result.stdout)
        (cls.lane / "compile.stderr").write_text(result.stderr)
        (cls.lane / "compile.json").write_text(json.dumps({"command": command, "exit": result.returncode}) + "\n")
        if result.returncode:
            raise RuntimeError("Injected watch compilation failed: " + result.stderr)
        print("retained injected watch fixture: " + str(cls.lane), file=sys.stderr)
        lib = cls.lib = ctypes.CDLL(str(cls.artifact))
        lib.fx_create.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_int)]
        lib.fx_create.restype = ctypes.c_void_p
        lib.fx_expected.restype = watch.Sample
        for name in ("mw_receipt_size", "mw_sample_size", "mw_kernel_size", "mw_rejection_size", "mw_rejection_limit"):
            getattr(lib, name).restype = ctypes.c_size_t
        for name in ("mw_version", "mw_exit_flag"):
            getattr(lib, name).restype = ctypes.c_uint32
        lib.mw_register.argtypes = [ctypes.c_void_p, ctypes.POINTER(watch.Sample), ctypes.POINTER(watch.Receipt)]
        lib.mw_lookup.argtypes = [ctypes.c_void_p, watch.Token, ctypes.POINTER(watch.Receipt)]
        lib.mw_rejections.argtypes = [ctypes.c_void_p, ctypes.POINTER(watch.Rejection), ctypes.c_size_t,
                                     ctypes.POINTER(ctypes.c_size_t)]
        for name in ("mw_poll", "mw_close", "mw_destroy", "mw_error"):
            getattr(lib, name).argtypes = [ctypes.c_void_p]

    def setUp(self):
        self.lib.fx_reset()
        self.transport = FixtureTransport(self.lib, self.artifact)
        self.client = watch.WatchPrototype(self.transport)
        self.addCleanup(self.cleanup)

    def cleanup(self):
        if self.transport.context: self.transport.close()

    def registered(self):
        return self.client.register(self.lib.fx_expected())

    def terminal(self):
        self.registered(); self.lib.fx_exit()
        return self.client.poll()

    def test_default_has_no_loader_or_activation(self):
        with self.assertRaisesRegex(RuntimeError, "Dormant"):
            watch.WatchPrototype()
        self.assertFalse(hasattr(watch, "prepare"))
        self.assertFalse(hasattr(watch, "run"))

    def test_zero_poll_and_registration_receipt_are_pending(self):
        initial = self.registered()
        self.assertEqual(initial["state"], "pending")
        self.assertEqual(self.client.poll()["watches"][0]["state"], "pending")
        self.assertEqual(self.lib.fx_reads(), 2)

    def test_registered_exit_is_individual_and_never_reads_changed_uid(self):
        initial = self.registered()
        self.lib.fx_uid(0); self.lib.fx_exit()
        evidence = self.client.poll()
        self.assertEqual(self.lib.fx_reads(), 2)
        self.assertEqual(evidence["watches"][0]["state"], "terminal")
        self.assertEqual(evidence["watches"][0]["token"], initial["token"])
        for key in ("settlement_qualified", "host_qualified", "containment_qualified"):
            self.assertIs(evidence[key], False)
        self.assertNotIn("status", evidence)

    def test_returned_evidence_cannot_mutate_history(self):
        r = self.registered(); r["expected"]["uid"] = 0
        evidence = self.client.evidence(); evidence["watches"].clear()
        self.assertEqual(self.client.evidence()["watches"][0]["expected"]["uid"], 501)

    def test_post_uid_drift_stays_unknown_and_retains_raw_c_diagnostic(self):
        self.lib.fx_uid(0)
        with self.assertRaisesRegex(RuntimeError, "registration failed"):
            self.registered()
        self.assertIsNotNone(self.client.evidence()["error"])
        self.assertEqual(self.lib.mw_error(self.transport.context), errno.ESTALE)
        self.assertEqual(self.transport.last_receipt.post.uid, 0)
        self.assertEqual(self.transport.last_receipt.post.ppid, 1)
        self.assertEqual(self.transport.last_receipt.post.pgid, 1234)
        # A subsequent successful fixture response cannot erase the error.
        self.lib.fx_uid(501)
        with self.assertRaises(RuntimeError): self.registered()
        self.assertEqual(self.lib.fx_reads(), 2)

    def test_poll_loss_is_sticky_without_fallback(self):
        self.registered(); self.lib.fx_poll_error(errno.EBADF)
        with self.assertRaisesRegex(RuntimeError, "poll failed"):
            self.client.poll()
        self.lib.fx_poll_error(0); self.lib.fx_exit()
        with self.assertRaises(RuntimeError): self.client.poll()
        self.assertEqual(self.lib.fx_reads(), 2)

    def test_transport_exception_is_sticky(self):
        self.registered()
        with mock.patch.object(self.transport, "poll", side_effect=OSError("lost descriptor")):
            with self.assertRaisesRegex(RuntimeError, "transport lost"): self.client.poll()
        with self.assertRaises(RuntimeError): self.client.poll()
        self.assertEqual(self.client.evidence()["state"], "unknown")

    def test_zero_poll_cannot_introduce_new_terminal_evidence(self):
        self.registered(); self.lib.fx_exit()
        self.assertEqual(self.transport.poll(), 1)
        with mock.patch.object(self.transport, "poll", return_value=0):
            with self.assertRaisesRegex(RuntimeError, "Poll count"):
                self.client.poll()

    def test_admission_evidence_is_immutable(self):
        self.registered()
        token = next(iter(self.client.receipts))
        _, receipt = self.transport.lookup(watch.Token(*token))
        receipt.pre.ppid += 1
        with self.assertRaisesRegex(RuntimeError, "admission evidence changed"):
            self.client._decode(receipt)
    def test_terminal_evidence_is_immutable(self):
        self.terminal()
        token = next(iter(self.client.receipts))
        _, receipt = self.transport.lookup(watch.Token(*token))
        receipt.terminal_order += 1
        with self.assertRaisesRegex(RuntimeError, "Terminal watch evidence changed"):
            self.client._decode(receipt)

    def test_rejected_duplicate_preserves_terminal_and_exposes_raw_diagnostic(self):
        accepted = self.terminal()["watches"][0]
        self.lib.fx_bad_event(1)
        with self.assertRaisesRegex(RuntimeError, "poll failed"): self.client.poll()
        evidence = self.client.evidence()
        self.assertEqual(evidence["watches"], [accepted])
        self.assertEqual(evidence["state"], "unknown")
        self.assertFalse(evidence["settlement_qualified"])
        self.assertIsNone(evidence["diagnostic_error"])
        self.assertEqual(len(evidence["rejected_events"]), 1)
        rejected = evidence["rejected_events"][0]
        self.assertEqual(rejected["raw"]["data"], 17)
        self.assertGreater(rejected["order"], accepted["order"][3])
        self.assertEqual((rejected["stage"], rejected["error"]), (7, errno.EPROTO))
        evidence["rejected_events"].clear()
        self.assertEqual(len(self.client.evidence()["rejected_events"]), 1)

    def test_c_terminal_survives_rejection_before_python_consumes_it(self):
        accepted = self.registered(); token = watch.Token(*accepted["token"])
        self.lib.fx_exit(); self.assertEqual(self.transport.poll(), 1)
        _, before = self.transport.lookup(token)
        self.lib.fx_bad_event(1)
        with self.assertRaises(RuntimeError): self.client.poll()
        _, after = self.transport.lookup(token)
        self.assertEqual(bytes(before), bytes(after))
        self.assertEqual(after.state, watch.TERMINAL)
        self.assertEqual(self.client.evidence()["watches"][0]["state"], "pending")
        self.assertEqual(len(self.client.evidence()["rejected_events"]), 1)

    def test_unknown_token_keeps_rejected_raw_output_and_admission(self):
        accepted = self.registered(); token = watch.Token(*accepted["token"])
        _, before = self.transport.lookup(token)
        self.lib.fx_exit(); self.lib.fx_bad_event(2)
        with self.assertRaises(RuntimeError): self.client.poll()
        _, after = self.transport.lookup(token)
        self.assertEqual(bytes(before), bytes(after))
        rejected = self.client.evidence()["rejected_events"][0]
        self.assertEqual((rejected["raw"]["token"], rejected["raw"]["ident"]), (0, 1234))
        self.assertEqual((rejected["stage"], rejected["native_result"], rejected["native_errno"]), (9, 1, 0))

    def test_pending_teardown_is_unknown_and_does_not_end_target(self):
        self.registered()
        evidence = self.client.close()
        self.assertEqual(evidence["state"], "unknown")
        self.assertEqual(evidence["watches"][0]["state"], "pending")
        with self.assertRaises(RuntimeError): self.client.poll()

    def test_terminal_teardown_preserves_independent_limits(self):
        self.terminal(); evidence = self.client.close()
        self.assertIsNone(evidence["error"])
        self.assertFalse(evidence["settlement_qualified"])

    def test_abi_binding_rejects_missing_and_changed_contract(self):
        for key, value in (("version", 1), ("version", 5), ("receipt_bytes", 1), ("sample_bytes", 0),
                           ("rejection_bytes", 0), ("rejection_limit", 2),
                           ("kernel_bytes", 0), ("exit_flag", 3)):
            binding = copy.deepcopy(self.transport.binding)
            binding["ABI"][key] = value
            with mock.patch.object(self.transport, "binding", binding):
                with self.assertRaisesRegex(RuntimeError, "ABI"):
                    watch.WatchPrototype(self.transport)
        self.transport.binding["backend"] = b"x" * 32
        with self.assertRaisesRegex(RuntimeError, "binding changed"): self.registered()

    def test_receipt_decoder_rejects_forged_context_flags_partial_and_regression(self):
        self.registered()
        token = next(iter(self.client.receipts))
        _, base = self.transport.lookup(watch.Token(*token))
        mutations = [lambda r: setattr(r.token, "context", r.token.context + 1),
                     lambda r: r.operation.__setitem__(0, r.operation[0] ^ 1),
                     lambda r: r.backend.__setitem__(0, r.backend[0] ^ 1),
                     lambda r: setattr(r, "pre_bytes", 1), lambda r: setattr(r, "post_order", r.arm_order),
                     lambda r: setattr(r.arm, "data", errno.EPERM), lambda r: setattr(r.arm, "flags", 0x8000),
                     lambda r: setattr(r.post, "uid", 0), lambda r: setattr(r, "admitted", 0),
                     lambda r: setattr(r, "state", watch.UNKNOWN), lambda r: setattr(r.terminal, "fflags", 0x80000000)]
        for mutate in mutations:
            client = watch.WatchPrototype(self.transport); client.context = token[0]
            receipt = watch.Receipt.from_buffer_copy(bytes(base)); mutate(receipt)
            with self.subTest(mutation=mutations.index(mutate)), self.assertRaises(RuntimeError):
                client._decode(receipt)
        self.lib.fx_exit(); self.client.poll()
        with self.assertRaisesRegex(RuntimeError, "regressed"): self.client._decode(base)

    def test_terminal_watch_cannot_discharge_any_existing_settlement_gate(self):
        individual = self.terminal()
        head = "a" * 40
        operation = {"source": {"head": head, "status": ""}, "command": ["bash", "scripts/ci.sh"],
                     "consumer_profile": "ci", "retained_qualification": True,
                     "finalizer_sha256": {"native_processes.py": "b"*64, "native_processes.c": "c"*64}}
        settled = {"status": "SETTLED", "command_exit": 0, "errors": [], "live_generations": [],
                   "exact_reservation_released": True, "launch_acknowledged": True,
                   "owner_outside_reservation": True, "stream_eof": ["stdout", "stderr"],
                   "native_state_schema": "maildesk-native-state/v2", "pending_exits": [],
                   "exit_transition_history": [], "pending_relationships": [], "relationship_transition_history": [],
                   "native_reader": {"source": {"sha256": "c"*64}, "ABI": {"version": 5, "exiting_flag": 8192,
                       "record_bytes": 184, "diagnostic_bytes": 424, "kernel_record_bytes": 648}}}
        self.assertTrue(qualification.check_run_receipts(operation, settled, {"exit": 0}, head))
        cases = {"errors": ["population/containment UNKNOWN"], "live_generations": [{"pid": 1234}],
                 "pending_exits": [{"pid": 1234}], "pending_relationships": [{"pid": 1234}],
                 "launch_acknowledged": False, "stream_eof": ["stdout"], "exact_reservation_released": False,
                 "owner_outside_reservation": False, "command_exit": 1}
        for key, value in cases.items():
            candidate = {**settled, key: value, "individual_terminal_watch": individual}
            with self.subTest(gate=key):
                self.assertFalse(qualification.check_run_receipts(operation, candidate, {"exit": 0}, head))
        self.assertFalse(qualification.check_run_receipts(operation, individual, {"exit": 0}, head))
        for version in (1, 6):
            candidate = copy.deepcopy(settled)
            candidate["native_reader"]["ABI"]["version"] = version
            candidate["individual_terminal_watch"] = individual
            self.assertFalse(qualification.check_run_receipts(operation, candidate, {"exit": 0}, head))


if __name__ == "__main__": unittest.main()
