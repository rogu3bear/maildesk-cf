"""Coverage qualification is read-only; these controls never load the provider."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import build_cache_retirement as cache
import build_readers as readers

HEADER = "p987654\ncfixture\n"
FILE = "f3\ntREG\nD123\ni45\nn/unrelated\n"
MOUNT = "/Volumes/backup"
WARNING = ("lsof: WARNING: can't stat() smbfs file system " + MOUNT + "\n"
           '      Output information may be incomplete.\n'
           '      assuming "dev=7fffff10" from mount table\n')


class ReaderCoverageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="maildesk-reader-control-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.mounts = [(MOUNT, "smbfs", 0x7fffff10, 7)]

    def observe(self, stdout=HEADER + FILE, stderr="", code=0, mounts=None):
        result = subprocess.CompletedProcess([], code, stdout, stderr)
        with mock.patch.object(readers.subprocess, "run", return_value=result), mock.patch.object(
                readers, "darwin_mounts", return_value=self.mounts if mounts is None else mounts):
            return cache.open_users(self.root, {})

    def test_four_reported_unknown_coverage_counterexamples_refuse(self):
        for stdout, stderr in [("", ""), (HEADER + "f3\n", ""),
                (HEADER + "fNOFD\nn/opaque (Permission denied)\n", ""),
                (HEADER + FILE, WARNING + "unclassified coverage warning\n")]:
            with self.subTest(stdout=stdout, stderr=stderr), self.assertRaises(readers.CoverageError):
                self.observe(stdout, stderr)

    def test_complete_filesystem_record(self):
        self.assertEqual(self.observe()["status"], "QUALIFIED_NO_CONSUMERS")

    def test_complete_fileports_keep_full_identity_and_annotations(self):
        port = FILE.replace("f3", "ffp.")
        other = port.replace("/unrelated", "/other (fileport=0x123)")
        rows = readers.parse_records(HEADER + port + other)
        self.assertEqual([(r["f"], r["D"], r["i"], r["n"]) for r in rows],
                         [("fp.", "123", "45", "/unrelated"),
                          ("fp.", "123", "45", "/other (fileport=0x123)")])
        self.assertEqual(self.observe(HEADER + port + other)["files"], 2)

    def test_fileports_reject_incomplete_opaque_and_unknown_records(self):
        port = FILE.replace("f3", "ffp.")
        cases = [port.replace(field, "") for field in ("tREG\n", "D123\n", "i45\n", "n/unrelated\n")]
        cases += [port.replace("i45", "i0"), port.replace("D123", "D0"),
                  port.replace("n/unrelated", "nrelative"),
                  port.replace("n/unrelated", "n/opaque (Permission denied)"),
                  port.replace("tREG", "tunknown"), port + "xopaque\n",
                  port.replace("ffp.", "ffp"), port.replace("ffp.", "ffpX"),
                  port.replace("ffp.", "fNOFD"), port + port,
                  port + FILE[:-1]]
        for kind in readers.NON_FILESYSTEM_TYPES:
            cases.append("ffp.\nt" + kind + "\nn\n")
        for text in cases:
            with self.subTest(text=text), self.assertRaises(readers.CoverageError):
                self.observe(HEADER + text)

    def test_fileport_target_paths_and_hardlinks_remain_consumers(self):
        port = FILE.replace("f3", "ffp.")
        for text, files in [(port.replace("/unrelated", str(self.root / "file")), {}),
                            (port, {"file": {"device": 0x123, "inode": 45}})]:
            with self.subTest(text=text), mock.patch.object(readers.subprocess, "run", return_value=
                    subprocess.CompletedProcess([], 0, HEADER + text, "")), mock.patch.object(
                        readers, "darwin_mounts", return_value=[]):
                with self.assertRaisesRegex(RuntimeError, "hardlink consumer"):
                    cache.open_users(self.root, files)

    def test_annotated_fileport_to_root_directory_remains_a_consumer(self):
        info = self.root.stat()
        port = ("ffp.\ntDIR\nD" + format(info.st_dev, "x") + "\ni" + str(info.st_ino) +
                "\nn" + str(self.root) + " (fileport=0x123)\n")
        with self.assertRaisesRegex(RuntimeError, "hardlink consumer"):
            self.observe(HEADER + port)

    def test_fileport_does_not_relax_exit_status_or_warning_coverage(self):
        port = FILE.replace("f3", "ffp.")
        for code, warning in [(1, ""), (0, "permission denied\n"),
                              (0, WARNING + "unclassified coverage warning\n")]:
            with self.subTest(code=code, warning=warning), self.assertRaises(readers.CoverageError):
                self.observe(HEADER + port, warning, code)

    def test_supported_nonfilesystem_types_do_not_require_inode(self):
        names = {"unix": "->0x123", "IPv4": "*:443", "IPv6": "[::1]:443",
                 "PIPE": "", "KQUEUE": "count=0, state=0x8", "NPOLICY": "",
                 "NEXUS": "", "systm": "[ctl example id 2 unit 2]", "CHAN": "channel",
                 "key": "", "netlink": "ROUTE", "a_inode": "[eventpoll]"}
        self.assertEqual(set(names), readers.NON_FILESYSTEM_TYPES)
        for kind, name in names.items():
            with self.subTest(kind=kind):
                self.assertEqual(self.observe(HEADER + "f3\nt" + kind + "\nn" + name + "\n")["files"], 1)

    def test_named_fifo_preserves_unknown_device_and_valid_inode(self):
        fifo = FILE.replace("tREG", "tFIFO").replace("D123\n", "")
        row = readers.parse_records(HEADER + fifo)[0]
        self.assertEqual((row["t"], row["i"], row["n"]), ("FIFO", "45", "/unrelated"))
        self.assertNotIn("D", row)
        self.assertEqual(self.observe(HEADER + fifo)["device_unknown_fifo_records"], 1)

    def test_incomplete_fifo_and_other_filesystem_records_stay_held(self):
        fifo = FILE.replace("tREG", "tFIFO").replace("D123\n", "")
        cases = [fifo.replace("i45\n", ""), fifo.replace("i45", "i0"),
                 fifo.replace("i45", "iunknown"), fifo.replace("f3", "ffp."),
                 fifo.replace("f3", "fNOFD"), fifo.replace("/unrelated", "relative"),
                 fifo.replace("/unrelated", "/a/../unrelated"),
                 fifo.replace("/unrelated", "/a//unrelated"),
                 fifo.replace("/unrelated", "//unrelated"),
                 fifo.replace("/unrelated", "/opaque (Permission denied)"),
                 fifo.replace("/unrelated", "/opaque\tname"), fifo + "xopaque\n",
                 fifo.replace("tFIFO", "tREG"), fifo.replace("tFIFO", "tDIR"),
                 fifo.replace("tFIFO", "tLINK"), fifo.replace("tFIFO", "tunknown"),
                 fifo.replace("i45\n", "D0\ni45\n"),
                 fifo.replace("i45\n", "Dinvalid\ni45\n")]
        for text in cases:
            with self.subTest(text=text), self.assertRaises(readers.CoverageError):
                self.observe(HEADER + text)

    def test_device_unknown_fifo_blocks_every_target_inode_collision(self):
        fifo = FILE.replace("tREG", "tFIFO").replace("D123\n", "")
        # All inventory rows are checked, regardless of device or payload type.
        for device in (0x123, 0x456):
            for kind in (0o010000, 0o100000):
                files = {"retained": {"device": device, "inode": 45, "type": kind}}
                with self.subTest(device=device, kind=kind), mock.patch.object(readers.subprocess, "run", return_value=
                        subprocess.CompletedProcess([], 0, HEADER + fifo, "")), mock.patch.object(
                            readers, "darwin_mounts", return_value=[]):
                    with self.assertRaisesRegex(RuntimeError, "hardlink consumer"):
                        cache.open_users(self.root, files)

    def test_device_unknown_fifo_path_under_target_blocks_without_inode_match(self):
        fifo = FILE.replace("tREG", "tFIFO").replace("D123\n", "").replace(
            "/unrelated", str(self.root / "retained-pipe"))
        with self.assertRaisesRegex(RuntimeError, "hardlink consumer"):
            self.observe(HEADER + fifo)

    def test_complete_fifo_device_remains_exact_and_disjoint_inodes_qualify(self):
        fifo = FILE.replace("tREG", "tFIFO")
        files = {"retained": {"device": 0x456, "inode": 45}}
        for text, expected in [(fifo, 0), (fifo.replace("i45", "i46").replace("D123\n", ""), 1)]:
            with self.subTest(text=text), mock.patch.object(readers.subprocess, "run", return_value=
                    subprocess.CompletedProcess([], 0, HEADER + text, "")), mock.patch.object(
                        readers, "darwin_mounts", return_value=[]):
                self.assertEqual(cache.open_users(self.root, files)["device_unknown_fifo_records"], expected)

    def test_device_unknown_fifo_does_not_relax_frame_or_warning_coverage(self):
        fifo = FILE.replace("tREG", "tFIFO").replace("D123\n", "")
        for text, diagnostic, code in [(HEADER + fifo, "", 1),
                (HEADER + fifo, "permission denied\n", 0),
                (HEADER + fifo + FILE[:-1], "", 0), (HEADER + fifo + fifo, "", 0)]:
            with self.subTest(text=text, diagnostic=diagnostic, code=code), self.assertRaises(readers.CoverageError):
                self.observe(text, diagnostic, code)

    def test_opaque_nonfilesystem_names_refuse(self):
        for kind in readers.NON_FILESYSTEM_TYPES - {"PIPE", "NPOLICY", "NEXUS", "key"}:
            with self.subTest(kind=kind), self.assertRaises(readers.CoverageError):
                self.observe(HEADER + "f3\nt" + kind + "\nn\n")

    def test_unknown_missing_and_contradictory_fields_refuse(self):
        cases = [FILE.replace("tREG\n", ""), FILE.replace("D123\n", ""),
                 FILE.replace("i45\n", ""), FILE.replace("i45", "i0"),
                 FILE.replace("D123", "D0"), FILE.replace("tREG", "tunknown"),
                 FILE.replace("D123\n", "D123\nD124\n"), FILE + "xopaque\n",
                 FILE.replace("f3", "fNOFD"), FILE.replace("n/unrelated", "nPermission denied"),
                 FILE.replace("tREG", "tKQUEUE"), FILE.replace("n/unrelated", "nrelative")]
        for row in cases:
            with self.subTest(row=row), self.assertRaises(readers.CoverageError):
                self.observe(HEADER + row)

    def test_truncated_duplicate_and_incomplete_processes_refuse(self):
        for text in [HEADER, HEADER + FILE[:-1], HEADER + FILE + FILE,
                     HEADER + FILE + FILE.replace("n/unrelated", "n/other"),
                     HEADER + FILE + HEADER + FILE, "p987654\n" + FILE,
                     HEADER + FILE + "p987655\ncempty\n", HEADER + FILE + "\n"]:
            with self.subTest(text=text), self.assertRaises(readers.CoverageError):
                self.observe(text)

    def test_nonzero_status_refuses_even_with_valid_records(self):
        with self.assertRaises(readers.CoverageError):
            self.observe(code=1)

    def test_darwin_threads_may_share_a_complete_working_directory(self):
        directory = FILE.replace("f3", "ftwd").replace("tREG", "tDIR")
        with mock.patch.object(readers.sys, "platform", "darwin"):
            self.assertEqual(len(readers.parse_records(HEADER + directory * 4)), 4)
            with self.assertRaises(readers.CoverageError):
                readers.parse_records(HEADER + directory + directory.replace("i45\n", ""))
            with self.assertRaises(readers.CoverageError):
                readers.parse_records(HEADER + directory.replace("tDIR", "tREG"))
            with mock.patch.object(readers.subprocess, "run", return_value=subprocess.CompletedProcess(
                    [], 0, HEADER + directory.replace("/unrelated", str(self.root)) * 4, "")), mock.patch.object(
                    readers, "darwin_mounts", return_value=[]), self.assertRaisesRegex(RuntimeError, "hardlink consumer"):
                cache.open_users(self.root, {})

    def test_exact_distinct_nonoverlapping_smb_warning_qualifies(self):
        result = self.observe(stderr=WARNING)
        self.assertEqual(result["qualified_warnings"][0]["device"], 0x7fffff10)
        self.assertEqual(result["diagnostics"], WARNING)

    def test_unmounted_wrong_device_type_duplicate_and_mixed_warnings_refuse(self):
        cases = [(WARNING, []), (WARNING, [(MOUNT, "apfs", 0x7fffff10, 7)]),
                 (WARNING, [(MOUNT, "smbfs", 12, 7)]), (WARNING * 2, self.mounts),
                 (WARNING + "permission denied\n", self.mounts),
                 (WARNING.replace("assuming", "unknown"), self.mounts)]
        for diagnostic, mounts in cases:
            with self.subTest(diagnostic=diagnostic, mounts=mounts):
                with self.assertRaises(readers.CoverageError) as held:
                    self.observe(stderr=diagnostic, mounts=mounts)
                self.assertEqual(held.exception.details["diagnostics"], diagnostic)

    def test_overlapping_mount_alias_and_same_device_refuse(self):
        for mounts in [self.mounts + [(str(self.root), "smbfs", 0x7fffff10, 7)],
                       self.mounts + [(str(self.root.parent), "smbfs", 0x7fffff10, 7)]]:
            with self.subTest(mounts=mounts), self.assertRaises(readers.CoverageError):
                self.observe(stderr=WARNING, mounts=mounts)
        with self.assertRaises(readers.CoverageError):
            readers.qualify_warnings(WARNING, Path(MOUNT) / "target", {12}, self.mounts, self.mounts)
        with self.assertRaises(readers.CoverageError):
            readers.qualify_warnings(WARNING, self.root, {0x7fffff10}, self.mounts, self.mounts)

    def test_changed_mount_table_refuses(self):
        result = subprocess.CompletedProcess([], 0, HEADER + FILE, WARNING)
        with mock.patch.object(readers.subprocess, "run", return_value=result), mock.patch.object(
                readers, "darwin_mounts", side_effect=[self.mounts, []]), self.assertRaises(readers.CoverageError):
            cache.open_users(self.root, {})

    def test_target_path_hardlink_and_unix_socket_remain_consumers(self):
        for text, files in [(HEADER + FILE.replace("/unrelated", str(self.root / "file")), {}),
                            (HEADER + FILE, {"file": {"device": 0x123, "inode": 45}}),
                            (HEADER + "f3\ntunix\nn" + str(self.root / "socket") + "\n", {})]:
            with self.subTest(text=text), mock.patch.object(readers.subprocess, "run", return_value=
                    subprocess.CompletedProcess([], 0, text, "")), mock.patch.object(readers, "darwin_mounts", return_value=[]):
                with self.assertRaisesRegex(RuntimeError, "hardlink consumer"):
                    cache.open_users(self.root, files)

    def test_self_records_still_require_complete_coverage(self):
        with self.assertRaises(readers.CoverageError):
            self.observe("p" + str(os.getpid()) + "\ncself\nf3\n")


if __name__ == "__main__":
    unittest.main()
