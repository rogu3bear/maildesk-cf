"""Fresh disposable source directories only; no Git init, CI or native process API."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import prospective_source as source


def blob(name, mode, data):
    oid = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
    return name, mode, oid, data


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="prospective-source-")
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name).resolve()
        self.mapping = source.generation(self.repo, "fixture-1", "a"*64, "b"*64, "c"*64)
        self.blobs = [blob("src/a.txt", "100644", b"fixture\n"), blob("run.sh", "100755", b"#!/bin/sh\n"),
                      blob("link", "120000", b"src/a.txt")]
        self.candidate = {"head": "d"*40, "tree": source.tree_id([
            {"path": n, "mode": m, "oid": o} for n, m, o, _ in self.blobs]), "dirty": False}

    def create(self):
        self.digest = source.export_source(self.mapping, self.candidate, self.blobs)
        self.root = Path(self.mapping["source_root"])
        return source.verify(self.root, self.mapping["manifest"], self.digest)

    def test_modes_symlinks_bytes_and_candidate_join_without_git_checkout(self):
        value = self.create()
        self.assertEqual(value["candidate"], self.candidate)
        self.assertEqual((self.root/"run.sh").stat().st_mode & 0o777, 0o755)
        self.assertEqual(os.readlink(self.root/"link"), "src/a.txt")
        self.assertFalse((self.root/".git").exists())
        self.assertEqual(len(value["entries"]), 3)
        self.assertFalse(value["mapping"]["immutable_tested_input"])

    def test_mapping_retains_home_resource_and_relative_roots(self):
        self.assertEqual(self.mapping["HOME"], {"origin":"original_parent", "value_sha256":"a"*64, "rewrite":False})
        self.assertEqual(self.mapping["minimum_growth_gb"], 12)
        self.assertEqual(self.mapping["source_root"], self.mapping["generation"]+"/input/source")
        self.assertEqual(self.mapping["relative_outputs"]["target"], self.mapping["generation"]+"/output/target")
        self.assertEqual(self.mapping["relative_outputs"]["var/cargo-tools"], self.mapping["generation"]+"/output/cargo-tools")
        self.assertEqual(self.mapping["relative_outputs"][".wrangler"], self.mapping["generation"]+"/output/wrangler")
        self.assertEqual(self.mapping["relative_outputs"]["build"], self.mapping["generation"]+"/output/build/products")
        self.assertEqual(self.mapping["presentation"]["kind"], "explicit_untracked_relative_symlinks")
        self.assertEqual(self.mapping["resource_request_sha256"], "b"*64)
        self.assertIn("macOS HOME/Library", self.mapping["unmapped"][0])

    def test_fresh_generation_cannot_be_reused_even_after_source_change(self):
        self.create()
        with self.assertRaises(FileExistsError):
            source.export_source(self.mapping, self.candidate, self.blobs)
        self.assertTrue((self.root/"src/a.txt").exists())

    def test_changed_bytes_mode_missing_file_or_untracked_source_refused(self):
        self.create()
        p = self.root/"src/a.txt"
        for change, restore in ((lambda:p.write_bytes(b"changed"), lambda:p.write_bytes(b"fixture\n")),
                                (lambda:p.chmod(0o755), lambda:p.chmod(0o644)),
                                (lambda:p.unlink(), lambda:p.write_bytes(b"fixture\n")),
                                (lambda:(self.root/"extra").write_text("x"), lambda:(self.root/"extra").unlink())):
            change()
            with self.assertRaises((ValueError, FileNotFoundError)):
                source.verify(self.root, self.mapping["manifest"], self.digest)
            restore()
        source.verify(self.root, self.mapping["manifest"], self.digest)

    def test_presentation_writes_reach_exact_physical_outputs_without_changing_source(self):
        self.create()
        physical = Path(self.mapping["relative_outputs"]["target"])
        (self.root/"target/output").write_text("generated")
        self.assertEqual((physical/"output").read_text(), "generated")
        self.assertEqual((self.root/"var/cargo-tools").resolve(), Path(self.mapping["relative_outputs"]["var/cargo-tools"]))
        self.assertNotEqual((self.root/"var").resolve(), Path(self.mapping["proof"]))
        source.verify(self.root, self.mapping["manifest"], self.digest)
        (self.root/"target").unlink()
        (self.root/"target").symlink_to(self.repo)
        with self.assertRaisesRegex(ValueError, "presentation changed"):
            source.verify(self.root, self.mapping["manifest"], self.digest)
        (self.root/"target").unlink()
        alias = next(a for a in self.mapping["presentation"]["bindings"] if a["path"] == "target")
        (self.root/"target").symlink_to(alias["link_text"])
        (self.root/"link").unlink(); (self.root/"link").symlink_to("run.sh")
        with self.assertRaisesRegex(ValueError, "bytes changed"):
            source.verify(self.root, self.mapping["manifest"], self.digest)

    def test_presentation_missing_alias_or_wrong_internal_target_refused(self):
        self.create()
        alias = self.root/"var/cargo-tools"
        alias.unlink(); alias.symlink_to(Path(self.mapping["relative_outputs"]["build"]))
        with self.assertRaisesRegex(ValueError,"presentation changed"):
            source.verify(self.root,self.mapping["manifest"],self.digest)

    def test_missing_or_wrong_manifest_never_becomes_gitless_pass(self):
        self.create()
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            source.verify(self.root, self.mapping["manifest"], "0"*64)
        Path(self.mapping["manifest"]).unlink()
        with self.assertRaises(FileNotFoundError):
            source.verify(self.root, self.mapping["manifest"], self.digest)

    def test_wrong_tree_private_profile_or_changed_mapping_refused(self):
        with self.assertRaisesRegex(ValueError, "tree mismatch"):
            source.export_source(self.mapping, {**self.candidate,"tree":"e"*40}, self.blobs)
        for profile in ("private_ci", "provider_import", "public_source_qualification"):
            with self.assertRaisesRegex(ValueError, "profiles unsupported"):
                source.export_source({**self.mapping,"profile":profile}, self.candidate, self.blobs)
        changed = json.loads(json.dumps(self.mapping)); changed["environment_mapping"]["CARGO_HOME"] = "/example/shared"
        with self.assertRaisesRegex(ValueError, "mapping/candidate"):
            source.export_source(changed, self.candidate, self.blobs)

    def test_path_escape_output_collision_gitlink_or_duplicate_refused(self):
        for entry in (blob("../outside", "100644", b"x"), blob(".git/config", "100644", b"x"),
                      blob("target/a", "100644", b"x"), blob("submodule", "160000", b"x"), self.blobs[0]):
            with self.assertRaises(ValueError):
                source.export_source(self.mapping, self.candidate, self.blobs+[entry])
        for operation in ("../spent", "", "with/slash"):
            with self.assertRaises(ValueError):
                source.generation(self.repo, operation, "a"*64, "b"*64, "c"*64)

    def test_unsafe_symlink_or_ancestor_collision_refused_without_creating_generation(self):
        for extra in (blob("outside", "120000", b"../../outside"),
                      blob("outside", "120000", b"/example/outside"),
                      blob("src", "100644", b"file")):
            entries = self.blobs+[extra]
            c = {**self.candidate,"tree":source.tree_id([{"path":n,"mode":m,"oid":o} for n,m,o,_ in entries])}
            with self.assertRaises(ValueError):
                source.export_source(self.mapping,c,entries)
            self.assertFalse(Path(self.mapping["generation"]).exists())

    def test_redirected_generation_parent_refused(self):
        (self.repo/"var").symlink_to(self.repo)
        with self.assertRaisesRegex(ValueError, "parent redirected"):
            source.export_source(self.mapping, self.candidate, self.blobs)

    def test_capture_uses_git_blob_bytes_not_worktree_or_archive_filters(self):
        # Synthetic command seam: no Git creation or external Git execution.
        tree = self.candidate["tree"]
        def read(repo, *args):
            if args == ("rev-parse", "--show-toplevel"): return str(self.repo).encode()+b"\n"
            if args == ("rev-parse", "HEAD"): return b"d"*40+b"\n"
            if args == ("rev-parse", "d"*40+"^{tree}"): return tree.encode()+b"\n"
            if args == ("rev-parse", "HEAD^{tree}"):
                raise AssertionError("moving HEAD must not select the tree")
            if args[0] == "status": return b""
            if args[0] == "ls-tree":
                return b"".join(f"{m} blob {o}\t{n}".encode()+b"\0" for n,m,o,_ in self.blobs)
            if args[0] == "cat-file": return next(b for _,_,o,b in self.blobs if o==args[2])
            raise AssertionError(args)
        with mock.patch.object(source,"command",side_effect=read) as calls:
            candidate, blobs = source.capture(self.repo)
        self.assertEqual(candidate,self.candidate); self.assertEqual(blobs,self.blobs)
        self.assertIn(mock.call(self.repo,"rev-parse","d"*40+"^{tree}"),calls.call_args_list)
        with mock.patch.object(source,"command",side_effect=lambda r,*a: b" M dirty\n" if a[0]=="status" else read(r,*a)):
            with self.assertRaisesRegex(ValueError,"clean committed"):
                source.capture(self.repo)

    def test_git_ambient_override_is_rejected_not_scrubbed(self):
        with mock.patch.dict(os.environ,{"GIT_DIR":"/example/foreign"}):
            with self.assertRaisesRegex(ValueError,"ambient Git override"):
                source.command(self.repo,"rev-parse","HEAD")

    def test_mutable_negative_fixture_preserves_original_and_always_reports_dirty(self):
        self.create()
        dest=Path(self.mapping["relative_outputs"]["var"])/"test-sources/case-1"
        fixture=source.copy_test_fixture(self.root,self.mapping["manifest"],self.digest,dest)
        copied=Path(fixture["root"])
        observation=source.observe_test_fixture(copied,fixture["manifest"],fixture["sha256"])
        self.assertTrue(observation["candidate"]["dirty"])
        (copied/"src/a.txt").write_text("negative case")
        (copied/"config").mkdir();(copied/"config/negative.local.json").write_text("{}")
        observation=source.observe_test_fixture(copied,fixture["manifest"],fixture["sha256"])
        self.assertTrue(observation["test_fixture"])
        self.assertEqual((self.root/"src/a.txt").read_bytes(),b"fixture\n")
        source.verify(self.root,self.mapping["manifest"],self.digest)
        with self.assertRaises(ValueError):
            source.copy_test_fixture(self.root,self.mapping["manifest"],self.digest,self.repo/"outside-fixture")

    def test_original_lease_descriptors_validated_and_forwarded_without_reopen(self):
        # Pure injected child-call observations, not an installed capability pass.
        status=json.dumps({"schema":"disk-guard.inheritance-status.v1","status":"VALID","pass_fds":[42]}).encode()
        with mock.patch.dict(os.environ,{"DISK_GUARD_RESERVATION":"fixture-token"}), mock.patch.object(
                source.subprocess,"check_output",side_effect=[status,b"fixture-git"]) as calls:
            self.assertEqual(source.command(self.repo,"rev-parse","HEAD",pass_fds=(42,)),b"fixture-git")
        self.assertEqual(len(calls.call_args_list),2)
        self.assertTrue(all(c.kwargs["pass_fds"]==(42,) for c in calls.call_args_list))
        with mock.patch.dict(os.environ,{"DISK_GUARD_RESERVATION":"fixture-token"}), mock.patch.object(
                source.subprocess,"check_output",return_value=b'{"status":"UNKNOWN"}') as calls:
            with self.assertRaisesRegex(ValueError,"did not validate"):
                source.command(self.repo,"rev-parse","HEAD",pass_fds=(42,))
        self.assertEqual(calls.call_count,1)


if __name__ == "__main__":
    unittest.main()
