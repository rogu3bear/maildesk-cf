"""Retained external product fixtures; no real repository/provider/native query."""
import hashlib
import os
from pathlib import Path
import stat
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import build_cache_retirement as cache


class ExternalProductsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="external-product-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name).resolve()
        patch = mock.patch.object(cache, "provider", side_effect=AssertionError("provider must not load"))
        patch.start(); self.addCleanup(patch.stop)

    def test_absent_products_leave_existing_empty_mapping(self):
        self.assertEqual(cache.external_products(self.repo), {})

    def test_existing_directory_contents_keep_exact_original_mapping(self):
        directory = self.repo / "build"
        (directory / "nested").mkdir(parents=True)
        (directory / "nested/product").write_bytes(b"fixture product")
        (directory / "link").symlink_to("nested/product")
        files, _ = cache.inventory(directory)
        expected = {str(directory / n): value for n, value in cache.contents(directory, files).items()}
        self.assertEqual(cache.external_products(self.repo), expected)
        self.assertEqual(expected[str(directory / "link")], "nested/product")

    def test_regular_executable_and_regular_generated_file_are_hashed_retained(self):
        build = self.repo / "build"
        build.write_bytes(b"#!/bin/sh\n# fixture only, never executed\n")
        build.chmod(0o755)
        generated = self.repo / "generated"
        generated.write_bytes(b"fixture generated product\0")
        before = {p: (p.read_bytes(), p.lstat()) for p in (build, generated)}
        result = cache.external_products(self.repo)
        self.assertEqual(result, {str(p): hashlib.sha256(raw).hexdigest() for p, (raw, _) in before.items()})
        for p, (raw, value) in before.items():
            self.assertEqual(p.read_bytes(), raw)
            self.assertEqual((p.lstat().st_dev, p.lstat().st_ino, p.lstat().st_mode),
                             (value.st_dev, value.st_ino, value.st_mode))

    def test_regular_and_directory_products_can_coexist_and_changes_are_visible(self):
        build = self.repo / "build"; build.write_bytes(b"fixture script")
        generated = self.repo / "generated"; generated.mkdir()
        product = generated / "fixture.bin"; product.write_bytes(b"v1")
        before = cache.external_products(self.repo)
        self.assertEqual(set(before), {str(build), str(product)})
        build.write_bytes(b"changed script")
        self.assertNotEqual(cache.external_products(self.repo), before)

    def test_all_top_level_symlinks_hold_including_dangling_and_directory(self):
        for destination in ("absent-fixture", "regular-fixture", "directory-fixture"):
            with self.subTest(destination=destination), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "regular-fixture").write_bytes(b"fixture")
                (root / "directory-fixture").mkdir()
                (root / "build").symlink_to(destination)
                with mock.patch.object(cache, "inventory", side_effect=AssertionError("alias followed")), \
                     mock.patch.object(cache, "external_file_sha", side_effect=AssertionError("alias hashed")):
                    with self.assertRaisesRegex(RuntimeError, "alias or special"):
                        cache.external_products(root)
                self.assertTrue((root / "build").is_symlink())

    def test_top_level_special_types_hold_before_open_or_inventory(self):
        for kind in (stat.S_IFIFO, stat.S_IFSOCK, stat.S_IFCHR, stat.S_IFBLK):
            with self.subTest(kind=kind), mock.patch.object(Path, "lstat", return_value=types.SimpleNamespace(st_mode=kind)), \
                 mock.patch.object(cache.os, "open", side_effect=AssertionError("special opened")), \
                 mock.patch.object(cache, "inventory", side_effect=AssertionError("special inventoried")):
                with self.assertRaisesRegex(RuntimeError, "alias or special"):
                    cache.external_products(self.repo)

    def test_unavailable_metadata_is_not_treated_as_absence(self):
        with mock.patch.object(Path, "lstat", side_effect=PermissionError("fixture denied")):
            with self.assertRaises(PermissionError):
                cache.external_products(self.repo)

    def test_regular_file_replaced_by_alias_before_open_holds(self):
        build = self.repo / "build"; build.write_bytes(b"original")
        value = build.lstat()
        build.rename(self.repo / "original")
        build.symlink_to("original")
        with self.assertRaises(OSError):
            cache.external_file_sha(build, value)
        self.assertTrue(build.is_symlink())

    def test_nonregular_descriptor_is_rejected_without_read_and_closed(self):
        directory = self.repo / "build"; directory.mkdir()
        before = directory.lstat()
        with mock.patch.object(cache.os, "read", side_effect=AssertionError("directory read")), \
             mock.patch.object(cache.os, "close", wraps=os.close) as close:
            with self.assertRaisesRegex(RuntimeError, "changed before hashing"):
                cache.external_file_sha(directory, before)
            close.assert_called_once()

    def test_changed_descriptor_metadata_holds_and_closes(self):
        build = self.repo / "build"; build.write_bytes(b"fixture")
        value = build.lstat()
        names = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns", "st_nlink")
        changed = types.SimpleNamespace(**{n: getattr(value, n) for n in names})
        changed.st_size += 1
        with mock.patch.object(cache.os, "fstat", side_effect=[value, changed]), \
             mock.patch.object(cache.os, "close", wraps=os.close) as close:
            with self.assertRaisesRegex(RuntimeError, "changed while hashing"):
                cache.external_file_sha(build, value)
            close.assert_called_once()

    def fixture_transaction(self):
        # Reuse the bounded transaction's pure provider/Cargo/reader controls,
        # restoring only the actual external-product implementation under test.
        from test_retirement_budget import PersistenceBudgetTests
        implementation = cache.external_products
        fixture = PersistenceBudgetTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.observers["external_products"].side_effect = implementation
        build = fixture.repo / "build"
        build.write_bytes(b"#!/bin/sh\n# retained fixture, never executed\n")
        build.chmod(0o755)
        return fixture, build

    def test_transaction_binds_real_regular_product_and_preserves_it(self):
        fixture, build = self.fixture_transaction()
        before = build.read_bytes()
        fixture.prepare()
        import json
        plan = json.loads(fixture.plan.read_bytes())
        self.assertEqual(plan["external_products"], {str(build): hashlib.sha256(before).hexdigest()})
        result, unlink = fixture.apply()
        self.assertEqual(result["status"], "COMPLETE")
        unlink.assert_called_once()  # Mock only; no fixture payload was removed.
        self.assertEqual(build.read_bytes(), before)

    def test_transaction_holds_changed_regular_product_before_any_unlink(self):
        fixture, build = self.fixture_transaction()
        fixture.prepare()
        build.write_bytes(b"changed retained fixture")
        result, unlink = fixture.apply()
        unlink.assert_not_called()
        self.assertEqual(result["status"], "HELD_NO_EFFECT")
        self.assertFalse(result["effect_dispatched"])
        self.assertEqual(result["removed"], [])


if __name__ == "__main__":
    unittest.main()
