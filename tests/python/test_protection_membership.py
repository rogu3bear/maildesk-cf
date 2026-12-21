"""Pure lexical equivalence and classifier controls; no native/provider queries."""
import json
from pathlib import Path
import random
import stat
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import build_cache_retirement as cache


class ProtectionMembershipTests(unittest.TestCase):
    def test_lexical_edges_match_existing_predicate(self):
        names = ["", ".", "a", "a/b", "a/b/c", "ab", "a-b", "a/../b", "../a", "a/./b",
                 "a//b/", "/", "/a", "/a/b", "//", "//a/b", "a/..", "..", "a\\b", "A/b",
                 "é/ß", "\0/literal", "debug/deps/item", "debug/deps-extra/item"]
        keeps = [[], ["."], [""], ["a"], ["a/b"], ["a//b/"], ["a/../b"], ["../a"], [".."],
                 ["/"], ["//"], ["/a"], ["//a"], ["é"], ["a\\b"], [Path("a")],
                 ["a", "a/", "a/./b", "é/ß"], ["debug/deps"]]
        for paths in keeps:
            check = cache.prepared_protection(paths)
            for name in names:
                with self.subTest(keep=paths, name=name):
                    self.assertEqual(check(name), cache.protected(name, paths))

    def test_deterministic_generated_paths_match_existing_predicate(self):
        rng = random.Random(71329)
        parts = ["a", "b", "deps", "deps-old", ".", "..", "é", "name with space", "\\"]
        def path():
            return rng.choice(["", "/", "//"]) + "/".join(rng.choices(parts, k=rng.randrange(1, 6)))
        for _ in range(100):
            keep = [path() for _ in range(12)]
            check = cache.prepared_protection(keep)
            for name in [*keep, *(path() for _ in range(80))]:
                self.assertEqual(check(name), cache.protected(name, keep), (name, keep))

    def test_prepared_index_is_local_to_each_classification(self):
        first = cache.prepared_protection(["debug/old"])
        second = cache.prepared_protection(["debug/new"])
        self.assertTrue(first("debug/old/unit"))
        self.assertFalse(second("debug/old/unit"))
        self.assertTrue(second("debug/new/unit"))

    def test_membership_never_queries_or_resolves_filesystem(self):
        with mock.patch.object(Path, "resolve", side_effect=AssertionError("resolve")), \
             mock.patch.object(Path, "stat", side_effect=AssertionError("stat")), \
             mock.patch.object(Path, "lstat", side_effect=AssertionError("lstat")):
            check = cache.prepared_protection(["debug/deps", "../literal"])
            self.assertTrue(check("debug/deps/fixture"))
            self.assertFalse(check("debug/deps-extra/fixture"))
            self.assertTrue(check("../literal/fixture"))

    def test_40000_queries_parse_names_once_instead_of_scanning_4000_keeps(self):
        keep = ["debug/deps/protected-" + str(i) for i in range(4000)]
        with mock.patch.object(cache, "Path", wraps=Path) as parse:
            check = cache.prepared_protection(keep)
            self.assertEqual(parse.call_count, 4000)
            for i in range(40000):
                self.assertEqual(check("debug/deps/protected-" + str(i)), i < 4000)
            self.assertEqual(parse.call_count, 44000)

    def test_classifier_payload_and_metadata_results_match_original_scans(self):
        root = Path("/fixture/target")
        unit = "0123456789abcdef"
        payload = "debug/deps/libdependency-" + unit + ".rlib"
        depinfo = "debug/deps/dependency-" + unit + ".d"
        fingerprint = "debug/.fingerprint/dependency-" + unit + "/lib-dependency.json"
        names = [payload, depinfo, fingerprint, "debug/retained-note.txt"]
        files = {n: {"device": 1, "inode": i + 1, "nlink": 1, "type": stat.S_IFREG, "allocated": 4096}
                 for i, n in enumerate(names)}
        fingerprint_json = json.dumps(dict(rustc=1, features=[], target=1, profile=1, deps=[])).encode()
        with mock.patch.object(cache, "artifact_kind", return_value="archive"), \
             mock.patch.object(cache, "sha", return_value="a" * 64), \
             mock.patch.object(cache, "provider", side_effect=AssertionError("provider")), \
             mock.patch.object(Path, "glob", return_value=[root / fingerprint]), \
             mock.patch.object(Path, "is_symlink", return_value=False), \
             mock.patch.object(Path, "stat", return_value=types.SimpleNamespace(st_size=100)), \
             mock.patch.object(Path, "read_bytes", return_value=fingerprint_json), \
             mock.patch.object(Path, "read_text", return_value="fixture: /fixture/source.rs\n"), \
             mock.patch.object(Path, "is_file", return_value=True):
            for keep in ([], [payload], [depinfo], ["debug/.fingerprint"], ["."], ["debug/deps-extra"]):
                actual = cache.select_payload(root, files, keep)
                with mock.patch.object(cache, "prepared_protection", side_effect=lambda paths: lambda n: cache.protected(n, paths)):
                    expected = cache.select_payload(root, files, keep)
                self.assertEqual(actual, expected, keep)
            selected, controls, _ = cache.select_payload(root, files, [depinfo])
            self.assertIn(payload, selected)
            self.assertIn(fingerprint, selected)
            self.assertNotIn(depinfo, selected)
            self.assertEqual(set(controls), {str(root / depinfo), str(root / fingerprint)})


if __name__ == "__main__":
    unittest.main()
