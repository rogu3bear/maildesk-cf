"""Dormant public ordinary-CI source export and fresh-generation mapping.

No controller or CI activation. Git object bytes avoid archive filters. A manifest
is a source observation, never writer exclusion, immutable input, or settlement.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys

SCHEMA = "maildesk-prospective-source/v1"
OUTPUTS = ("target", "generated", "dist", ".wrangler", "node_modules", "build", "var")
SHA = re.compile(r"[0-9a-f]{64}\Z")
GIT = re.compile(r"[0-9a-f]{40}\Z")
MAX_BYTES = 100 * 1024 * 1024


def sha(data):
    return hashlib.sha256(data).hexdigest()


def relative(value):
    if (type(value) is not str or not value or "\x00" in value or "\n" in value or "\r" in value or
            str(PurePosixPath(value)) != value or PurePosixPath(value).is_absolute() or
            any(p in ("..", ".git") for p in PurePosixPath(value).parts)):
        raise ValueError("invalid export path")
    return value


def command(repo, *args, pass_fds=()):
    if any(name.startswith("GIT_") and name != "GIT_PAGER" for name in os.environ):
        raise ValueError("ambient Git override unsupported for source capture")
    if type(pass_fds) is not tuple or any(type(fd) is not int or fd < 3 for fd in pass_fds):
        raise ValueError("original descriptor tuple required")
    if any(k in os.environ for k in ("DISK_GUARD_RESERVATION", "DISK_GUARD_CUSTODY")):
        # The outside caller supplies its original numbers. Never reopen/dup or
        # infer successful inheritance from a token or inode alone.
        observed=json.loads(subprocess.check_output(["disk-guard","inheritance-status"],pass_fds=pass_fds))
        if (observed.get("schema")!="disk-guard.inheritance-status.v1" or observed.get("status")!="VALID" or
                sorted(observed.get("pass_fds",[]))!=sorted(pass_fds) or not pass_fds):
            raise ValueError("original lease forwarding did not validate")
    return subprocess.check_output(["git", "--no-pager", "--no-replace-objects", "-C", str(repo), *args],pass_fds=pass_fds)


def tree_id(entries):
    """Reproduce Git tree modes/names/blob joins without creating a repository."""
    directories = {"": []}
    for e in entries:
        parts = relative(e["path"]).split("/")
        for i in range(1, len(parts)):
            directories.setdefault("/".join(parts[:i]), [])
        directories["/".join(parts[:-1])].append((parts[-1], e["mode"], e["oid"]))
    trees = {}
    for directory in sorted(directories, key=lambda n: n.count("/") + bool(n), reverse=True):
        rows = list(directories[directory])
        for child, oid in trees.items():
            if child and str(PurePosixPath(child).parent) == (directory or "."):
                rows.append((PurePosixPath(child).name, "40000", oid))
        body = b"".join(mode.lstrip("0").encode() + b" " + name.encode() + b"\0" + bytes.fromhex(oid)
                        for name, mode, oid in sorted(rows, key=lambda r: (r[0] + ("/" if r[1] == "40000" else "")).encode()))
        trees[directory] = hashlib.sha1(b"tree " + str(len(body)).encode() + b"\0" + body).hexdigest()
    return trees[""]


def capture(repo, *, pass_fds=()):
    """Read one clean committed public candidate; never copy ignored/private data."""
    repo = Path(repo)
    def read(*args):
        return command(repo,*args,**({"pass_fds":pass_fds} if pass_fds else {}))
    if repo.resolve() != repo or Path(read("rev-parse", "--show-toplevel").decode().strip()) != repo:
        raise ValueError("canonical repository required")
    head = read("rev-parse", "HEAD").decode().strip()
    if not GIT.fullmatch(head):
        raise ValueError("Git object identity required")
    tree = read("rev-parse", head + "^{tree}").decode().strip()
    if not GIT.fullmatch(tree):
        raise ValueError("Git object identity required")
    if read("status", "--porcelain=v1", "--untracked-files=all"):
        raise ValueError("source export requires an exact clean committed candidate")
    blobs = []
    total = 0
    for row in read("ls-tree", "-rz", "--full-tree", tree).split(b"\0"):
        if not row:
            continue
        info, name = row.split(b"\t", 1)
        mode, kind, oid = info.decode().split()
        name = relative(name.decode("utf-8"))
        if kind != "blob" or mode not in ("100644", "100755", "120000"):
            raise ValueError("unsupported Git mode/submodule")
        data = read("cat-file", "blob", oid)
        total += len(data)
        if total > MAX_BYTES:
            raise ValueError("export size bound exceeded")
        # Bind Git object identity as well as SHA256; no clean/smudge/archive filters.
        if hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest() != oid:
            raise ValueError("Git blob identity mismatch")
        blobs.append((name, mode, oid, data))
    if (read("rev-parse", "HEAD").decode().strip() != head or
            read("status", "--porcelain=v1", "--untracked-files=all")):
        raise ValueError("candidate changed during capture")
    return {"head": head, "tree": tree, "dirty": False}, blobs


def generation(repo, operation, original_home_sha256, resource_sha256, pins_sha256):
    """Pure mapping; preserves HOME provenance and relative CI output contracts."""
    repo = Path(repo)
    if (not repo.is_absolute() or repo.resolve() != repo or
            type(operation) is not str or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,95}", operation) or
            any(type(v) is not str or not SHA.fullmatch(v) for v in
                (original_home_sha256, resource_sha256, pins_sha256))):
        raise ValueError("exact canonical generation and provenance bindings required")
    base = repo / "var/proof/prospective-native" / operation
    source = base / "input/source"
    physical = dict(zip(OUTPUTS, ("target", "generated", "dist", "wrangler", "node_modules", "build/products", "cargo-tools")))
    outputs = {name: str(base / "output" / target) for name, target in physical.items() if name != "var"}
    # Existing ordinary fixture/local state uses var; it is producer state,
    # distinct from the outside owner's control/proof channels.
    outputs["var"] = str(base / "output/build/var")
    outputs["var/cargo-tools"] = str(base / "output/cargo-tools")
    aliases = [{"path": name, "target": target,
                "link_text": os.path.relpath(target, base / "output/build/var" if name == "var/cargo-tools" else source)}
               for name, target in outputs.items()]
    return {"profile": "public_ordinary_ci", "canonical_repository": str(repo), "operation": operation,
            "generation": str(base), "source_root": str(source),
            "manifest": str(base / "input/source-manifest.json"),
            "declared_inputs": str(base / "input/declared"),
            "relative_outputs": outputs,
            "presentation": {"kind": "explicit_untracked_relative_symlinks", "bindings": aliases},
            "control": str(base / "control"), "proof": str(base / "proof"),
            "environment_mapping": {"CARGO_TARGET_DIR": str(base / "output/target"),
                "CARGO_HOME": str(base / "cache/cargo"), "RUSTUP_HOME": str(base / "cache/rustup"),
                "BUN_INSTALL_CACHE_DIR": str(base / "cache/bun"), "XDG_CACHE_HOME": str(base / "cache/user"),
                "TMPDIR": str(base / "tmp"), "MAILDESK_BUILD_LIFETIME_PROOF": str(base / "proof")},
            "HOME": {"origin": "original_parent", "value_sha256": original_home_sha256, "rewrite": False},
            "resource_request_sha256": resource_sha256, "preservation_pins_sha256": pins_sha256,
            "minimum_growth_gb": 12, "additional_overhead": "must be estimated and admitted per actual operation",
            "unmapped": ["macOS HOME/Library caches not governed by XDG_CACHE_HOME",
                "toolchain initialization and dependency/configuration/broker effects",
                "Bun env-file opt-out and complete tool/startup capability boundary"],
            "immutable_tested_input": False, "effect_closure": False, "P_qualified": False}


def export_source(mapping, candidate, blobs):
    """Materialize a fresh source directory only; no .git, checkout or worktree.

    On any partial failure retain the generation. Never overwrite or auto-clean.
    The caller supplies trusted capture output, not an authentication certificate.
    """
    blobs = list(blobs)
    if mapping.get("profile") != "public_ordinary_ci":
        raise ValueError("private/provider-import/source-qualification profiles unsupported")
    expected = generation(Path(mapping["canonical_repository"]), mapping["operation"],
                          mapping["HOME"]["value_sha256"], mapping["resource_request_sha256"],
                          mapping["preservation_pins_sha256"])
    if mapping != expected or candidate.keys() != {"head", "tree", "dirty"} or candidate["dirty"] is not False or any(
            type(candidate[k]) is not str or not GIT.fullmatch(candidate[k]) for k in ("head", "tree")):
        raise ValueError("invalid source mapping/candidate")
    entries = []
    names = set()
    total = 0
    for name, mode, oid, data in blobs:
        relative(name)
        if (name in names or mode not in ("100644", "100755", "120000") or not GIT.fullmatch(oid) or
                type(data) is not bytes or name.split("/")[0] in OUTPUTS):
            raise ValueError("unsupported or colliding source entry")
        if hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest() != oid:
            raise ValueError("source blob mismatch")
        total += len(data)
        if total > MAX_BYTES:
            raise ValueError("export size bound exceeded")
        names.add(name)
        entries.append({"path": name, "mode": mode, "oid": oid, "bytes": len(data), "sha256": sha(data)})
    if not entries or len(entries) > 10000 or tree_id(entries) != candidate["tree"]:
        raise ValueError("empty source export or Git tree mismatch")
    root = Path(mapping["source_root"])
    # Reject symlink ancestors/collisions before making any child files.
    by_name = {e[0]: e for e in blobs}
    for name, mode, _, data in blobs:
        if any(str(p) in names for p in PurePosixPath(name).parents if str(p) != "."):
            raise ValueError("source entry is an ancestor")
        if mode == "120000":
            target = data.decode("utf-8")
            if not target or "\x00" in target or Path(target).is_absolute():
                raise ValueError("unsafe symlink target")
            # Resolve logically, requiring a tracked regular target; symlink chains
            # and directory links are conservatively unsupported in this version.
            dest = Path(os.path.normpath(str(PurePosixPath(name).parent / target))).as_posix()
            relative(dest)
            if dest not in by_name or by_name[dest][1] == "120000":
                raise ValueError("symlink target must be an exported regular source")
    base = Path(mapping["generation"])
    repo = Path(mapping["canonical_repository"])
    for suffix in ("var", "var/proof", "var/proof/prospective-native"):
        parent = repo / suffix
        if parent.is_symlink() or parent.resolve() != parent:
            raise ValueError("generation parent redirected")
        parent.mkdir(exist_ok=True)
    base.mkdir(mode=0o700, exist_ok=False)
    (base / "input").mkdir(mode=0o700)
    root.mkdir(mode=0o700)
    for (name, mode, _, data) in blobs:
        dest = root / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        if mode == "120000":
            dest.symlink_to(data.decode("utf-8"))
        else:
            with dest.open("xb") as stream:
                stream.write(data)
            dest.chmod(0o755 if mode == "100755" else 0o644)
    for alias in mapping["presentation"]["bindings"]:
        Path(alias["target"]).mkdir(mode=0o700, parents=True, exist_ok=True)
        (root / alias["path"]).symlink_to(alias["link_text"], target_is_directory=True)
    result = {"schema": SCHEMA, "mapping": mapping, "candidate": candidate,
              "entries": sorted(entries, key=lambda e: e["path"]),
              "proof_class": "source observation only; not immutable tested input or effect closure"}
    raw = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
    with Path(mapping["manifest"]).open("xb") as stream:
        stream.write(raw)
    return sha(raw)


def verify(root, manifest, expected_sha):
    """Verify source bytes/modes and inventory now; writes/races remain unexcluded."""
    root, manifest = Path(root), Path(manifest)
    if (root.resolve() != root or manifest.resolve() != manifest or
            manifest != root.parent / "source-manifest.json" or
            type(expected_sha) is not str or not SHA.fullmatch(expected_sha)):
        raise ValueError("explicit root/manifest/digest required")
    raw = manifest.read_bytes()
    if sha(raw) != expected_sha:
        raise ValueError("export manifest digest mismatch")
    value = json.loads(raw)
    if value.get("schema") != SCHEMA or value["mapping"]["source_root"] != str(root):
        raise ValueError("export root/schema mismatch")
    m = value["mapping"]
    if m != generation(Path(m["canonical_repository"]), m["operation"], m["HOME"]["value_sha256"],
                       m["resource_request_sha256"], m["preservation_pins_sha256"]):
        raise ValueError("unsupported export mapping")
    c = value["candidate"]
    if (c.keys() != {"head", "tree", "dirty"} or c["dirty"] is not False or
            any(type(c[k]) is not str or not GIT.fullmatch(c[k]) for k in ("head", "tree"))):
        raise ValueError("invalid export candidate")
    names = set()
    if not value["entries"] or len(value["entries"]) > 10000:
        raise ValueError("bounded nonempty source inventory required")
    for e in value["entries"]:
        name = relative(e["path"])
        if name in names or name.split("/")[0] in OUTPUTS:
            raise ValueError("invalid source inventory")
        names.add(name)
        p = root / name
        st = p.lstat()
        if any((root / a).is_symlink() for a in PurePosixPath(name).parents if str(a) != "."):
            raise ValueError("source ancestor redirected")
        if e["mode"] == "120000":
            if not stat.S_ISLNK(st.st_mode):
                raise ValueError("source symlink mode changed")
            data = os.readlink(p).encode()
            if not p.resolve().is_relative_to(root):
                raise ValueError("source symlink escaped")
        else:
            if (e["mode"] not in ("100644", "100755") or not stat.S_ISREG(st.st_mode) or
                    stat.S_IMODE(st.st_mode) != (0o755 if e["mode"] == "100755" else 0o644)):
                raise ValueError("source regular mode changed")
            data = p.read_bytes()
        if (len(data) != e["bytes"] or sha(data) != e["sha256"] or
                hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest() != e["oid"]):
            raise ValueError("export source bytes changed")
    if tree_id(value["entries"]) != c["tree"]:
        raise ValueError("export Git tree mismatch")
    aliases = set()
    for a in m["presentation"]["bindings"]:
        p, target = root / a["path"], Path(a["target"])
        if (not p.is_symlink() or os.readlink(p) != a["link_text"] or p.resolve() != target or
                target.resolve() != target or not target.is_dir()):
            raise ValueError("output presentation changed or escaped")
        aliases.add(a["path"])
    actual = set()
    for directory, dirs, files in os.walk(root, followlinks=False):
        for d in list(dirs):
            if (Path(directory) / d).is_symlink():
                if (Path(directory) / d).relative_to(root).as_posix() not in aliases:
                    files.append(d)
                dirs.remove(d)
        for name in files:
            rel = (Path(directory) / name).relative_to(root).as_posix()
            if rel not in aliases:
                actual.add(rel)
    if not names or actual != names:
        raise ValueError("export inventory changed or missing")
    return value


def copy_test_fixture(root, manifest, expected_sha, destination):
    """Bound mutable negative-test copy, never an ordinary-CI source admission."""
    baseline = verify(root, manifest, expected_sha)
    destination = Path(destination)
    lane = Path(baseline["mapping"]["relative_outputs"]["var"]) / "test-sources"
    if destination.resolve() != destination or not destination.is_relative_to(lane):
        raise ValueError("test source copy must remain in producer build fixture state")
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    destination.mkdir(mode=0o700, exist_ok=False)
    copied = destination / "source"
    copied.mkdir(mode=0o700)
    for e in baseline["entries"]:
        original, target = Path(root)/e["path"], copied/e["path"]
        target.parent.mkdir(parents=True, exist_ok=True)
        if e["mode"] == "120000":
            target.symlink_to(os.readlink(original))
        else:
            data = original.read_bytes()
            if sha(data) != e["sha256"]:
                raise ValueError("test source baseline changed during copy")
            with target.open("xb") as stream:
                stream.write(data)
            target.chmod(0o755 if e["mode"] == "100755" else 0o644)
    aliases = []
    for a in baseline["mapping"]["presentation"]["bindings"]:
        text = a["link_text"] if "/" in a["path"] else os.path.relpath(a["target"], copied)
        aliases.append({**a,"link_text":text})
        if "/" not in a["path"]:
            (copied/a["path"]).symlink_to(text, target_is_directory=True)
    verify(root, manifest, expected_sha)
    result = {"schema":"maildesk-mutable-source-test-fixture/v1", "root":str(copied),
              "baseline_root":str(root), "baseline_manifest":str(manifest), "baseline_sha256":expected_sha,
              "aliases":aliases, "candidate_reporting":"always dirty; never tested immutable input"}
    raw=(json.dumps(result,sort_keys=True,indent=2)+"\n").encode()
    metadata=destination/"fixture-manifest.json"
    with metadata.open("xb") as stream:
        stream.write(raw)
    return {"root":str(copied),"manifest":str(metadata),"sha256":sha(raw)}


def observe_test_fixture(root, manifest, expected_sha):
    """Report fixture ancestry honestly; mutable copies can never report clean."""
    root, manifest = Path(root), Path(manifest)
    raw=manifest.read_bytes()
    if sha(raw)!=expected_sha or root.resolve()!=root or manifest!=root.parent/"fixture-manifest.json":
        raise ValueError("test source fixture binding mismatch")
    value=json.loads(raw)
    if value.get("schema")!="maildesk-mutable-source-test-fixture/v1" or value["root"]!=str(root):
        raise ValueError("unsupported test fixture")
    baseline=verify(value["baseline_root"],value["baseline_manifest"],value["baseline_sha256"])
    lane=Path(baseline["mapping"]["relative_outputs"]["var"])/"test-sources"
    if not root.is_relative_to(lane):
        raise ValueError("fixture outside approved producer build state")
    expected=[]
    for a in baseline["mapping"]["presentation"]["bindings"]:
        text=a["link_text"] if "/" in a["path"] else os.path.relpath(a["target"],root)
        expected.append({**a,"link_text":text})
    if value["aliases"]!=expected:
        raise ValueError("test fixture aliases mismatch")
    for a in expected:
        p=root/a["path"]
        if not p.is_symlink() or os.readlink(p)!=a["link_text"] or p.resolve()!=Path(a["target"]):
            raise ValueError("test fixture alias redirected")
    return {"candidate":{**baseline["candidate"],"dirty":True},"paths":[],"test_fixture":True,
            "relative_outputs":baseline["mapping"]["relative_outputs"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--files", action="store_true")
    parser.add_argument("--test-fixture", action="store_true")
    args = parser.parse_args()
    if args.test_fixture:
        if args.files:
            raise ValueError("mutable fixture inventory is not a source inventory")
        print(json.dumps(observe_test_fixture(args.root,args.manifest,args.sha256)))
        return
    value = verify(args.root, args.manifest, args.sha256)
    if args.files:
        sys.stdout.buffer.write(b"".join(e["path"].encode() + b"\0" for e in value["entries"]))
    else:
        print(json.dumps({"candidate": value["candidate"], "paths": [e["path"] for e in value["entries"]],
                          "relative_outputs": value["mapping"]["relative_outputs"]}))


if __name__ == "__main__":
    main()
