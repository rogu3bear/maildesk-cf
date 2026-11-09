#!/usr/bin/env python3
"""One fresh guarded compile + actual native compatibility run; no P receipt."""
import sys

# These must be interpreter startup flags, before any repository import.
if not (sys.flags.isolated == 1 and sys.flags.no_site == 1 and
        sys.flags.dont_write_bytecode == 1):
    raise SystemExit("UNKNOWN_PREPARATION_FAILED require_I_S_B_startup_flags")

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import stat
import subprocess
import time
import types

UNKNOWN_COMMANDS = []
REPO = Path(__file__).resolve().parents[2]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def binding(path):
    path = Path(path)
    before = path.stat()
    data = path.read_bytes()
    after = path.stat()
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    if not stat.S_ISREG(before.st_mode) or any(
            getattr(before, k) != getattr(after, k) for k in fields):
        raise RuntimeError("input_changed")
    return {"path": str(path), "real_path": str(path.resolve(strict=True)),
            "bytes": len(data), "sha256": digest(data)}



def load_guard_helpers():
    # Execute the exact bound .py bytes, not an unbound existing .pyc cache.
    bindings = []
    for name in ("build_readers", "build_cache_retirement"):
        if name in sys.modules:
            raise RuntimeError("repository_helper_already_imported")
        path = REPO / "scripts" / (name + ".py")
        identity = binding(path)
        data = path.read_bytes()
        if digest(data) != identity["sha256"]:
            raise RuntimeError("repository_helper_changed_before_import")
        module = types.ModuleType(name)
        module.__file__ = str(path)
        module.__package__ = ""
        sys.modules[name] = module
        exec(compile(data, str(path), "exec", dont_inherit=True), module.__dict__)
        if binding(path) != identity:
            raise RuntimeError("repository_helper_changed_during_import")
        bindings.append(identity)
    return sys.modules["build_cache_retirement"].inherited_fds, bindings


def save(path, value):
    # Exclusive retained output: no replacement/retry of an old operation.
    with path.open("x", encoding="utf-8") as out:
        os.chmod(path, 0o600)
        json.dump(value, out, indent=2)
        out.write("\n")


def run(command, output, label, environment, fds, seconds):
    start = time.monotonic()
    with (output / (label + ".stdout")).open("xb") as stdout, \
            (output / (label + ".stderr")).open("xb") as stderr:
        os.chmod(stdout.name, 0o600)
        os.chmod(stderr.name, 0o600)
        try:
            process = subprocess.Popen(command, cwd=REPO, env=environment,
                                       pass_fds=tuple(fds), stdout=stdout, stderr=stderr)
        except OSError as error:
            return {"command": command, "status": "LAUNCH_FAILED", "errno": error.errno,
                    "exit_code": None, "outputs_captured_after_command_exit": False,
                    "outputs_captured_after_launch_failure": True, "all_writer_EOF_proved": False}
        try:
            code = process.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            UNKNOWN_COMMANDS.append(process)
            # Never kill/replay an uncertain process. Genuine inherited leases
            # remain with the live command; this is not settlement or cleanup.
            return {"command": command, "status": "UNKNOWN_TIMEOUT",
                    "exit_code": None, "seconds": time.monotonic() - start,
                    "outputs_captured_after_command_exit": False, "all_writer_EOF_proved": False}
    return {"command": command, "status": "EXITED", "exit_code": code,
            "seconds": time.monotonic() - start, "outputs_captured_after_command_exit": True, "all_writer_EOF_proved": False,
            "stdout": binding(output / (label + ".stdout")),
            "stderr": binding(output / (label + ".stderr"))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--operation-root", type=Path, required=True)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--sdk", type=Path, required=True)
    args = parser.parse_args()
    root = args.operation_root
    parent = REPO / "var/proof/prospective-native"
    if root != root.resolve(strict=True) or root.parent != parent.resolve(strict=True):
        raise RuntimeError("operation_root_not_canonical_immediate_child")
    meta = root.stat()
    if not root.is_dir() or meta.st_uid != os.getuid() or meta.st_mode & 0o077:
        raise RuntimeError("operation_root_not_private_owned_directory")
    if sys.platform != "darwin" or platform.machine() not in ("arm64", "x86_64"):
        raise RuntimeError("unsupported_native_platform")
    # Preserve HOME and guard provenance. Do not clear an override to manufacture
    # qualification; report its presence without disclosing its value.
    denied = ("CC", "CFLAGS", "CPPFLAGS", "LDFLAGS", "SDKROOT", "DEVELOPER_DIR",
              "TOOLCHAINS", "CPATH", "C_INCLUDE_PATH", "LIBRARY_PATH",
              "CCC_OVERRIDE_OPTIONS", "COMPILER_PATH", "GCC_EXEC_PREFIX",
              "CPLUS_INCLUDE_PATH", "OBJC_INCLUDE_PATH", "ARCHFLAGS",
              "MACOSX_DEPLOYMENT_TARGET")
    if any(key in os.environ for key in denied) or any(
            key.startswith("DYLD_") for key in os.environ):
        raise RuntimeError("compiler_or_loader_override_present")
    inherited_fds, helper_bindings = load_guard_helpers()
    fds = inherited_fds(os.environ)
    if not fds or len(fds) > 4:
        raise RuntimeError("genuine_new_inherited_lease_required")
    identities = [(fd, os.fstat(fd).st_dev, os.fstat(fd).st_ino) for fd in fds]
    clang, sdk = args.compiler, args.sdk
    if clang != clang.resolve(strict=True) or not clang.is_file() or \
            sdk != sdk.resolve(strict=True) or not sdk.is_dir():
        raise RuntimeError("compiler_sdk_not_exact_canonical_inputs")
    output = root / "audit-token-signal"
    output.mkdir(mode=0o700, exist_ok=False)
    record = {"schema": "maildesk.audit-token-signal.compatibility.v2",
              "status": "UNKNOWN_STARTED", "P_qualified": False,
              "source": binding(Path(__file__)), "fixture_source": binding(
                  Path(__file__).with_name("audit_token_signal_fixture.c")),
              "platform": {"system": platform.system(), "release": platform.release(),
                           "version": platform.version(), "machine": platform.machine()},
              "python_interpreter": binding(Path(sys.executable)),
              "sys_executable": sys.executable,
              "python_startup_flags": {"isolated": sys.flags.isolated,
                                       "no_site": sys.flags.no_site,
                                       "dont_write_bytecode": sys.flags.dont_write_bytecode},
              "repository_modules": helper_bindings,
              "repository_modules_loaded_from_bound_source_bytes": True,
              "lease_descriptor_count": len(fds), "steps": []}
    save(output / "started.json", record)
    env = dict(os.environ)
    (output / "tmp").mkdir(mode=0o700)
    env["TMPDIR"] = str(output / "tmp")
    env["CLANG_MODULE_CACHE_PATH"] = str(output / "module-cache")
    record["home_preserved"] = env.get("HOME") == os.environ.get("HOME")
    record["parent_environment_sha256"] = digest(json.dumps(
        sorted(os.environ.items()), separators=(",", ":")).encode())
    try:
        record["compiler"] = binding(clang)
        record["sdk"] = str(sdk)
        frozen = output / "fixture.c"
        frozen.write_bytes(Path(record["fixture_source"]["path"]).read_bytes())
        if binding(frozen)["sha256"] != record["fixture_source"]["sha256"]:
            raise RuntimeError("source_changed_before_freeze")
        binary = output / "fixture"
        dependencies = output / "dependencies.d"
        command = [str(clang), "--no-default-config", "-isysroot", str(sdk), "-std=c11", "-D_DARWIN_C_SOURCE",
                   "-Wall", "-Wextra", "-Werror", "-v", "-fno-modules", "-MD", "-MF",
                   str(dependencies), str(frozen), "-o", str(binary), "-lbsm", "-lproc"]
        step = run(command, output, "compile", env, fds, 30)
        record["steps"].append(step)
        if step["exit_code"] != 0:
            raise RuntimeError("compile_failed_or_unknown")
        record["binary"] = binding(binary)
        text = dependencies.read_text().replace("\\\n", " ")
        paths = shlex.split(text.split(":", 1)[1])
        record["compiler_dependencies"] = [binding(Path(x)) for x in sorted(set(paths))]
        if any(os.fstat(fd).st_dev != dev or os.fstat(fd).st_ino != ino
               for fd, dev, ino in identities):
            raise RuntimeError("lease_identity_changed")
        # Popen passes all genuine descriptors at their ORIGINAL numbers; no dup.
        step = run([str(binary), *(str(fd) for fd in fds)], output, "native", env, fds, 45)
        record["steps"].append(step)
        if step["exit_code"] != 0:
            raise RuntimeError("native_failed_or_unknown")
        events = [json.loads(x) for x in (output / "native.stdout").read_text().splitlines()]
        required = {"real_exec_epoch_changed", "stale_child_responsive_untouched",
                    "current_signal_handled_once", "positive_terminal_observed"}
        if not all(any(e.get("op") == name and e.get("result") == 1
                       for e in events) for name in required) or not events or \
                events[-1].get("op") != "fixture_compatibility_pass" or \
                events[-1].get("result") != 1:
            raise RuntimeError("native_output_incomplete")
        if binding(binary) != record["binary"]:
            raise RuntimeError("binary_changed")
        record["status"] = "NATIVE_COMPONENT_COMPATIBILITY_PASS"
    except Exception as error:
        record["status"] = "UNKNOWN_OR_FAILED"
        record["failure_type"] = type(error).__name__
        if isinstance(error, OSError):
            record["failure_errno"] = error.errno
        # Only our fixed reason codes; no exception text containing private data.
        if isinstance(error, RuntimeError) and len(error.args) == 1 and \
                str(error.args[0]).replace("_", "").isalnum():
            record["failure"] = str(error.args[0])
    save(output / "result.json", record)
    print(record["status"], flush=True)
    if UNKNOWN_COMMANDS:
        # Retained UNKNOWN receipt above; no Popen destructor PID warning or
        # implicit wait/kill on an unqualified live command. Leases stay inherited.
        os._exit(2)
    return 0 if record["status"] == "NATIVE_COMPONENT_COMPATIBILITY_PASS" else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        detail = str(error.args[0]) if isinstance(error, RuntimeError) and error.args else ""
        if not detail.replace("_", "").isalnum():
            detail = type(error).__name__
        print("UNKNOWN_PREPARATION_FAILED " + detail, file=sys.stderr)
        sys.exit(2)
