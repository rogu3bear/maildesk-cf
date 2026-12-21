"""Inactive CI capability declaration. No environment reads or execution path.

This specifies inputs for future review; it authenticates no supplied digest,
descriptor, source graph, isolation backend or physical write exclusion.
"""
from dataclasses import asdict, dataclass
from pathlib import PurePosixPath

STEPS = ("bun install --frozen-lockfile", "cargo fmt --check", "cargo clippy --all-targets -- -D warnings",
         "cargo test --workspace --all-features", "build closed mail Worker bundles", "strict Worker TypeScript",
         "strict operational-script TypeScript", "build UI", "test Workers", "test scripts",
         "Python preservation fixtures", "template checks")
TOOLS = ("bash", "bun", "cargo", "rustc", "wasm-pack", "wasm-bindgen", "cargo-leptos", "worker-build", "clang", "python3")
SOURCES = ("scripts/ci.sh", "scripts/build-and-retire.py", "scripts/build-workflow.py", "scripts/build-root.ts",
           "scripts/build-ui-edge.sh", "scripts/with-ui-wasm-bindgen-cli.sh", "Cargo.lock", "bun.lock")
ENV = ("PATH", "LANG", "LC_ALL", "TMPDIR", "HOME", "CARGO_TARGET_DIR", "CARGO_HOME", "RUSTUP_HOME",
       "BUN_INSTALL_CACHE_DIR", "MAILDESK_BUILD_COMPONENT", "MAILDESK_BUILD_LIFETIME_PROOF",
       "DISK_GUARD_RESERVATION", "DISK_GUARD_CUSTODY")
COMMAND = ("/bin/bash", "scripts/ci.sh")
REPO_EFFECTS = {"target": "target", "generated": "generated", "dist": "dist", "wrangler": ".wrangler",
                "node_modules": "node_modules", "build": "build", "tool_install": "var/cargo-tools"}
EFFECTS = tuple(REPO_EFFECTS) + ("operation_proof", "bun_cache", "cargo_home", "rustup_home", "user_cache", "temporary")
BLOCKERS = ("no qualified physical writer/broker boundary supplied",
            "no authenticated observer/owner/genesis transport",
            "current CI does not consume this explicit env/FD/config profile",
            "automatic env-file opt-out and filesystem access policy need a CI-only consumer",
            "actual tool/dependency/config/startup graph and inherited capabilities need qualification",
            "actual lease/resource/pin validation and host/consumer gates remain separate")


def digest(v):
    return type(v) is str and len(v) == 64 and all(c in "0123456789abcdef" for c in v)


def path(v):
    return (type(v) is str and 0 < len(v) <= 512 and v.startswith("/") and
            str(PurePosixPath(v)) == v and ".." not in PurePosixPath(v).parts and "\x00" not in v)


@dataclass(frozen=True)
class Environment:
    name: str
    value_sha256: str
    origin: str


@dataclass(frozen=True)
class Tool:
    name: str
    executable: str
    sha256: str


@dataclass(frozen=True)
class Descriptor:
    source: int
    target: int
    role: str
    device: int
    inode: int


@dataclass(frozen=True)
class EffectRoot:
    role: str
    path: str


@dataclass(frozen=True)
class Profile:
    consumer: str
    repository: str
    tree: str
    command: tuple[str, ...]
    steps: tuple[str, ...]
    environment: tuple[Environment, ...]
    tools: tuple[Tool, ...]
    descriptors: tuple[Descriptor, ...]
    source_bindings: tuple[tuple[str, str], ...]
    effect_roots: tuple[EffectRoot, ...]
    read_roots: tuple[str, ...]
    write_roots: tuple[str, ...]
    denied_config_files: tuple[str, ...]
    resource_request_sha256: str
    preservation_pins_sha256: str


def describe(p):
    if (type(p) is not Profile or type(p.consumer) is not str or p.consumer != "public_ordinary_ci" or
            not path(p.repository) or type(p.tree) is not str or
            len(p.tree) != 40 or any(c not in "0123456789abcdef" for c in p.tree) or
            type(p.command) is not tuple or len(p.command) != 2 or any(type(v) is not str for v in p.command) or p.command != COMMAND or
            type(p.steps) is not tuple or len(p.steps) != len(STEPS) or
            any(type(s) is not str for s in p.steps) or p.steps != STEPS):
        raise ValueError("exact repository/tree and complete CI steps required")
    if (type(p.environment) is not tuple or not 2 <= len(p.environment) <= len(ENV) or
            any(type(e) is not Environment or type(e.name) is not str or e.name not in ENV or
                not digest(e.value_sha256) or type(e.origin) is not str or
                e.origin not in ("explicit_literal", "original_parent") or
                e.name == "HOME" and e.origin != "original_parent" for e in p.environment) or
            len({e.name for e in p.environment}) != len(p.environment) or
            not {"PATH", "LANG"} <= {e.name for e in p.environment}):
        raise ValueError("bounded explicit environment hashes required; no ambient wildcard")
    if (type(p.tools) is not tuple or len(p.tools) != len(TOOLS) or
            any(type(t) is not Tool or type(t.name) is not str or t.name not in TOOLS or
                not path(t.executable) or not digest(t.sha256) or t.name == "bash" and t.executable != COMMAND[0] for t in p.tools) or
            {t.name for t in p.tools} != set(TOOLS)):
        raise ValueError("exact supported tool roles and artifact identities required")
    if type(p.descriptors) is not tuple or not 7 <= len(p.descriptors) <= 10:
        raise ValueError("stdio, cwd, control and genuine lease declarations required")
    for d in p.descriptors:
        if (type(d) is not Descriptor or any(type(n) is not int for n in (d.source, d.target, d.device, d.inode)) or
                not 3 <= d.source < 2**31 or not 0 <= d.target < 2**31 or
                not 0 <= d.device < 2**32 or not 0 < d.inode < 2**64 or
                type(d.role) is not str or d.role not in ("stdin", "stdout", "stderr", "control_in", "control_out", "lease", "cwd")):
            raise ValueError("invalid descriptor declaration")
    roles = {d.role for d in p.descriptors}
    if (roles != {"stdin", "stdout", "stderr", "control_in", "control_out", "lease", "cwd"} or
            any(sum(d.role == r for d in p.descriptors) != 1 for r in roles if r != "lease") or
            len({d.source for d in p.descriptors}) != len(p.descriptors) or
            len({d.target for d in p.descriptors}) != len(p.descriptors) or
            any(d.role in ("stdin", "stdout", "stderr") and d.target != ("stdin", "stdout", "stderr").index(d.role)
                or d.role in ("lease", "cwd") and d.source != d.target for d in p.descriptors)):
        raise ValueError("descriptor alias, stdio or lease-number mismatch")
    if (type(p.source_bindings) is not tuple or len(p.source_bindings) != len(SOURCES) or
            any(type(v) is not tuple or len(v) != 2 or type(v[0]) is not str or v[0] not in SOURCES or
                not digest(v[1]) for v in p.source_bindings) or {v[0] for v in p.source_bindings} != set(SOURCES)):
        raise ValueError("required source/lock bindings absent")
    for roots in (p.read_roots, p.write_roots, p.denied_config_files):
        if type(roots) is not tuple or not 1 <= len(roots) <= 32 or any(not path(r) for r in roots) or len(set(roots)) != len(roots):
            raise ValueError("bounded explicit effect paths required")
    if (type(p.effect_roots) is not tuple or len(p.effect_roots) != len(EFFECTS) or
            any(type(e) is not EffectRoot or type(e.role) is not str or e.role not in EFFECTS or not path(e.path)
                for e in p.effect_roots) or {e.role for e in p.effect_roots} != set(EFFECTS)):
        raise ValueError("all known repository/shared-cache/temp effect roles required")
    for e in p.effect_roots:
        if e.path not in p.write_roots or e.role in REPO_EFFECTS and e.path != p.repository+"/"+REPO_EFFECTS[e.role]:
            raise ValueError("effect root missing or canonical output changed")
        if e.role == "operation_proof" and not e.path.startswith(p.repository+"/var/proof/"):
            raise ValueError("operation proof must remain in its owned lane")
    if p.repository not in p.read_roots or p.repository+"/.env" not in p.denied_config_files:
        raise ValueError("canonical target and explicit env-file boundary required")
    if not digest(p.resource_request_sha256) or not digest(p.preservation_pins_sha256):
        raise ValueError("original resource and pin contracts required")
    return {"kind": "INACTIVE_CI_CAPABILITY_DECLARATION", "specification": asdict(p),
            "consumer_scope": "public ordinary CI only; private/provider-import and source-qualification modes unsupported",
            "source_bindings_scope": "required input subset, not a complete dependency/config closure",
            "cwd_policy": "source/tree-bound pre-opened repository directory FD; compile-only fstat/addfchdir enforcement, actual acquisition unqualified",
            "payload_control_policy": "exclude control handles; declaration only", "automatic_env_loading": "must be disabled before each CI loader",
            "physical_exclusion": "unqualified; hashes/paths/descriptors do not establish it", "blocked_by": BLOCKERS}


class UnsupportedCIExecution(RuntimeError):
    pass


def require_execution():
    raise UnsupportedCIExecution("Inactive declaration: no consumer or qualified physical capability boundary")
