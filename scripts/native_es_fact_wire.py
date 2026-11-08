"""Pure consumer of supplied fact frames; no loader, native calls or activation.

The companion C copier is separately tested on constructed SDK memory. Parsing
supplied bytes does not authenticate their emitter, tokens, enrollment, coverage
or host behavior. Its qualification flags describe claims not established by
this frame; they are not an inventory of synthetic tests executed elsewhere.
"""
from dataclasses import dataclass
import struct

HEADER = struct.Struct(">8sIIIIQQ32s32sQ")
PROCESS = struct.Struct(">ii32s32sqiiiiiiiII")
FOOTER = struct.Struct(">QQqqIIIIiI")
FRAME_BYTES = HEADER.size + 3*PROCESS.size + FOOTER.size
MESSAGE_PROFILE = 5
KINDS = {1: "FORK", 2: "EXEC", 3: "EXIT", 4: "CLOSE"}


def integer(v, low, high):
    return type(v) is int and low <= v <= high


@dataclass(frozen=True)
class NativeProcess:
    pid: int
    pidversion: int
    audit: bytes
    parent_audit: bytes
    birth_seconds: int
    birth_microseconds: int
    ppid: int
    original_ppid: int
    pgid: int
    session: int
    parent_pid: int
    parent_pidversion: int
    euid: int
    egid: int

    @property
    def birth(self):
        return self.pid, self.birth_seconds, self.birth_microseconds

    @property
    def execution(self):
        return self.birth, self.pidversion


def process_valid(p):
    return (type(p) is NativeProcess and integer(p.pid, 1, 2**31-1) and
            integer(p.pidversion, -(2**31), 2**31-1) and
            type(p.audit) is bytes and len(p.audit) == 32 and p.audit != bytes(32) and
            type(p.parent_audit) is bytes and len(p.parent_audit) == 32 and
            integer(p.birth_seconds, 1, 2**63-1) and integer(p.birth_microseconds, 0, 999999) and
            integer(p.ppid, 0, 2**31-1) and integer(p.original_ppid, 0, 2**31-1) and
            integer(p.pgid, 1, 2**31-1) and integer(p.session, 1, 2**31-1) and
            integer(p.parent_pid, 0, 2**31-1) and integer(p.parent_pidversion, -(2**31), 2**31-1) and
            integer(p.euid, 0, 2**32-1) and integer(p.egid, 0, 2**32-1))


@dataclass(frozen=True)
class Origin:
    operation: bytes
    backend: bytes
    observer_epoch: int
    observer: NativeProcess


@dataclass(frozen=True)
class PriorExecution:
    origin: Origin
    process: NativeProcess
    logical_epoch: int


def origin_valid(v):
    return (type(v) is Origin and all(type(b) is bytes and len(b) == 32 and b != bytes(32)
                                    for b in (v.operation, v.backend)) and
            integer(v.observer_epoch, 1, 2**64-1) and process_valid(v.observer))


@dataclass(frozen=True)
class FileFact:
    device: int
    inode: int
    ctime_seconds: int
    ctime_nanoseconds: int
    mode: int
    links: int
    path_truncated: int
    modified: int


@dataclass(frozen=True)
class Fact:
    kind: str
    global_seq: int
    type_seq: int
    origin: Origin
    actor: NativeProcess
    related: NativeProcess | None
    file: FileFact | None
    wait_status: int | None

    def qualification(self):
        return {"evidence_class": "SUPPLIED_SDK_FIELD_FRAME_ONLY", "operation_state": "UNPROVED",
                "genesis_supported": False, "token_authenticity_verified": False,
                "native_emitter_executed": False, "host_qualified": False,
                "population_qualified": False, "containment_qualified": False,
                "settlement_qualified": False, "publication_qualified": False,
                "authorizes_native_query": False, "authorizes_ACK": False,
                "authorizes_path_callback": False}


def terminal_wait(v):
    if not integer(v, 0, 0xffff):
        return False
    signal = v & 0x7f
    return signal == 0 and v & 0xff == 0 or 1 <= signal < 32 and v >> 8 == 0


def decode(frame, origin):
    """Fixed-size shape/identity checking, never a population admission call."""
    if type(frame) is not bytes or len(frame) != FRAME_BYTES or not origin_valid(origin):
        raise ValueError("bounded frame and explicit valid origin required")
    magic, abi, code, version, proof, global_seq, type_seq, op, backend, epoch = HEADER.unpack_from(frame)
    if magic != b"MDESF001" or abi != 1 or code not in KINDS or version != MESSAGE_PROFILE or proof != 0:
        raise ValueError("unsupported or proof-claiming frame")
    rows = [frame[HEADER.size+i*PROCESS.size:HEADER.size+(i+1)*PROCESS.size] for i in range(3)]
    observer, actor = (NativeProcess(*PROCESS.unpack(r)) for r in rows[:2])
    if not process_valid(observer) or not process_valid(actor):
        raise ValueError("invalid process field shape")
    observed_origin = Origin(op, backend, epoch, observer)
    if observed_origin != origin:
        raise ValueError("operation/backend/observer binding differs")
    related = None
    if code in (1, 2):
        related = NativeProcess(*PROCESS.unpack(rows[2]))
        if not process_valid(related):
            raise ValueError("invalid related process")
    elif rows[2] != bytes(PROCESS.size):
        raise ValueError("unexpected related process")
    values = FOOTER.unpack_from(frame, HEADER.size+3*PROCESS.size)
    *file_values, status, reserved = values
    if reserved != 0 or code != 3 and status != 0:
        raise ValueError("unexpected reserved or wait metadata")
    if code == 2 and (actor.birth != related.birth or actor.pidversion == related.pidversion or actor.audit == related.audit):
        raise ValueError("inconsistent pre/post exec pair")
    if code == 3 and not terminal_wait(status):
        raise ValueError("nonterminal or unsupported wait representation")
    file = None
    if code == 4:
        file = FileFact(*file_values)
        if (not 0 <= file.device < 2**32 or file.inode == 0 or file.ctime_seconds < 0 or
                not 0 <= file.ctime_nanoseconds < 1000000000 or file.links == 0 or
                file.path_truncated not in (0, 1) or file.modified not in (0, 1)):
            raise ValueError("invalid file metadata")
    elif any(file_values):
        raise ValueError("unexpected file metadata")
    return Fact(KINDS[code], global_seq, type_seq, origin, actor, related, file, status if code == 3 else None)


def mapping_fact_valid(fact, kind):
    return (type(fact) is Fact and type(fact.kind) is str and fact.kind == kind and
            origin_valid(fact.origin) and process_valid(fact.actor) and process_valid(fact.related) and
            integer(fact.global_seq, 0, 2**64-1) and integer(fact.type_seq, 0, 2**64-1) and
            fact.file is None and fact.wait_status is None)


def fork_fields(fact):
    if not mapping_fact_valid(fact, "FORK"):
        raise ValueError("typed supplied fork fact required")
    parent, child = fact.actor, fact.related
    matches = (parent.pid == child.parent_pid and parent.pidversion == child.parent_pidversion and
               parent.audit == child.parent_audit and parent.pid != child.pid and
               (parent.birth_seconds, parent.birth_microseconds) <= (child.birth_seconds, child.birth_microseconds))
    return {"mapping": "MATCHING_FIELDS_ONLY" if matches else "UNRESOLVED_PARENT_OR_BIRTH",
            "child_birth": child.birth, "parent_execution": parent.execution,
            "parent_birth_from_token": None, "logical_child_epoch": None,
            "enrollment_qualified": False}


def logical_exec_step(fact, prior):
    if (not mapping_fact_valid(fact, "EXEC") or type(prior) is not PriorExecution or
            not origin_valid(prior.origin) or not process_valid(prior.process) or
            not integer(prior.logical_epoch, 1, 2**63-2) or fact.origin != prior.origin or fact.actor != prior.process or
            fact.actor.birth != fact.related.birth or fact.actor.pidversion == fact.related.pidversion or
            fact.actor.audit == fact.related.audit):
        raise ValueError("exact prior and explicit pre/post exec pair required")
    return {"mapping": "SUPPLIED_EXEC_PAIR_ONLY", "birth": fact.actor.birth,
            "pre_native_pidversion": fact.actor.pidversion, "post_native_pidversion": fact.related.pidversion,
            "logical_epoch_from_supplied_prior": prior.logical_epoch+1, "coverage_qualified": False}


def snapshot_delta(before, after):
    if not process_valid(before) or not process_valid(after) or before.execution != after.execution:
        raise ValueError("same birth/native execution required; unobserved exec cannot be inferred")
    return {"mapping": "SUPPLIED_SNAPSHOT_DELTA_UNQUALIFIED_COVERAGE",
            "credentials_changed": (before.euid, before.egid, before.audit) != (after.euid, after.egid, after.audit),
            "relationship_changed": (before.ppid, before.pgid, before.session, before.parent_audit) !=
                                    (after.ppid, after.pgid, after.session, after.parent_audit),
            "parent_birth": None, "transition_mapping_qualified": False}


class UnsupportedGenesis(ValueError):
    pass


def require_enrollment():
    raise UnsupportedGenesis("No supported positive genesis/enrollment acquisition contract is implemented")
