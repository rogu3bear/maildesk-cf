"""Dormant pure-data hypothesis. MODEL/SYNTHETIC ELIGIBILITY is not evidence.

No IO, native transport, callbacks, runtime imports, activation or settlement
issuer. Premises and events are supplied, not authenticated by this module.
"""
from copy import deepcopy
from dataclasses import asdict, dataclass

KINDS = ("FORK", "EXEC", "EXIT", "CLOSE")
SUBSCRIPTIONS = tuple("ES_EVENT_TYPE_NOTIFY_" + k for k in KINDS)
GATES = ("launch_ACK", "direct_child_exit", "stdout_EOF", "stderr_EOF",
         "exact_natural_lease_release", "outside_owner", "CI_zero", "no_sticky_errors")
EFFECTS = ("brokers_excluded", "legacy_capabilities_excluded", "same_uid_writers_excluded")


def integer(value, low=0, high=2**63-1):
    return type(value) is int and low <= value <= high


def digest(value):
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


@dataclass(frozen=True)
class Birth:
    pid: int
    seconds: int
    microseconds: int


@dataclass(frozen=True)
class Process:
    birth: Birth
    exec_epoch: int
    audit_token: str
    uid: int
    gid: int
    parent: Birth | None
    pgid: int
    session: int


@dataclass(frozen=True)
class Binding:
    operation: str
    backend: str
    observer_epoch: int
    observer: Process


@dataclass(frozen=True)
class FileIdentity:
    device: int
    inode: int
    ctime_ns: int
    path_sha256: str
    links: int = 1
    truncated: bool = False


@dataclass(frozen=True)
class Configuration:
    source_sha256: str
    message_version: int
    subscriptions: tuple[str, ...]
    muted: bool
    inverted: bool
    start_file: FileIdentity
    end_file: FileIdentity


@dataclass(frozen=True)
class Member:
    process: Process
    lineage_parent: Birth | None


@dataclass(frozen=True)
class Genesis:
    binding: Binding
    source_sha256: str
    complete: bool
    before_release: bool
    no_prebaseline_activity: bool
    members: tuple[Member, ...]


@dataclass(frozen=True)
class Fork:
    child: Process


@dataclass(frozen=True)
class Exec:
    target: Process


@dataclass(frozen=True)
class Exit:
    wait_status: int


@dataclass(frozen=True)
class Close:
    file: FileIdentity
    slot: str | None = None


@dataclass(frozen=True)
class TransitionFact:
    """Synthetic metadata, never an ES message or subscription."""
    binding: Binding
    process: Process
    target: Process
    after_global: int
    source_sha256: str
    source_kind: str = "UNQUALIFIED_MODEL_SOURCE"


@dataclass(frozen=True)
class Message:
    binding: Binding
    global_seq: int
    type_seq: int
    version: int
    process: Process
    payload: Fork | Exec | Exit | Close


@dataclass(frozen=True)
class Receipt:
    binding: Binding
    source_sha256: str


@dataclass(frozen=True)
class Barrier:
    binding: Binding
    slot: str
    client: str
    result: int
    through_global: int
    after_syscall_return: bool
    outside_handler: bool
    source_sha256: str


@dataclass(frozen=True)
class Premise:
    name: str
    value: bool
    source_sha256: str
    binding: Binding


@dataclass(frozen=True)
class HistoricalUnknown:
    reference_sha256: str
    operation: str | None
    backend: str | None
    observer_epoch: int | None


@dataclass(frozen=True)
class Diagnostic:
    function: str
    result: int | None
    native_errno: int | None
    returned_bytes: int | None
    expected_bytes: int | None
    flavor: int | None
    source_sha256: str | None
    origin: Binding | None


def birth_valid(v):
    return (type(v) is Birth and integer(v.pid, 1, 2**31-1) and
            integer(v.seconds, 1) and integer(v.microseconds, 0, 999999))


def process_valid(v):
    return (type(v) is Process and birth_valid(v.birth) and integer(v.exec_epoch, 1) and
            digest(v.audit_token) and integer(v.uid, 0, 2**32-1) and integer(v.gid, 0, 2**32-1) and
            (v.parent is None or birth_valid(v.parent)) and integer(v.pgid, 1, 2**31-1) and
            integer(v.session, 1, 2**31-1))


def binding_valid(v):
    return (type(v) is Binding and digest(v.operation) and digest(v.backend) and
            integer(v.observer_epoch, 1) and process_valid(v.observer))


def file_valid(v):
    return (type(v) is FileIdentity and integer(v.device) and integer(v.inode, 1) and
            integer(v.ctime_ns, 1) and digest(v.path_sha256) and type(v.links) is int and
            v.links == 1 and v.truncated is False)


def configuration_valid(v):
    return (type(v) is Configuration and digest(v.source_sha256) and
            integer(v.message_version, 5, 64) and type(v.subscriptions) is tuple and
            len(v.subscriptions) == len(SUBSCRIPTIONS) and
            all(type(k) is str and k in SUBSCRIPTIONS for k in v.subscriptions) and
            set(v.subscriptions) == set(SUBSCRIPTIONS) and v.muted is False and v.inverted is False and
            file_valid(v.start_file) and file_valid(v.end_file) and
            (v.start_file.device, v.start_file.inode) != (v.end_file.device, v.end_file.inode))


def terminal_wait_status(value):
    """Conservative Darwin wait-format subset, not arbitrary uint32 metadata.

    SDK sys/wait.h W_EXITCODE/WCOREFLAG/_WSTATUS and sys/signal.h NSIG=32:
    ordinary exit byte or a supported signal with optional core bit. Stop and
    continue encodings have low7 bits127 and cannot close an EXIT fact. Other
    encodings remain unsupported, never normalized into a terminal result.
    """
    if not integer(value, 0, 0xffff):
        return False
    signal = value & 0x7f
    return (signal == 0 and value & 0xff == 0 or
            1 <= signal < 32 and value >> 8 == 0)


def diagnostic_valid(v):
    return (type(v) is Diagnostic and type(v.function) is str and
            v.function in ("proc_pidinfo", "sysctl", "es_subscribe", "es_sync_client", "fixture") and
            (v.result is None or integer(v.result, -(2**63))) and
            (v.native_errno is None or integer(v.native_errno, 0, 4096)) and
            all(x is None or integer(x, 0, 2**31-1) for x in (v.returned_bytes, v.expected_bytes, v.flavor)) and
            (v.source_sha256 is None or digest(v.source_sha256)) and
            (v.origin is None or binding_valid(v.origin)))


class PositiveEventModel:
    """Finite supplied-event model. This type cannot authorize any operation."""
    def __init__(self, binding, configuration, *, historical_unknowns=(), birth_limit=64, event_limit=4096):
        if not binding_valid(binding):
            raise ValueError("Explicit bounded synthetic binding required")
        c = configuration
        if not configuration_valid(c):
            raise ValueError("Exact synthetic configuration and distinct sentinels required")
        if not integer(birth_limit, 1, 64) or not integer(event_limit, 1, 4096):
            raise ValueError("Finite model limits required")
        if (type(historical_unknowns) is not tuple or len(historical_unknowns) > 64 or
                any(type(v) is not HistoricalUnknown or not digest(v.reference_sha256) or
                    any(x is not None and not digest(x) for x in (v.operation, v.backend)) or
                    v.observer_epoch is not None and not integer(v.observer_epoch, 1)
                    for v in historical_unknowns)):
            raise ValueError("Bounded historical references required")
        self._binding, self._config = binding, c
        self._history = historical_unknowns
        self._birth_limit, self._event_limit = birth_limit, event_limit
        self._phase, self._genesis = "NEW", None
        self._members, self._types, self._type_counts = {}, {}, {}
        self._event_count, self._global = 0, None
        self._transition_count = 0
        self._witnesses, self._barriers = {}, {}
        self._release, self._closure = None, None
        self._effects, self._gates = None, None
        self._first_uncertainty = self._first_diagnostic = self._first_native = None
        self._first_rejection = None

    def _fail(self, reason, raw=None, *, rejected=False):
        if self._first_uncertainty is None:
            self._first_uncertainty = {"reason": reason, "accepted_events": self._event_count,
                                       "binding": asdict(self._binding), "raw": deepcopy(raw)}
        if rejected and self._first_rejection is None:
            self._first_rejection = {"reason": reason}
        return self.snapshot()

    def _receipt_valid(self, v):
        return (type(v) is Receipt and binding_valid(v.binding) and
                v.binding == self._binding and digest(v.source_sha256))

    def note_configuration(self, v):
        # Equality to the already validated frozen contract permits no new fields,
        # muting, subscriptions or epoch. It cannot replace the original contract.
        if not configuration_valid(v) or v != self._config:
            return self._fail("configuration_changed_or_unqualified", rejected=True)
        return self.snapshot()

    def admit_genesis(self, v):
        if (type(v) is not Genesis or not binding_valid(v.binding) or v.binding != self._binding or not digest(v.source_sha256) or
                v.complete is not True or v.before_release is not True or v.no_prebaseline_activity is not True or
                type(v.members) is not tuple or not 1 <= len(v.members) <= self._birth_limit or
                any(type(m) is not Member or not process_valid(m.process) or
                    m.lineage_parent is not None and not birth_valid(m.lineage_parent) for m in v.members)):
            return self._fail("invalid_or_incomplete_genesis", rejected=True)
        births = {m.process.birth for m in v.members}
        if (len(births) != len(v.members) or len({b.pid for b in births}) != len(births) or
                self._binding.observer.birth in births or any(b.pid == self._binding.observer.birth.pid for b in births)):
            return self._fail("genesis_identity_conflict")
        parents = {m.process.birth: m.lineage_parent for m in v.members}
        for member in v.members:
            seen, parent = {member.process.birth}, member.lineage_parent
            if member.process.parent != parent:
                return self._fail("genesis_parent_conflict")
            if (parent is not None and (member.process.birth.seconds, member.process.birth.microseconds) <
                    (parent.seconds, parent.microseconds)):
                return self._fail("genesis_birth_precedes_parent")
            while parent != self._binding.observer.birth:
                if parent in seen or parent not in parents:
                    return self._fail("genesis_not_rooted_or_cyclic")
                seen.add(parent)
                parent = parents[parent]
        if self._first_uncertainty:
            return self.snapshot()
        if self._phase != "NEW":
            return self._fail("genesis_replacement")
        self._genesis = asdict(v)
        self._members = {m.process.birth: {"current": m.process, "lineage_parent": m.lineage_parent,
                                         "terminal": None, "last_transition": None} for m in v.members}
        self._phase = "GENESIS"
        return self.snapshot()

    def _message_kind(self, v):
        if (type(v) is not Message or not binding_valid(v.binding) or not process_valid(v.process) or
                not integer(v.global_seq, 0, 2**64-1) or not integer(v.type_seq, 0, 2**64-1) or
                not integer(v.version, 5, 64)):
            return None
        p = v.payload
        if type(p) is Fork and process_valid(p.child):
            return "FORK"
        if type(p) is Exec and process_valid(p.target):
            return "EXEC"
        if type(p) is Exit and integer(p.wait_status, 0, 2**31-1):
            return "EXIT"
        if type(p) is Close and file_valid(p.file) and (p.slot is None or type(p.slot) is str and p.slot in ("start", "end")):
            return "CLOSE"
        return None

    def observe(self, v):
        kind = self._message_kind(v)
        if kind is None:
            return self._fail("malformed_message", rejected=True)
        raw = asdict(v)
        if kind == "EXIT" and not terminal_wait_status(v.payload.wait_status):
            return self._fail("nonterminal_or_unsupported_wait_status", raw)
        if v.binding != self._binding or v.version != self._config.message_version:
            return self._fail("binding_or_version_changed", raw)
        if self._first_uncertainty:
            return self.snapshot()
        if self._event_count == self._event_limit:
            return self._fail("event_bound", raw)
        if self._global is not None and v.global_seq != self._global + 1:
            return self._fail("global_sequence_gap_or_reorder", raw)
        if kind in self._types and v.type_seq != self._types[kind] + 1:
            return self._fail("type_sequence_gap_or_reorder", raw)
        if self._phase == "COMPLETE":
            return self._fail("message_after_end_barrier", raw)
        observer_event = v.process == self._binding.observer
        node = self._members.get(v.process.birth)
        if not observer_event and (node is None or node["terminal"] is not None or v.process != node["current"]):
            return self._fail("unbound_terminal_or_changed_execution", raw)
        if kind == "CLOSE":
            pair = (v.payload.file.device, v.payload.file.inode)
            for slot, expected in (("start", self._config.start_file), ("end", self._config.end_file)):
                if pair == (expected.device, expected.inode) and (v.payload.slot != slot or v.payload.file != expected):
                    return self._fail("unmarked_or_mismatched_sentinel", raw)
        if kind == "CLOSE" and v.payload.slot is not None:
            slot = v.payload.slot
            expected = self._config.start_file if slot == "start" else self._config.end_file
            phase = "GENESIS" if slot == "start" else "QUIESCENT"
            if not observer_event or v.payload.file != expected or self._phase != phase or slot in self._witnesses:
                return self._fail("sentinel_identity_or_timing", raw)
            self._witnesses[slot] = raw
            self._phase = "START_WITNESS" if slot == "start" else "END_WITNESS"
        else:
            if self._phase != "ACTIVE" or self._closure is not None:
                return self._fail("activity_outside_released_span", raw)
            if kind != "CLOSE" and observer_event:
                return self._fail("observer_lifecycle_changed", raw)
            if kind == "FORK":
                child = v.payload.child
                if (child.birth in self._members or child.birth.pid == self._binding.observer.birth.pid or
                        child.parent != v.process.birth or child.exec_epoch != 1 or
                        (child.birth.seconds, child.birth.microseconds) < (v.process.birth.seconds, v.process.birth.microseconds) or
                        any(n["terminal"] is None and b.pid == child.birth.pid for b, n in self._members.items())):
                    return self._fail("fork_birth_or_parent_conflict", raw)
                if len(self._members) == self._birth_limit:
                    return self._fail("birth_bound", raw)
                self._members[child.birth] = {"current": child, "lineage_parent": v.process.birth,
                                              "terminal": None, "last_transition": None}
            elif kind == "EXEC":
                target = v.payload.target
                expected_epoch = v.process.exec_epoch + 1
                if (target.birth != v.process.birth or target.exec_epoch != expected_epoch or
                        target == v.process or target.parent == target.birth):
                    return self._fail("execution_or_transition_conflict", raw)
                node["current"] = target
            elif kind == "EXIT":
                node["terminal"] = raw
        self._global = v.global_seq
        self._types[kind] = v.type_seq
        self._type_counts[kind] = self._type_counts.get(kind, 0) + 1
        self._event_count += 1
        return self.snapshot()

    def note_transition(self, v):
        if (type(v) is not TransitionFact or not binding_valid(v.binding) or v.binding != self._binding or
                not process_valid(v.process) or not process_valid(v.target) or
                not integer(v.after_global, 0, 2**64-1) or not digest(v.source_sha256) or
                type(v.source_kind) is not str or v.source_kind != "UNQUALIFIED_MODEL_SOURCE"):
            return self._fail("invalid_synthetic_transition_fact", rejected=True)
        if self._first_uncertainty:
            return self.snapshot()
        node = self._members.get(v.process.birth)
        if self._transition_count == self._event_limit:
            return self._fail("synthetic_transition_bound", asdict(v))
        if (self._phase != "ACTIVE" or v.after_global != self._global or node is None or
                node["terminal"] is not None or node["current"] != v.process or
                v.target.birth != v.process.birth or v.target.exec_epoch != v.process.exec_epoch or
                v.target == v.process or v.target.parent == v.target.birth):
            return self._fail("synthetic_transition_conflict", asdict(v))
        # Supplied metadata does not occupy, skip or advance a provider counter.
        node["current"], node["last_transition"] = v.target, asdict(v)
        self._transition_count += 1
        return self.snapshot()

    def note_barrier(self, v):
        if (type(v) is not Barrier or not binding_valid(v.binding) or v.binding != self._binding or type(v.slot) is not str or
                v.slot not in ("start", "end") or type(v.client) is not str or v.client != "LIVE" or
                type(v.result) is not int or v.result != 0 or not integer(v.through_global, 0, 2**64-1) or
                v.after_syscall_return is not True or v.outside_handler is not True or not digest(v.source_sha256)):
            return self._fail("invalid_or_nonlive_barrier", rejected=True)
        if self._first_uncertainty:
            return self.snapshot()
        phase = "START_WITNESS" if v.slot == "start" else "END_WITNESS"
        if self._phase != phase or v.slot not in self._witnesses or v.through_global != self._global:
            return self._fail("barrier_without_delivered_witness_or_wrong_span", asdict(v))
        self._barriers[v.slot] = asdict(v)
        self._phase = "READY" if v.slot == "start" else "COMPLETE"
        return self.snapshot()

    def release(self, v):
        if not self._receipt_valid(v):
            return self._fail("invalid_release_receipt", rejected=True)
        if self._first_uncertainty:
            return self.snapshot()
        if self._phase != "READY":
            return self._fail("release_before_admission_or_repeated")
        self._release, self._phase = asdict(v), "ACTIVE"
        return self.snapshot()

    def close_creation(self, v):
        if not self._receipt_valid(v):
            return self._fail("invalid_creation_closure", rejected=True)
        if self._first_uncertainty:
            return self.snapshot()
        if self._phase != "ACTIVE" or any(n["terminal"] is None for n in self._members.values()):
            return self._fail("creation_closure_with_live_or_unreleased_producer")
        self._closure, self._phase = asdict(v), "QUIESCENT"
        return self.snapshot()

    def note_premises(self, effects, gates):
        def valid(values, names):
            return (type(values) is tuple and len(values) == len(names) and
                    all(type(p) is Premise and type(p.name) is str and p.name in names and
                        type(p.value) is bool and digest(p.source_sha256) and binding_valid(p.binding) and
                        p.binding == self._binding for p in values) and
                    len({p.name for p in values}) == len(names))
        if not valid(effects, EFFECTS) or not valid(gates, GATES):
            return self._fail("invalid_supplied_premises", rejected=True)
        if self._first_uncertainty:
            return self.snapshot()
        if self._effects is not None or self._gates is not None:
            return self._fail("premise_replacement")
        self._effects, self._gates = tuple(effects), tuple(gates)
        return self.snapshot()

    def note_uncertainty(self, v):
        if not diagnostic_valid(v):
            return self._fail("malformed_diagnostic", rejected=True)
        raw = asdict(v)
        if self._first_diagnostic is None:
            self._first_diagnostic = raw
        if self._first_native is None and (v.result is not None and v.result < 0 or
                                          v.native_errno is not None and v.native_errno > 0):
            self._first_native = raw
        return self._fail("supplied_acquisition_uncertainty", raw)

    def expire_span(self):
        """Supplied fixture timeout, no timer/clock or host observation."""
        return self._fail("supplied_timeout_or_missing_tail_witness")

    def snapshot(self):
        coverage = self._phase == "COMPLETE" and self._first_uncertainty is None
        effects = self._effects is not None and all(p.value for p in self._effects)
        gates = self._gates is not None and all(p.value for p in self._gates)
        return deepcopy({
            "schema": "maildesk-positive-event-model/v1", "evidence_class": "MODEL/SYNTHETIC ELIGIBILITY",
            "operative_scope": "G", "hypothetical_scope": "P", "operation_state": "UNPROVED",
            "binding": asdict(self._binding), "configuration": asdict(self._config), "phase": self._phase,
            "genesis": self._genesis, "release": self._release, "creation_closure": self._closure,
            "accepted_events": self._event_count, "last_global_seq": self._global,
            "accepted_synthetic_transitions": self._transition_count,
            "last_type_seq": self._types, "type_counts": self._type_counts,
            "witnesses": self._witnesses, "barriers": self._barriers,
            "members": [{"current": asdict(n["current"]),
                         "lineage_parent": asdict(n["lineage_parent"]) if n["lineage_parent"] else None,
                         "terminal": n["terminal"], "last_synthetic_transition": n["last_transition"]}
                        for n in self._members.values()],
            "transition_mapping_qualified": False,
            "supplied_effect_premises": [asdict(p) for p in self._effects] if self._effects else None,
            "supplied_independent_gates": [asdict(p) for p in self._gates] if self._gates else None,
            "model_coverage_eligible": coverage, "model_effects_eligible": effects,
            "model_independent_gates_eligible": gates, "model_eligible": coverage and effects and gates,
            "first_uncertainty": self._first_uncertainty, "first_supplied_diagnostic": self._first_diagnostic,
            "first_native_failure": self._first_native, "first_rejected_input": self._first_rejection,
            "model_no_query_ACK_path_latch": self._first_uncertainty is not None,
            "historical_unknowns": [asdict(h) for h in self._history], "global_obligation_resolved": False,
            "runtime_permission_qualified": False, "host_qualified": False, "population_qualified": False,
            "containment_qualified": False, "settlement_qualified": False, "publication_qualified": False,
            "authorizes_native_query": False, "authorizes_ACK": False, "authorizes_path_callback": False,
        })
