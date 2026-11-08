"""Dormant synthetic acquisition ledger. No IO, reader, or settlement issuer.

Typed inputs describe supplied observations; this module does not authenticate
them or infer runtime permission. Every qualification result remains false.
"""
from copy import deepcopy
from dataclasses import asdict, dataclass
import hashlib
import json

LIMIT = 16384
GATES = ("launch_ACK", "direct_child_exit", "stdout_EOF", "stderr_EOF",
         "exact_natural_lease_release", "outside_owner", "CI_zero", "no_sticky_errors", "no_uncertainty",
         "complete_positive_generation_ends")


@dataclass(frozen=True)
class Birth:
    pid: int
    seconds: int
    microseconds: int


@dataclass(frozen=True)
class Identity:
    birth: Birth
    uid: int
    ppid: int
    pgid: int
    status: int = 2
    flags: int = 0


@dataclass(frozen=True)
class Read:
    stage: str
    result: int
    native_errno: int | None
    returned_bytes: int = 0
    row: Identity | None = None
    function: str = "sysctl"
    expected_bytes: int = 0
    flavor: int | None = None


@dataclass(frozen=True)
class Candidate:
    listed: Identity | None
    reads: tuple[Read, ...] = ()
    listed_pid: int | None = None


@dataclass(frozen=True)
class Scan:
    result: int
    native_errno: int | None
    returned_bytes: int
    capacity_bytes: int
    candidates: tuple[Candidate, ...]
    function: str = "sysctl"
    producer_sha256: str | None = None


@dataclass(frozen=True)
class Layout:
    function: str
    flavor: int | None
    expected_bytes: int


@dataclass(frozen=True)
class Origin:
    operation: str | None = None
    backend: str | None = None
    observer_epoch: int | None = None


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def valid_digest(value):
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def integer(value):
    return type(value) is int and -(2**63) <= value < 2**63


def birth_valid(value):
    return (type(value) is Birth and all(integer(v) for v in (value.pid, value.seconds, value.microseconds)) and
            0 < value.pid < 2**31 and value.seconds > 0 and 0 <= value.microseconds < 1_000_000)


def identity_valid(value, uid, exiting_flag):
    return (type(value) is Identity and birth_valid(value.birth) and
            all(integer(v) for v in (value.uid, value.ppid, value.pgid, value.status, value.flags)) and
            value.uid == uid and value.ppid >= 0 and value.pgid > 0 and value.status in (2, 3, 4, 6, 7) and
            0 <= value.flags < 2**32 and not value.flags & exiting_flag)


class PopulationLedger:
    """Latest acquisition and immutable first gaps; not a membership oracle.

    Successful samples replace the latest sample, not error history. Generation
    history retains first/last observations; it makes no interval-coverage claim.
    Input bounds are checked before copying; overflow is explicit and sticky.
    """
    def __init__(self, operation, backend, observer, *, record_bytes, exiting_flag, identity_layouts, listing_function="sysctl",
                 admitted_history=(), candidate_limit=LIMIT, history_limit=LIMIT,
                 error_limit=LIMIT, epoch_limit=64, terminal_limit=LIMIT):
        if not valid_digest(operation) or not valid_digest(backend):
            raise ValueError("Explicit operation/backend digest required")
        if not integer(exiting_flag) or exiting_flag <= 0 or exiting_flag & (exiting_flag - 1):
            raise ValueError("Explicit SDK exiting flag required")
        if not identity_valid(observer, observer.uid if type(observer) is Identity else None, exiting_flag):
            raise ValueError("Complete synthetic observer identity required")
        if not integer(record_bytes) or not 0 < record_bytes <= 65536:
            raise ValueError("Bounded SDK record size required")
        if (type(listing_function) is not str or listing_function not in ("sysctl", "proc_listpids") or type(identity_layouts) is not tuple or
                not 0 < len(identity_layouts) <= 16 or any(type(v) is not Layout or
                type(v.function) is not str or v.function not in ("sysctl", "proc_pidinfo") or
                not integer(v.expected_bytes) or not 0 < v.expected_bytes <= 65536 or
                (v.flavor is not None if v.function == "sysctl" else not integer(v.flavor) or v.flavor <= 0)
                for v in identity_layouts)):
            raise ValueError("Explicit bounded native function/layout declarations required")
        if len({(v.function, v.flavor) for v in identity_layouts}) != len(identity_layouts):
            raise ValueError("Duplicate native layout declaration")
        limits = (candidate_limit, history_limit, error_limit, epoch_limit, terminal_limit)
        if any(type(v) is not int or not 0 < v <= LIMIT for v in limits):
            raise ValueError("Invalid ledger bound")
        if type(admitted_history) is not tuple or len(admitted_history) > history_limit or any(not birth_valid(b) for b in admitted_history):
            raise ValueError("Invalid supplied admission history")
        self._operation, self._backend, self._observer = operation, backend, observer
        self._record_bytes, self._exiting_flag = record_bytes, exiting_flag
        self._layouts, self._listing_function = identity_layouts, listing_function
        self._limits = dict(zip(("candidates", "history", "errors", "epochs", "terminals"), limits))
        self._admitted = frozenset(admitted_history)
        self._sequence = 0
        self._epochs = [{"index": 1, "backend": backend, "observer": asdict(observer)}]
        self._history, self._gaps, self._terminals = {}, {}, {}
        self._overflow = set()
        self._latest = None
        self._first_native_failure = None
        self._first_acquisition_diagnostic = None
        self._gates = dict.fromkeys(GATES)

    def _gap(self, kind, subject, *, native_errno=None, source=None, raw=None, origin=None):
        # errno=None is deliberately different from EPERM or an inferred cause.
        row = {"epoch": len(self._epochs), "first_sequence": self._sequence, "kind": kind,
               "subject": subject, "native_errno": native_errno, "source": source, "raw": raw,
               "origin": asdict(origin if origin is not None else Origin(self._operation, self._backend, len(self._epochs)))}
        key = digest({k: row[k] for k in ("epoch", "kind", "subject", "native_errno", "source", "raw", "origin")})
        if self._first_acquisition_diagnostic is None:
            self._first_acquisition_diagnostic = deepcopy(row)
        if key not in self._gaps:
            if len(self._gaps) == self._limits["errors"]:
                self._overflow.add("errors")
            else:
                self._gaps[key] = deepcopy(row)

    def note_gap(self, kind, subject, *, native_errno=None, source=None, origin=Origin()):
        if (type(kind) is not str or not 0 < len(kind) <= 64 or
                type(subject) is not str or not 0 < len(subject) <= 128 or
                native_errno is not None and (not integer(native_errno) or not 0 <= native_errno <= 4096) or
                source is not None and not valid_digest(source) or type(origin) is not Origin or
                any(v is not None and not valid_digest(v) for v in (origin.operation, origin.backend)) or
                origin.observer_epoch is not None and (not integer(origin.observer_epoch) or origin.observer_epoch <= 0)):
            self._gap("invalid_gap_input", "diagnostic")
            raise ValueError("Invalid synthetic gap")
        self._gap(kind, subject, native_errno=native_errno, source=source, origin=origin)

    def start_epoch(self, backend, observer):
        if not valid_digest(backend) or not identity_valid(observer, self._observer.uid, self._exiting_flag):
            self._gap("invalid_epoch", "backend/observer")
            raise ValueError("Invalid synthetic epoch")
        self._gap("epoch_boundary", "new observations cannot repair prior coverage")
        if len(self._epochs) == self._limits["epochs"]:
            self._overflow.add("epochs")
            return
        self._epochs.append({"index": len(self._epochs) + 1, "backend": backend, "observer": asdict(observer)})
        self._backend, self._observer = backend, observer
        # Prior candidate, error, terminal and latest-scan evidence stays intact.

    def _projection(self, candidate):
        reads = candidate.reads
        listed = candidate.listed
        if listed is None:
            if not reads:
                return "projection_unexamined", None
            first = reads[0]
            reason = self._identity_read(first, "B1")
            if reason:
                return reason, None
            listed = first.row
            if listed.birth.pid != candidate.listed_pid:
                return "listed_pid_identity_mismatch", listed
            reads = reads[1:]
        if not identity_valid(listed, self._observer.uid, self._exiting_flag):
            return "listed_identity_or_foreign_uid_unresolved", listed
        stages = ("S1", "B2", "S2", "B3")
        if not reads:
            return "projection_unexamined", listed
        rows, sessions = [listed], []
        for index, read in enumerate(reads):
            if index >= len(stages):
                return "projection_order_or_shape", listed
            if type(read) is not Read or read.stage != stages[index]:
                return "projection_order_or_shape", listed
            if read.stage.startswith("S"):
                if read.result < 0 or read.native_errno not in (None, 0):
                    return "native_denied_or_failed", listed
                if (read.function != "getsid" or read.native_errno != 0 or read.result <= 0 or
                        read.returned_bytes != 0 or read.expected_bytes != 0 or read.row is not None or read.flavor is not None):
                    return "session_unresolved", listed
                sessions.append(read.result)
            else:
                reason = self._identity_read(read, stages[index])
                if reason:
                    return reason, listed
                if read.row.birth != listed.birth:
                    return "identity_owner_or_birth_drift", listed
                rows.append(read.row)
        if len(reads) != len(stages):
            return "projection_unexamined_tail", listed
        if len(set(sessions)) != 1 or len({(r.ppid, r.pgid) for r in rows}) != 1:
            return "relationship_gap", listed
        return None, listed

    def _identity_read(self, read, stage):
        if read.stage != stage:
            return "projection_order_or_shape"
        if read.result < 0 or read.native_errno not in (None, 0):
            return "native_denied_or_failed"
        if read.native_errno != 0:
            return "native_errno_unresolved"
        if (not 0 < read.expected_bytes <= 65536 or read.returned_bytes != read.expected_bytes or
                read.function not in ("sysctl", "proc_pidinfo") or
                read.function == "proc_pidinfo" and (read.flavor is None or read.flavor <= 0) or
                Layout(read.function, read.flavor, read.expected_bytes) not in self._layouts or
                read.result != (read.returned_bytes if read.function == "proc_pidinfo" else 0)):
            return "partial_or_malformed_identity_read"
        if not identity_valid(read.row, self._observer.uid, self._exiting_flag):
            return "identity_owner_or_birth_drift"
        return None

    def observe(self, scan):
        if type(scan) is not Scan or type(scan.candidates) is not tuple:
            self._gap("invalid_scan_input", "table")
            raise ValueError("Typed synthetic scan required")
        if self._sequence == 2**63 - 1:
            self._overflow.add("sequence")
            return self.snapshot()
        self._sequence += 1
        supplied = len(scan.candidates)
        retained = scan.candidates[:self._limits["candidates"]]
        local = []
        if (type(scan.function) is not str or scan.function != self._listing_function or
                scan.producer_sha256 is not None and not valid_digest(scan.producer_sha256) or
                not all(integer(v) for v in (scan.result, scan.returned_bytes, scan.capacity_bytes)) or
                scan.native_errno is not None and not integer(scan.native_errno)):
            local.append("malformed_table_result")
        elif (scan.result != (scan.returned_bytes if scan.function == "proc_listpids" else 0) or scan.native_errno != 0):
            local.append("native_table_failure")
        elif (scan.capacity_bytes != (self._limits["candidates"] + 1) * self._record_bytes or
              not 0 < scan.returned_bytes < scan.capacity_bytes or scan.returned_bytes % self._record_bytes or
              scan.returned_bytes != supplied * self._record_bytes):
            local.append("table_bytes_or_capacity")
        if supplied >= self._limits["candidates"]:
            local.append("table_candidate_bound")
        if supplied > len(retained):
            self._overflow.add("candidates")
        # Shape/bound rejection of a successful call is acquisition uncertainty,
        # not evidence that the native function failed. Keep the planes distinct.
        if (type(scan.function) is str and scan.function == self._listing_function and integer(scan.result) and
                (scan.result < 0 or integer(scan.native_errno) and scan.native_errno > 0) and
                self._first_native_failure is None):
            self._first_native_failure = {"operation": self._operation, "epoch": len(self._epochs),
                "backend": self._backend, "sequence": self._sequence,
                "function": scan.function if type(scan.function) is str and scan.function in ("sysctl", "proc_listpids") else None,
                "result": scan.result if integer(scan.result) else None,
                "native_errno": scan.native_errno if integer(scan.native_errno) else None,
                "returned_bytes": scan.returned_bytes if integer(scan.returned_bytes) else None,
                "capacity_bytes": scan.capacity_bytes if integer(scan.capacity_bytes) else None,
                "producer_sha256": scan.producer_sha256 if valid_digest(scan.producer_sha256) else None}
        observations, pids, seen_observer = [], set(), False
        for reason in dict.fromkeys(local):
            self._gap(reason, "table", native_errno=scan.native_errno if integer(scan.native_errno) else None,
                      raw={"function": scan.function if type(scan.function) is str and scan.function in ("sysctl", "proc_listpids") else None,
                           "result": scan.result if integer(scan.result) else None,
                           "returned_bytes": scan.returned_bytes if integer(scan.returned_bytes) else None,
                           "capacity_bytes": scan.capacity_bytes if integer(scan.capacity_bytes) else None})
        for index, candidate in enumerate(retained):
            if (type(candidate) is not Candidate or
                    candidate.listed is not None and (type(candidate.listed) is not Identity or type(candidate.listed.birth) is not Birth) or
                    candidate.listed_pid is not None and not integer(candidate.listed_pid) or
                    candidate.listed is None and not integer(candidate.listed_pid) or
                    type(candidate.reads) is not tuple or
                    len(candidate.reads) > (5 if candidate.listed is None else 4) or any(type(r) is not Read for r in candidate.reads)):
                supplied_reads = len(candidate.reads) if type(candidate) is Candidate and type(candidate.reads) is tuple else 0
                raw = {"index": index, "state": "invalid_candidate_shape", "supplied_read_count": supplied_reads}
                observations.append(raw); local.append("invalid_candidate_shape")
                self._gap("invalid_candidate_shape", str(index), raw=raw)
                continue
            row = candidate.listed
            # Typed fields are still checked before bounded JSON/deep copying.
            all_rows = ([row] if row is not None else []) + [r.row for r in candidate.reads if r.row is not None]
            if (any(type(r) is not Identity or type(r.birth) is not Birth or
                    not all(integer(v) for v in (*asdict(r.birth).values(), r.uid, r.ppid, r.pgid, r.status, r.flags)) for r in all_rows) or
                    any(type(r.stage) is not str or len(r.stage) > 8 or
                        type(r.function) is not str or r.function not in ("sysctl", "getsid", "proc_pidinfo") or
                        not all(integer(v) for v in (r.result, r.returned_bytes, r.expected_bytes)) or
                        r.flavor is not None and not integer(r.flavor) or
                        r.native_errno is not None and not integer(r.native_errno) for r in candidate.reads)):
                raw = {"index": index, "state": "invalid_candidate_fields", "supplied_read_count": len(candidate.reads)}
                observations.append(raw); local.append("invalid_candidate_fields")
                self._gap("invalid_candidate_fields", str(index), raw=raw)
                continue
            reason, identity = self._projection(candidate)
            pid = candidate.listed_pid if candidate.listed_pid is not None else row.birth.pid
            if identity is not None and identity.birth.pid != pid:
                reason = "listed_pid_identity_mismatch"
            if not 0 < pid < 2**31:
                reason = "invalid_listed_pid"
            if pid in pids:
                reason = "duplicate_pid"
            pids.add(pid)
            seen_observer |= identity == self._observer and reason is None
            birth = identity.birth if identity is not None else None
            subject = str(birth) if birth is not None else "unbound PID " + str(pid)
            raw = {"index": index, "listed": asdict(row) if row is not None else None, "listed_pid": pid,
                   "reads": [asdict(r) for r in candidate.reads], "supplied_read_count": len(candidate.reads),
                   "acquisition": "unresolved" if reason else "resolved", "reason": reason,
                   "in_admitted_history": birth in self._admitted if birth is not None else False,
                   "ownership": "unknown", "nonownership": "unknown", "parent_birth_bound": False}
            observations.append(raw)
            if reason:
                local.append(reason)
                denied = next((r for r in candidate.reads if r.result < 0 or
                               integer(r.native_errno) and r.native_errno > 0), None)
                if denied and self._first_native_failure is None:
                    self._first_native_failure = {"operation": self._operation, "epoch": len(self._epochs),
                        "backend": self._backend, "sequence": self._sequence, "listed_pid": pid,
                        "producer_sha256": scan.producer_sha256, **asdict(denied)}
                self._gap(reason, subject, native_errno=denied.native_errno if denied else None, raw=raw)
            if identity != self._observer:
                self._gap("lineage_generation_binding_unproved", subject, raw=raw)
                if birth not in self._admitted:
                    self._gap("unbound_candidate", subject, raw=raw)
            key = (len(self._epochs), birth if birth is not None else ("unbound_pid", pid))
            if key not in self._history:
                if len(self._history) == self._limits["history"]:
                    self._overflow.add("history")
                else:
                    self._history[key] = {"epoch": len(self._epochs), "first_sequence": self._sequence,
                                          "first": deepcopy(raw), "last_sequence": self._sequence, "last": deepcopy(raw)}
            else:
                self._history[key]["last_sequence"] = self._sequence
                self._history[key]["last"] = deepcopy(raw)
        if not seen_observer: local.append("observer_missing_or_unresolved")
        for reason in dict.fromkeys(local):
            self._gap(reason, "table", native_errno=scan.native_errno if integer(scan.native_errno) else None)
        resolved = sum(r.get("acquisition") == "resolved" for r in observations)
        attempted = sum(bool(r.get("supplied_read_count")) for r in observations)
        self._latest = {"epoch": len(self._epochs), "sequence": self._sequence, "backend": self._backend,
                        "function": scan.function if type(scan.function) is str and scan.function in ("sysctl", "proc_listpids") else None,
                        "producer_sha256": scan.producer_sha256 if valid_digest(scan.producer_sha256) else None,
                        "native_result": scan.result if integer(scan.result) else None,
                        "native_errno": scan.native_errno if integer(scan.native_errno) else None,
                        "returned_bytes": scan.returned_bytes if integer(scan.returned_bytes) else None,
                        "capacity_bytes": scan.capacity_bytes if integer(scan.capacity_bytes) else None,
                        "state": "unknown" if local or self._overflow else "complete_scoped_acquisition",
                        "supplied_candidates": supplied, "accounted_candidates": len(observations),
                        "attempted_candidates": attempted, "resolved_candidates": resolved,
                        "unresolved_candidates": attempted - resolved,
                        "unexamined_candidates": len(observations) - attempted, "omitted_by_bound": supplied - len(retained),
                        "candidates": observations, "errors": list(dict.fromkeys(local))}
        return self.snapshot()

    def note_terminal(self, birth, receipt_sha256):
        if not birth_valid(birth) or not valid_digest(receipt_sha256):
            self._gap("invalid_terminal_reference", "watch")
            raise ValueError("Invalid supplied terminal reference")
        key = (birth, receipt_sha256)
        if key not in self._terminals:
            if len(self._terminals) == self._limits["terminals"]:
                self._overflow.add("terminals")
            else:
                self._terminals[key] = {"birth": asdict(birth), "receipt_sha256": receipt_sha256,
                                        "provenance": "supplied reference; not revalidated or promoted"}

    def note_gates(self, values):
        if (type(values) is not dict or any(type(k) is not str for k in values) or
                set(values) != set(GATES) or any(v is not None and type(v) is not bool for v in values.values())):
            self._gap("invalid_gate_input", "independent prerequisites")
            raise ValueError("All independent gates must be explicit synthetic observations")
        self._gates = dict(values)

    def snapshot(self):
        unmet = [name for name, value in self._gates.items() if value is not True]
        if self._gaps or self._overflow:
            unmet = sorted(set(unmet) | {"no_sticky_errors", "no_uncertainty"})
        return deepcopy({"schema": "maildesk-population-ledger-prototype/v1", "proof_class": "synthetic",
                         "operation": self._operation, "epochs": self._epochs, "scan_count": self._sequence,
                         "native_contract": {"listing_function": self._listing_function, "listing_record_bytes": self._record_bytes,
                             "identity_layouts": [asdict(v) for v in self._layouts], "exiting_flag": self._exiting_flag},
                         "latest_population": self._latest, "candidate_history": list(self._history.values()),
                         "retained_gaps": list(self._gaps.values()), "storage_exhausted": sorted(self._overflow),
                         "first_native_failure": self._first_native_failure,
                         "first_acquisition_diagnostic": self._first_acquisition_diagnostic,
                         "terminal_references": list(self._terminals.values()), "independent_gates": self._gates,
                         "unmet_prerequisites": unmet, "operation_state": "UNPROVED",
                         "first_uncertainty_latched": bool(self._gaps or self._overflow),
                         "authorizes_native_query": False, "authorizes_ACK": False, "authorizes_path_callback": False,
                         "runtime_permission_qualified": False, "host_qualified": False,
                         "containment_qualified": False, "settlement_qualified": False})
