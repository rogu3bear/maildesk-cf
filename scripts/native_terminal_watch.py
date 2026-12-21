"""Dormant injected watch ABI: individual evidence, never settlement authority.

No native loader, preparation command, syscall adapter, activation flag or CLI
exists here. Ordinary build/CI/publication readers continue using ABI 5.
"""
import ctypes
from copy import deepcopy


ABI = 2
LIMIT = 16384
DIGEST = 32
PENDING, TERMINAL, UNKNOWN = 1, 2, 3


class Token(ctypes.Structure):
    _fields_ = [("context", ctypes.c_uint64), ("sequence", ctypes.c_uint64)]


class Sample(ctypes.Structure):
    _fields_ = [("seconds", ctypes.c_int64), ("microseconds", ctypes.c_int64),
                ("pid", ctypes.c_int32), ("ppid", ctypes.c_int32), ("pgid", ctypes.c_int32),
                ("uid", ctypes.c_uint32), ("status", ctypes.c_uint32), ("flags", ctypes.c_uint32)]


class Event(ctypes.Structure):
    _fields_ = [("ident", ctypes.c_uint64), ("token", ctypes.c_uint64), ("data", ctypes.c_int64),
                ("filter", ctypes.c_int32), ("flags", ctypes.c_uint32), ("fflags", ctypes.c_uint32)]


class Receipt(ctypes.Structure):
    _fields_ = [("token", Token), ("operation", ctypes.c_uint8 * DIGEST),
                ("backend", ctypes.c_uint8 * DIGEST), ("expected", Sample), ("pre", Sample),
                ("post", Sample), ("arm", Event), ("terminal", Event),
                ("order", ctypes.c_uint64), ("arm_order", ctypes.c_uint64),
                ("post_order", ctypes.c_uint64), ("terminal_order", ctypes.c_uint64),
                ("pre_bytes", ctypes.c_uint64), ("post_bytes", ctypes.c_uint64),
                ("state", ctypes.c_uint32), ("stage", ctypes.c_uint32), ("error", ctypes.c_int32),
                ("native_errno", ctypes.c_int32), ("native_result", ctypes.c_int32),
                ("admitted", ctypes.c_uint32)]


class Rejection(ctypes.Structure):
    _fields_ = [("context", ctypes.c_uint64), ("order", ctypes.c_uint64),
                ("operation", ctypes.c_uint8 * DIGEST), ("backend", ctypes.c_uint8 * DIGEST),
                ("raw", Event), ("native_result", ctypes.c_int32), ("native_errno", ctypes.c_int32),
                ("stage", ctypes.c_uint32), ("error", ctypes.c_int32)]


def fields(value):
    return {key: getattr(value, key) for key, _ in value._fields_}


class WatchPrototype:
    """An explicitly injected transport owns C context/queue lifetime.

    Binding metadata is evidence to check, not permission to activate anything.
    This class deliberately cannot issue SETTLED or accept a settlement record.
    """
    def __init__(self, transport=None):
        if transport is None:
            raise RuntimeError("Dormant prototype has no OS transport or runtime loader")
        self.transport = transport
        self.binding = deepcopy(transport.binding)
        abi = self.binding.get("ABI", {})
        if (abi.get("version") != ABI or type(abi.get("version")) is not int or
                abi.get("receipt_bytes") != ctypes.sizeof(Receipt) or
                abi.get("sample_bytes") != ctypes.sizeof(Sample) or
                abi.get("rejection_bytes") != ctypes.sizeof(Rejection) or
                type(abi.get("rejection_limit")) is not int or abi["rejection_limit"] != 1 or
                type(abi.get("kernel_bytes")) is not int or abi["kernel_bytes"] <= 0 or
                type(abi.get("exit_flag")) is not int or abi["exit_flag"] <= 0 or
                abi["exit_flag"] & (abi["exit_flag"] - 1)):
            raise RuntimeError("Unsupported individual watch ABI")
        for key in ("operation", "backend"):
            value = self.binding.get(key)
            if type(value) is not bytes or len(value) != DIGEST or not any(value):
                raise RuntimeError("Missing operation/backend binding")
        self.receipts = {}
        self.context = None
        self.error = None
        self.closed = False
        self.rejections = []
        self.diagnostic_error = None

    def _fail(self, message):
        self.error = self.error or message
        # Pure retained C-state read, never another IO poll/target observation.
        # A diagnostic failure cannot erase or recover the original failure.
        if not self.closed:
            try:
                code, rows = self.transport.rejections()
                if type(code) is not int or code != 0 or type(rows) is not list or len(rows) > 1:
                    raise ValueError("Malformed rejection history")
                decoded = []
                for r in rows:
                    if (type(r) is not Rejection or not r.context or not r.order or not r.error or
                            r.stage not in (2, 7, 9) or
                            self.context is not None and r.context != self.context or
                            bytes(r.operation) != self.binding["operation"] or bytes(r.backend) != self.binding["backend"]):
                        raise ValueError("Rejected event binding mismatch")
                    decoded.append({"context": r.context, "order": r.order, "raw": fields(r.raw),
                                    "native_result": r.native_result, "native_errno": r.native_errno,
                                    "stage": r.stage, "error": r.error})
                if self.rejections and self.rejections != decoded:
                    raise ValueError("Rejected event history changed")
                self.rejections = decoded
            except Exception as error:
                self.diagnostic_error = self.diagnostic_error or str(error)
        raise RuntimeError(message)

    def _ready(self):
        if self.closed or self.error:
            raise RuntimeError(self.error or "Watch context is closed")
        if self.transport.binding != self.binding:
            self._fail("Watch backend binding changed")

    def _call(self, method, *args):
        try:
            return getattr(self.transport, method)(*args)
        except Exception as error:
            self._fail("Watch transport lost: " + str(error))

    def _decode(self, r):
        if type(r) is not Receipt or r.state not in (PENDING, TERMINAL, UNKNOWN):
            self._fail("Malformed watch receipt")
        key = (r.token.context, r.token.sequence)
        if not all(key) or bytes(r.operation) != self.binding["operation"] or bytes(r.backend) != self.binding["backend"]:
            self._fail("Watch token/context binding mismatch")
        if self.context is not None and self.context != key[0]:
            self._fail("Watch context changed")
        self.context = key[0]
        expected, pre, post = fields(r.expected), fields(r.pre), fields(r.post)
        old = self.receipts.get(key)
        if old and old["expected"] != expected:
            self._fail("Watch token rebound to another birth")
        if old and (old["pre"] != pre or old["post"] != post or old["arm"] != fields(r.arm) or
                    old["order"][:3] != [r.order, r.arm_order, r.post_order]):
            self._fail("Watch admission evidence changed")
        if r.admitted != 1 or r.error or r.stage or r.state == UNKNOWN:
            self._fail("Unqualified watch admission")
        if (not (0 < r.order < r.arm_order < r.post_order) or
                r.pre_bytes != self.binding["ABI"]["kernel_bytes"] or r.post_bytes != r.pre_bytes):
            self._fail("Incomplete watch admission bracket")
        for row in (expected, pre, post):
            if (row["pid"] <= 0 or row["seconds"] <= 0 or not 0 <= row["microseconds"] < 1_000_000 or
                    row["uid"] != expected["uid"] or row["ppid"] < 0 or row["pgid"] <= 0 or
                    row["status"] not in (2, 3, 4, 6, 7) or row["flags"] & self.binding["ABI"]["exit_flag"] or
                    any(row[k] != expected[k] for k in ("pid", "seconds", "microseconds"))):
                self._fail("Invalid admission identity/owner")
        arm = fields(r.arm)
        # Values below are the public kevent ABI constants, checked against the
        # compiled SDK fixture in tests. They are not P_WEXIT guesses.
        if (arm["ident"] != expected["pid"] or arm["token"] != key[1] or arm["filter"] != -5 or
                not arm["flags"] & 0x4000 or arm["flags"] & ~(0x1 | 0x4 | 0x40 | 0x4000 | 0x20) or
                arm["fflags"] != 0x80000000 or arm["data"] != 0):
            self._fail("Invalid registration receipt")
        terminal = fields(r.terminal)
        if r.state == TERMINAL:
            if (r.terminal_order <= r.post_order or terminal["ident"] != expected["pid"] or
                    terminal["token"] != key[1] or terminal["filter"] != -5 or terminal["data"] != 0 or
                    terminal["fflags"] != 0x80000000 or terminal["flags"] & (0x8000 | 0x10) != (0x8000 | 0x10) or
                    terminal["flags"] & ~(0x8000 | 0x10 | 0x20)):
                self._fail("Invalid independent terminal event")
        elif r.terminal_order or any(terminal.values()):
            self._fail("Pending receipt contains a terminal event")
        if old and old["state"] == "terminal" and r.state != TERMINAL:
            self._fail("Terminal watch regressed")
        if old and old["state"] == "terminal" and (old["terminal"] != terminal or old["order"][3] != r.terminal_order):
            self._fail("Terminal watch evidence changed")
        return {"schema": "maildesk-individual-watch-prototype/v2", "token": list(key),
                "operation": bytes(r.operation).hex(), "backend": bytes(r.backend).hex(),
                "state": "terminal" if r.state == TERMINAL else "pending", "expected": expected,
                "pre": pre, "post": post, "arm": arm, "terminal": terminal,
                "order": [r.order, r.arm_order, r.post_order, r.terminal_order],
                "proof_class": "synthetic", "host_qualified": False, "containment_qualified": False}

    def register(self, expected):
        self._ready()
        if type(expected) is not Sample:
            self._fail("Expected an explicit native sample")
        response = self._call("register", expected)
        if type(response) is not tuple or len(response) != 2:
            self._fail("Malformed registration response")
        code, receipt = response
        if type(code) is not int or code != 0:
            self._fail("Watch registration failed: " + str(code))
        value = self._decode(receipt)
        if value["expected"] != fields(expected) or value["state"] != "pending":
            self._fail("Registration returned another admission")
        key = tuple(value["token"])
        if key in self.receipts or len(self.receipts) >= LIMIT:
            self._fail("Repeated watch token or watch bound exceeded")
        self.receipts[key] = value
        return deepcopy(value)

    def poll(self):
        self._ready()
        result = self._call("poll")
        if type(result) is not int or result not in (0, 1):
            self._fail("Watch poll failed: " + str(result))
        transitions = 0
        for key in self.receipts:
            response = self._call("lookup", Token(*key))
            if type(response) is not tuple or len(response) != 2:
                self._fail("Malformed lookup response")
            code, receipt = response
            if type(code) is not int or code != 0:
                self._fail("Watch lookup failed: " + str(code))
            value = self._decode(receipt)
            if tuple(value["token"]) != key:
                self._fail("Watch lookup returned another context/token")
            if self.receipts[key]["state"] == "pending" and value["state"] == "terminal":
                transitions += 1
            self.receipts[key] = value
        if transitions != result:
            self._fail("Poll count does not match new terminal evidence")
        return self.evidence()

    def evidence(self):
        # Terminal evidence never clears any caller's graph/ACK/EOF/lease/CI
        # obligation. No setter or input for those independent gates exists.
        return {"schema": "maildesk-individual-watch-prototype/v2", "proof_class": "synthetic",
                "host_qualified": False, "containment_qualified": False,
                "settlement_qualified": False, "error": self.error, "closed": self.closed,
                "state": "unknown" if self.error else "closed" if self.closed else "tracking",
                "rejected_events": deepcopy(self.rejections), "diagnostic_error": self.diagnostic_error,
                "watches": deepcopy(list(self.receipts.values()))}

    def close(self):
        if self.closed:
            self._fail("Watch context already closed")
        self.closed = True
        result = self._call("close")
        if type(result) is not int or result != 0:
            self.error = self.error or "Unresolved/lost watches at teardown: " + str(result)
        return self.evidence()
