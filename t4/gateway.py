"""Authenticated gateway in front of the adapter, and signed reviewer decisions.

Why it exists
    The judged adapter decides permission for the ``actor`` it is told and cannot check who is
    calling: the contract carries no credential. The gateway is the front door a deployment puts
    in front of it. Every caller is enrolled with an ML-DSA-65 public key and a role, signs each
    request, and the gateway forwards only requests that pass every check. The adapter itself is
    not changed, so the judged contract stays exactly as it is.

Roles and what each may do
    user      read, protected_read, audit -- and only as the actor bound to its key (an audit
              lookup only for requests made as that actor: GW-NOT-OWNER otherwise)
    auditor   snapshot, alerts, explain, verify, health, audit: sees everything, changes nothing
    admin     setup, revoke, audit, every authority command, pin, and everything an auditor sees
    reviewer  alerts, explain, and decide: approve or reject an alert ({"alert_id", "evidence", "verdict", "reason"}),
              where ``evidence`` is the SHA-256 of the alert record being judged. The gateway
              refuses an unknown alert (GW-UNKNOWN-ALERT) or changed evidence (GW-STALE-EVIDENCE),
              refuses the same verdict twice (GW-DUPLICATE-DECISION) and records a different later
              verdict as REV-CONFLICT, never as a silent change. A decision never grants access.

Checks, in this order (each failure has its own rule ID in the gateway's signed log; the caller
only ever receives ``{"error": "refused"}``):
    GW-MALFORMED, GW-UNKNOWN-CALLER, GW-BAD-SIGNATURE, GW-EXPIRED (outside the time window),
    GW-REPLAY (nonce already used), GW-NOT-PERMITTED (role may not use this op),
    GW-ACTOR-MISMATCH (a user acting as someone else), then the request is forwarded
    (GW-FORWARDED) or, for a reviewer, the decision is recorded (REV-DECISION).

Signed reviewer decisions
    A reviewer's approve or reject is signed over the alert ID, verdict, reason, caller, nonce and
    time. The gateway verifies it and writes every signed field and the signature into its log, so
    ``verify_decision`` can check it again later with only the reviewer's public key.

Limits, stated plainly
    The gateway's own folder holds its registry and nonces; whoever can write it can enroll a
    caller (the same trust boundary as the authority). Enrolling callers is not itself
    authenticated: run it on the operator's machine. Nonces are kept for the time window only.
    An older copy of the state put back in the folder is caught up from the gateway's own log
    before any request is decided (``GW-STATE-BEHIND-LOG``): revocations, key rotations,
    enrolments, decisions and spent nonces recorded after it are re-applied. This relies on the
    log being intact (verify and pin it). A revocation whose audit entry was still queued when
    the copy was taken is not in the log and is lost with the copy; the queue is written right
    after each change, so that window exists only while the log is failing.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Callable, Mapping

from t4.node.common import (KeyLog, NodeError, Signer, b64d, b64e, canonical, check_text, check_time,
                            open_envelope, require_record, signed_envelope)
from t4.node.state import FileStore

RECORD = "gateway"
REQUEST_TYPE = "gateway-request"
REQUEST_FIELDS = frozenset({"type", "caller", "op", "body", "nonce", "issued_at"})
DECISION_TYPE = "review-decision"
AUTHORITY_OPS = frozenset({"grant", "ungrant", "revoke_device", "revoke_actor", "revoke_key", "enroll",
                           "backup", "restore", "rotate", "session_message", "pin", "approve", "deliver"})
# Read-only views of identities, assets, decisions and security events: never unauthenticated.
MONITOR_OPS = frozenset({"snapshot", "alerts", "explain", "verify", "health"})
ROLES = {
    # A user's "audit" is limited to requests made as its own actor (GW-NOT-OWNER otherwise).
    "user": frozenset({"read", "protected_read", "audit"}),
    # Adapter administration and every authority command go through the same signed checks.
    "admin": frozenset({"setup", "revoke", "audit"}) | AUTHORITY_OPS | MONITOR_OPS,
    "reviewer": frozenset({"decide", "alerts", "explain"}),
    "auditor": MONITOR_OPS | frozenset({"audit"}),  # sees everything, changes nothing
}
RATE_LIMIT = 60  # requests per caller per RATE_WINDOW seconds; above it: GW-RATE-LIMITED
RATE_WINDOW = 60.0
# Refusals that spent no nonce (malformed, unknown caller, bad signature, expired, revoked,
# rate-limited) need no verified caller, so each RATE_WINDOW only this many are logged one by one;
# the rest are counted in one GW-DENIALS-SUPPRESSED alert. Changes, forwarded requests, decisions
# and refusals that spent a nonce are always logged.
DENIAL_LOG_LIMIT = 300
ACTOR_BOUND_OPS = frozenset({"read", "protected_read"})
VERDICTS = frozenset({"approve", "reject"})
MAX_NONCES = 50_000
MAX_REASON = 300
REFUSED = {"error": "refused"}
NEVER = 1e15  # a nonce expiry that never passes (finite: state is canonical JSON)


class Gateway:
    def __init__(self, directory: str | Path, signer: Signer, log: KeyLog) -> None:
        self.store = FileStore(directory)
        self.signer = signer
        self.log = log

    @classmethod
    def create(cls, directory: str | Path, signer: Signer, log: KeyLog, *,
               window: float = 30.0, skew: float = 2.0) -> "Gateway":
        if check_time(window) <= 0:
            raise NodeError("the time window must be positive")
        check_time(skew)
        last_seq = getattr(log, "last_seq", None)
        FileStore.create(directory, {RECORD: {"callers": {}, "nonces": {}, "W": window, "s": skew,
                                              "log_seq": last_seq() if callable(last_seq) else 0}})
        return cls(directory, signer, log)

    # -- state that cannot fall behind its log ---------------------------------

    def _open(self, txn, *, strict: bool = True) -> dict:
        """Load the record and bring it up to date with the log before anything is decided.

        ``strict=False`` is for revocation only: revoking must succeed even when the log cannot be
        read or compared (requests are refused in that state anyway, because they are strict).
        """
        record = require_record(txn.get(RECORD), "gateway")
        try:
            self._catch_up(record)
        except Exception:  # noqa: BLE001
            if strict:
                raise
        return record

    def _catch_up(self, record: dict) -> None:
        """Re-apply what the log recorded after the state was saved.

        Every entry this gateway writes is written under its state lock and its sequence number is
        saved as ``log_seq``. A log that is further ahead means the state is an older copy (restored
        from a backup or put back by hand) or a write was interrupted. Enrolments, caller
        revocations, key rotations, reviewer decisions and spent nonces after ``log_seq`` are
        re-applied from the log, so an older copy can neither re-enable a caller or a key nor allow
        a replay, and a ``GW-STATE-BEHIND-LOG`` alert is written. The log is the independent
        history this relies on: it must be this gateway's own log, and protecting it (pins,
        verification) is what keeps it trustworthy. Raises (so requests are refused) when the
        missing entries were archived away or the log is shorter than the state remembers.
        """
        last_seq = getattr(self.log, "last_seq", None)
        if not callable(last_seq):
            return  # a log without sequence numbers cannot be compared
        head = last_seq()
        known = record.get("log_seq")
        upgrading = known is None  # saved before this check existed: replay the whole log once
        known = 0 if upgrading else known
        if head == known:
            return
        if head < known:
            raise NodeError("the gateway log is shorter than its state remembers")
        anchor = getattr(self.log, "anchor", None)
        archived = (anchor() or {}).get("seq", 0) if callable(anchor) else 0
        if archived > known and not upgrading:
            raise NodeError("the gateway state is older than the archived part of its log")
        reapplied = 0
        for entry in self.log.iter_entries():
            if entry["seq"] > known:
                reapplied += _reapply(record, entry, full=not upgrading)
        record["log_seq"] = head
        if not upgrading:
            self._logged(record, self.log.alert(
                rule="GW-STATE-BEHIND-LOG", actor="gateway", target="gateway",
                explanation=(f"The gateway state was older than its log (entries {known + 1} to {head}): "
                             "a restored copy or an interrupted write. Caller changes, decisions and "
                             f"spent nonces from the log were re-applied ({reapplied})."),
                detail={"from_seq": known, "to_seq": head, "reapplied": reapplied}))

    @staticmethod
    def _logged(record: dict, written: Any) -> None:
        if isinstance(written, dict) and type(written.get("seq")) is int:
            record["log_seq"] = max(record.get("log_seq") or 0, written["seq"])

    # -- enrolment ------------------------------------------------------------

    def revoke_caller(self, caller: str) -> bool:
        """Refuse every later request from this caller (logged; cannot be undone, enroll a new name).

        The revocation is saved first, with its audit entry queued in the same commit, so a failing
        audit log can never leave the caller enabled. Returns True if the entry was also written,
        False if it is still pending (it is written by the next request or call that can log).
        """
        with self.store.locked() as txn:
            record = self._open(txn, strict=False)
            entry = record["callers"].get(caller)
            if entry is None:
                raise NodeError("unknown caller")
            entry["revoked"] = True
            _queue(record, action="revoke_caller", target=caller, rule="GW-REVOKE-CALLER",
                   request_id=f"revoke-{hashlib.sha256(caller.encode()).hexdigest()[:32]}")
            txn.put(RECORD, record)
        return self.flush_audit()

    def rotate_caller(self, caller: str, public_key: bytes) -> bool:
        """Replace a caller's key: requests signed with the old key are refused from now on.

        Saved before it is logged, like ``revoke_caller``; returns whether the entry was written.
        """
        with self.store.locked() as txn:
            record = self._open(txn)
            entry = record["callers"].get(caller)
            if entry is None or entry.get("revoked"):
                raise NodeError("unknown or revoked caller")
            if any(other["public_key"] == b64e(public_key) for other in record["callers"].values()):
                raise NodeError("public key already used")
            entry["public_key"] = b64e(public_key)
            _queue(record, action="rotate_caller", target=caller, rule="GW-ROTATE-CALLER",
                   request_id=f"rotate-{hashlib.sha256(public_key).hexdigest()[:32]}",
                   detail={"public_key": b64e(public_key)})  # lets an older state copy catch up
            txn.put(RECORD, record)
        return self.flush_audit()

    def flush_audit(self) -> bool:
        """Write queued administrative audit entries. Returns True when none remain. Never raises."""
        try:
            with self.store.locked() as txn:
                record = self._open(txn)
                self._flush(record)  # on failure nothing commits; append_once makes the retry safe
                txn.put(RECORD, record)
                return True
        except Exception:  # noqa: BLE001 - the change is already saved; the entry stays queued
            return False

    def pending_audit(self) -> int:
        """How many administrative audit entries are saved but not yet written to the log."""
        with self.store.locked() as txn:
            return len(require_record(txn.get(RECORD), "gateway").get("pending_audit", []))

    def _flush(self, record: dict) -> None:
        """Write the queue oldest first, each exactly once (``append_once``); raise on failure."""
        pending = record.get("pending_audit", [])
        write = getattr(self.log, "append_once", None)
        write = write if callable(write) else self.log.append
        while pending:
            entry = dict(pending[0])
            self._logged(record, write(actor="gateway", decision="allow", detail=entry.pop("detail", {}), **entry))
            pending.pop(0)

    def enroll(self, caller: str, role: str, public_key: bytes, *, actor: str | None = None) -> None:
        """Register a caller's public key and role. A user is bound to exactly one actor."""
        check_text(caller)
        if role not in ROLES:
            raise NodeError("unknown role")
        if role == "user":
            check_text(actor)
        size = getattr(self.signer, "PUBLIC_KEY_SIZE", None)
        if not isinstance(public_key, bytes) or (size is not None and len(public_key) != size):
            raise NodeError("invalid public key")
        with self.store.locked() as txn:
            record = self._open(txn)
            if caller in record["callers"]:
                raise NodeError("caller already enrolled")
            if any(entry["public_key"] == b64e(public_key) for entry in record["callers"].values()):
                raise NodeError("public key already used")
            self._logged(record, self.log.append(
                actor="gateway", action="enroll", target=caller, decision="allow", rule="GW-ENROLL",
                request_id=f"enroll-{hashlib.sha256(public_key).hexdigest()[:32]}",
                detail={"role": role, "actor": actor or "", "public_key": b64e(public_key)}))
            record["callers"][caller] = {"role": role, "actor": actor or "", "public_key": b64e(public_key)}
            txn.put(RECORD, record)

    # -- requests -------------------------------------------------------------

    def handle(self, signed: Any, now: float, forward: Callable[[dict], dict],
               alert_lookup: Callable[[str], str | None] | None = None,
               request_owner: Callable[[str], str | None] | None = None) -> dict:
        """Check a signed request; forward it or record a decision. Never raises.

        ``alert_lookup(alert_id)`` returns the SHA-256 of that alert's current record, or ``None``
        when no such alert exists; without it reviewer decisions are refused.
        ``request_owner(request_id)`` returns the actor a request was made as, or ``None``; a user's
        ``audit`` is forwarded only for its own actor's requests, and refused without it.
        """
        try:
            check_time(now)
            with self.store.locked() as txn:
                record = self._open(txn)
                if record.get("pending_audit"):
                    # Administrative changes are already in force; their entries go into the log
                    # before this request's. If they still cannot be written, refuse (fail closed).
                    self._flush(record)
                txn.put(RECORD, record)
                rule, body, signature = self._judge(record, signed, now)
                if rule == "GW-OK" and body["op"] == "decide":
                    rule = self._judge_decision(record, body["body"], alert_lookup)
                if rule == "GW-OK" and body["op"] == "audit" and record["callers"][body["caller"]]["role"] == "user":
                    rule = _judge_owner(record["callers"][body["caller"]]["actor"], body["body"], request_owner)
                request_id = hashlib.sha256(canonical(signed if isinstance(signed, dict) else str(signed))).hexdigest()[:32]
                caller = body["caller"] if body else "unknown"
                op = body["op"] if body else "unknown"
                spent = _spent_nonce(record, body)  # logged, so an older state copy cannot forget it
                if rule != "GW-OK":
                    if not spent and not self._may_log_denial(record, now):
                        txn.put(RECORD, record)
                        return dict(REFUSED)
                    self._logged(record, self.log.append(
                        actor=str(caller)[:200], action=str(op)[:64], target="gateway", decision="deny",
                        rule=rule, request_id=request_id, detail=spent))
                    txn.put(RECORD, record)
                    return dict(REFUSED)
                txn.put(RECORD, record)  # the nonce is spent before anything is forwarded
                if op == "decide":
                    return self._record_decision(record, body, signature, request_id, txn, spent)
                self._logged(record, self.log.append(
                    actor=caller, action=op, target="adapter", decision="allow", rule="GW-FORWARDED",
                    request_id=request_id, detail={"actor": str(body["body"].get("actor", ""))[:200], **spent}))
                txn.put(RECORD, record)
            return forward({**body["body"], "op": op})
        except Exception:  # noqa: BLE001 - anything unexpected is a refusal
            return dict(REFUSED)

    def _judge(self, record: dict, signed: Any, now: float) -> tuple[str, dict | None, bytes]:
        try:
            body, signature = open_envelope(signed, REQUEST_TYPE, REQUEST_FIELDS)
            check_text(body["caller"])
            check_text(body["op"])
            check_text(body["nonce"])
            check_time(body["issued_at"])
            if not isinstance(body["body"], dict) or len(body["nonce"]) > 128:
                raise NodeError("malformed")
        except (NodeError, ValueError, TypeError, RecursionError):
            return "GW-MALFORMED", None, b""
        caller = record["callers"].get(body["caller"])
        if caller is None:
            return "GW-UNKNOWN-CALLER", body, signature
        if caller.get("revoked"):
            return "GW-CALLER-REVOKED", body, signature
        if self.signer.verify(b64d(caller["public_key"]), canonical(body), signature) is not True:
            return "GW-BAD-SIGNATURE", body, signature
        if not -record["s"] <= now - body["issued_at"] <= record["W"]:
            return "GW-EXPIRED", body, signature
        # Rate limit per caller (verified callers only, so nobody can exhaust another's budget),
        # before the nonce is spent: a refused request leaves nothing that must be logged.
        recent = [t for t in record.setdefault("rates", {}).get(body["caller"], []) if now - t < RATE_WINDOW]
        if len(recent) >= RATE_LIMIT:
            record["rates"][body["caller"]] = recent
            return "GW-RATE-LIMITED", body, signature
        record["rates"][body["caller"]] = recent + [now]
        nonce = hashlib.sha256(canonical([body["caller"], body["nonce"]])).hexdigest()
        record["nonces"] = {key: until for key, until in record["nonces"].items() if until >= now}
        if nonce in record["nonces"]:
            return "GW-REPLAY", body, signature
        if len(record["nonces"]) >= MAX_NONCES:
            return "GW-BUSY", body, signature  # fail closed: forgetting a nonce would allow a replay
        record["nonces"][nonce] = body["issued_at"] + record["W"] + record["s"]
        if body["op"] not in ROLES[caller["role"]]:
            return "GW-NOT-PERMITTED", body, signature
        if body["op"] in ACTOR_BOUND_OPS and body["body"].get("actor") != caller["actor"]:
            return "GW-ACTOR-MISMATCH", body, signature
        if body["op"] == "decide" and not _valid_decision(body["body"]):
            return "GW-MALFORMED", body, signature
        return "GW-OK", body, signature

    def _may_log_denial(self, record: dict, now: float) -> bool:
        """Count a refusal that spent no nonce against this window's logging budget."""
        window = record.get("denials")
        if window is None or not 0 <= now - window["since"] < RATE_WINDOW:
            if window and window["suppressed"]:
                self._logged(record, self.log.alert(
                    rule="GW-DENIALS-SUPPRESSED", actor="gateway", target="gateway",
                    explanation=(f"{window['suppressed']} more refused requests that spent no nonce arrived in "
                                 f"{RATE_WINDOW:.0f} s than the {DENIAL_LOG_LIMIT} logged one by one; they "
                                 "were refused and only counted here."),
                    detail={"suppressed": window["suppressed"], "since": json.dumps(window["since"])}))
            window = record["denials"] = {"since": now, "logged": 0, "suppressed": 0}
        if window["logged"] >= DENIAL_LOG_LIMIT:
            window["suppressed"] += 1
            return False
        window["logged"] += 1
        return True

    @staticmethod
    def _judge_decision(record: dict, decision: dict, alert_lookup) -> str:
        current = alert_lookup(decision["alert_id"]) if alert_lookup is not None else None
        if current is None:
            return "GW-UNKNOWN-ALERT"
        if decision["evidence"] != current:
            return "GW-STALE-EVIDENCE"
        earlier = record.setdefault("reviews", {}).get(decision["alert_id"])
        if earlier and decision["verdict"] in earlier["verdicts"]:
            return "GW-DUPLICATE-DECISION"
        return "GW-OK"

    def _record_decision(self, record: dict, body: dict, signature: bytes, request_id: str, txn,
                         spent: dict) -> dict:
        decision = body["body"]
        reviews = record.setdefault("reviews", {})
        earlier = reviews.get(decision["alert_id"])
        rule = "REV-CONFLICT" if earlier else "REV-DECISION"
        self._logged(record, self.log.append(
            actor=body["caller"], action="review", target=decision["alert_id"],
            decision=decision["verdict"], rule=rule, request_id=request_id,
            detail={"reason": decision["reason"], "evidence": decision["evidence"], "nonce": body["nonce"],
                    "issued_at": json.dumps(body["issued_at"]), "signature": signature.hex(), **spent}))
        entry = reviews.setdefault(decision["alert_id"], {"verdicts": [], "reviewers": []})
        entry["verdicts"].append(decision["verdict"])
        entry["reviewers"].append(body["caller"])
        txn.put(RECORD, record)
        status = "conflict" if len(set(entry["verdicts"])) > 1 else decision["verdict"]
        return {"recorded": True, "alert_id": decision["alert_id"], "verdict": decision["verdict"], "status": status}

    def review_status(self) -> dict[str, dict]:
        """Durable review status per alert: approve, reject or conflict, with the reviewers."""
        with self.store.locked() as txn:
            record = require_record(txn.get(RECORD), "gateway")
            before = record.get("log_seq")
            self._catch_up(record)
            if record.get("log_seq") != before:
                txn.put(RECORD, record)  # only when the log had to be caught up (polling stays read-only)
        return {alert: {"status": "conflict" if len(set(r["verdicts"])) > 1 else r["verdicts"][0],
                        "reviewers": list(r["reviewers"])} for alert, r in record.get("reviews", {}).items()}


def _queue(record: dict, *, detail: dict | None = None, **entry: str) -> None:
    """Queue an administrative audit entry in the same commit as the change it records."""
    record.setdefault("pending_audit", []).append({**entry, "detail": dict(detail or {})})


def _judge_owner(actor: str, request: dict, request_owner) -> str:
    """GW-OK only if the audited request was made as ``actor`` (unknown or unanswerable: refused)."""
    request_id = request.get("request_id")
    if request_owner is None or not isinstance(request_id, str):
        return "GW-NOT-OWNER"
    try:
        owner = request_owner(request_id)
    except Exception:  # noqa: BLE001 - a lookup that fails cannot prove ownership
        owner = None
    return "GW-OK" if owner is not None and owner == actor else "GW-NOT-OWNER"


def _spent_nonce(record: dict, body: dict | None) -> dict:
    """Detail fields naming the nonce this request spent (empty if it spent none)."""
    if not body:
        return {}
    key = hashlib.sha256(canonical([body["caller"], body["nonce"]])).hexdigest()
    until = record["nonces"].get(key)
    return {} if until is None else {"nonce_key": key, "nonce_until": json.dumps(until)}


def _reapply(record: dict, entry: dict, *, full: bool) -> int:
    """Apply one logged gateway event to an older record; returns 1 if it changed something.

    Caller changes are applied only from entries that carry the public key (older entries do not,
    and a state saved before this check already holds them). Decisions and nonces only when
    ``full``: when upgrading a state saved before ``log_seq`` existed they are already in it.
    """
    rule, target, detail = entry["rule"], entry["target"], entry.get("detail", {})
    callers = record["callers"]
    if rule == "GW-ENROLL":
        key, role = detail.get("public_key"), detail.get("role")
        if target not in callers and isinstance(key, str) and role in ROLES:
            callers[target] = {"role": role, "actor": str(detail.get("actor", "")), "public_key": key}
            return 1
    elif rule == "GW-REVOKE-CALLER":
        if target in callers and not callers[target].get("revoked"):
            callers[target]["revoked"] = True
            return 1
    elif rule == "GW-ROTATE-CALLER":
        key = detail.get("public_key")
        if target in callers and isinstance(key, str) and callers[target]["public_key"] != key:
            callers[target]["public_key"] = key
            return 1
    if not full:
        return 0
    changed = 0
    if isinstance(detail.get("nonce_key"), str):
        try:
            until = float(json.loads(str(detail.get("nonce_until"))))
        except (ValueError, TypeError):
            until = NEVER  # unreadable expiry: keep the nonce spent (fail closed)
        if detail["nonce_key"] not in record["nonces"]:
            record["nonces"][detail["nonce_key"]] = until
            changed = 1
    if rule in ("REV-DECISION", "REV-CONFLICT") and entry["decision"] in VERDICTS:
        review = record.setdefault("reviews", {}).setdefault(target, {"verdicts": [], "reviewers": []})
        review["verdicts"].append(entry["decision"])
        review["reviewers"].append(entry["actor"])
        changed = 1
    return changed


def _valid_decision(decision: Mapping[str, Any]) -> bool:
    try:
        check_text(decision["alert_id"])
        reason, evidence = decision["reason"], decision["evidence"]
        return (decision["verdict"] in VERDICTS and isinstance(reason, str) and len(reason) <= MAX_REASON
                and isinstance(evidence, str) and len(evidence) == 64
                and set(decision) == {"alert_id", "evidence", "verdict", "reason"})
    except (KeyError, NodeError):
        return False


def sign_request(signer: Signer, secret_key: bytes, *, caller: str, op: str, body: Mapping[str, Any],
                 nonce: str, issued_at: float) -> dict:
    """What a client sends: its request, signed with its own ML-DSA-65 key."""
    return signed_envelope(signer, secret_key, {"type": REQUEST_TYPE, "caller": caller, "op": op,
                                                "body": dict(body), "nonce": nonce, "issued_at": issued_at})


def verify_decision(signer: Signer, public_key: bytes, entry: Mapping[str, Any]) -> bool:
    """Re-check a recorded REV-DECISION entry against the reviewer's public key. Never raises."""
    try:
        detail = entry["detail"]
        body = {"type": REQUEST_TYPE, "caller": entry["actor"], "op": "decide",
                "body": {"alert_id": entry["target"], "evidence": detail["evidence"], "verdict": entry["decision"],
                         "reason": detail["reason"]},
                "nonce": detail["nonce"], "issued_at": json.loads(detail["issued_at"])}
        return signer.verify(public_key, canonical(body), bytes.fromhex(detail["signature"])) is True
    except Exception:  # noqa: BLE001
        return False
