"""The authenticated gateway (item: caller authentication) and signed reviewer decisions."""
from __future__ import annotations

import pytest

from t4.audit.log import AuditLog
from t4.gateway import Gateway, sign_request, verify_decision
from t4.node.common import NodeError, load_signer, open_log

NOW = 1_000_000.0


@pytest.fixture()
def world(tmp_path):
    signer = load_signer()
    gateway = Gateway.create(tmp_path / "gw", signer, open_log(tmp_path / "gw-log"))
    keys = {}
    for caller, role, actor in (("maya-app", "user", "maya"), ("ops", "admin", None), ("ana", "reviewer", None)):
        pk, sk = signer.sig_keygen()
        keys[caller] = (pk, sk)
        gateway.enroll(caller, role, pk, actor=actor)
    forwarded = []

    def forward(request):
        forwarded.append(request)
        return {"forwarded": request["op"]}

    evidence = {"authority-4": "a" * 64}

    def send(caller, op, body, *, nonce="n1", at=NOW, key=None):
        signed = sign_request(signer, key or keys[caller][1], caller=caller, op=op, body=body, nonce=nonce, issued_at=at)
        return gateway.handle(signed, NOW, forward, evidence.get), signed

    return {"gateway": gateway, "send": send, "forwarded": forwarded, "keys": keys, "signer": signer,
            "log": tmp_path / "gw-log"}


def rules(world):
    return [e["rule"] for e in AuditLog(world["log"], None).entries()]


def test_a_user_reads_only_as_its_own_actor(world):
    reply, _ = world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": "r1"})
    assert reply == {"forwarded": "read"}
    reply, _ = world["send"]("maya-app", "read", {"actor": "noor", "asset": "plan", "request_id": "r2"}, nonce="n2")
    assert reply == {"error": "refused"} and rules(world)[-1] == "GW-ACTOR-MISMATCH"
    assert len(world["forwarded"]) == 1


def test_forged_replayed_late_and_unknown_requests_are_refused(world):
    _, signed = world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": "r1"})
    assert world["gateway"].handle(signed, NOW, lambda r: {"ok": True}) == {"error": "refused"}
    assert rules(world)[-1] == "GW-REPLAY"
    other_sk = world["keys"]["ops"][1]
    world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": "r3"}, nonce="n3", key=other_sk)
    assert rules(world)[-1] == "GW-BAD-SIGNATURE"
    world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": "r4"}, nonce="n4", at=NOW - 120)
    assert rules(world)[-1] == "GW-EXPIRED"
    signed["body"]["caller"] = "nobody"
    assert world["gateway"].handle(signed, NOW, lambda r: {}) == {"error": "refused"}
    assert rules(world)[-1] == "GW-UNKNOWN-CALLER"
    assert world["gateway"].handle({"junk": 1}, NOW, lambda r: {}) == {"error": "refused"}
    assert rules(world)[-1] == "GW-MALFORMED"


def test_roles_limit_operations(world):
    world["send"]("maya-app", "revoke", {"actor": "noor"})
    assert rules(world)[-1] == "GW-NOT-PERMITTED"
    reply, _ = world["send"]("ops", "revoke", {"actor": "noor"}, nonce="n9")
    assert reply == {"forwarded": "revoke"}


def test_a_reviewer_decision_is_signed_recorded_and_checkable_later(world):
    reply, _ = world["send"]("ana", "decide", {"alert_id": "authority-4", "evidence": "a" * 64, "verdict": "reject",
                                               "reason": "no approval"})
    assert reply == {"recorded": True, "alert_id": "authority-4", "verdict": "reject", "status": "reject"}
    entry = [e for e in AuditLog(world["log"], None).entries() if e["rule"] == "REV-DECISION"][0]
    pk = world["keys"]["ana"][0]
    assert verify_decision(world["signer"], pk, entry)
    altered = {**entry, "decision": "approve"}
    assert not verify_decision(world["signer"], pk, altered)
    assert not verify_decision(world["signer"], world["keys"]["ops"][0], entry)
    world["send"]("ana", "decide", {"alert_id": "a", "evidence": "a" * 64, "verdict": "maybe", "reason": ""}, nonce="n5")
    assert rules(world)[-1] == "GW-MALFORMED"


def test_decisions_need_a_real_alert_current_evidence_and_no_repeat(world):
    send = world["send"]
    send("ana", "decide", {"alert_id": "nope-1", "evidence": "a" * 64, "verdict": "reject", "reason": ""}, nonce="d1")
    assert rules(world)[-1] == "GW-UNKNOWN-ALERT"
    send("ana", "decide", {"alert_id": "authority-4", "evidence": "b" * 64, "verdict": "reject", "reason": ""}, nonce="d2")
    assert rules(world)[-1] == "GW-STALE-EVIDENCE"
    send("ana", "decide", {"alert_id": "authority-4", "evidence": "a" * 64, "verdict": "reject", "reason": ""}, nonce="d3")
    assert rules(world)[-1] == "REV-DECISION"
    send("ana", "decide", {"alert_id": "authority-4", "evidence": "a" * 64, "verdict": "reject", "reason": ""}, nonce="d4")
    assert rules(world)[-1] == "GW-DUPLICATE-DECISION"
    reply, _ = send("ana", "decide", {"alert_id": "authority-4", "evidence": "a" * 64, "verdict": "approve",
                                       "reason": "changed my mind"}, nonce="d5")
    assert rules(world)[-1] == "REV-CONFLICT" and reply["status"] == "conflict"
    assert world["gateway"].review_status()["authority-4"]["status"] == "conflict"
    assert world["forwarded"] == []  # a decision never reaches the adapter or grants anything


def test_enrolment_refuses_duplicates_and_unbound_users(world):
    pk, _ = world["signer"].sig_keygen()
    with pytest.raises(NodeError):
        world["gateway"].enroll("maya-app", "user", pk, actor="maya")
    with pytest.raises(NodeError):
        world["gateway"].enroll("someone", "user", pk)
    with pytest.raises(NodeError):
        world["gateway"].enroll("x", "superuser", pk)


def test_a_rotated_caller_key_replaces_the_old_one(world):
    new_pk, new_sk = world["signer"].sig_keygen()
    world["gateway"].rotate_caller("maya-app", new_pk)
    world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": "r1"}, nonce="old")
    assert rules(world)[-1] == "GW-BAD-SIGNATURE"
    reply, _ = world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": "r2"},
                             nonce="new", key=new_sk)
    assert reply == {"forwarded": "read"}


def test_callers_are_rate_limited(world):
    from t4.gateway import RATE_LIMIT

    for n in range(RATE_LIMIT):
        world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": f"r{n}"}, nonce=f"n{n}")
    world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": "over"}, nonce="over")
    assert rules(world)[-1] == "GW-RATE-LIMITED"

def test_admin_can_rotate_but_user_cannot(world):
    reply, _ = world['send']('ops', 'rotate', {'device_id': 'maya-phone'}, nonce='rotation-admin')
    assert reply == {'forwarded': 'rotate'}
    world['send']('maya-app', 'rotate', {'device_id': 'maya-phone'}, nonce='rotation-user')
    assert rules(world)[-1] == 'GW-NOT-PERMITTED'


class _BrokenLog:
    """The real log, except that writing fails while ``down`` is set (disk full, lost lock, ...)."""

    def __init__(self, real):
        self.real, self.down = real, True

    def __getattr__(self, name):
        attr = getattr(self.real, name)
        if name in ("append", "append_once", "alert") and self.down:
            def fail(*args, **kwargs):
                raise OSError("audit log unavailable")
            return fail
        return attr


def _with_broken_log(world, tmp_path):
    broken = _BrokenLog(open_log(world["log"]))
    return Gateway(tmp_path / "gw", world["signer"], broken), broken


def test_revocation_holds_when_the_audit_log_fails_and_is_logged_once_it_recovers(world, tmp_path):
    gateway, broken = _with_broken_log(world, tmp_path)
    assert gateway.revoke_caller("maya-app") is False  # applied, audit entry pending
    assert gateway.pending_audit() == 1
    broken.down = False
    reply, _ = world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": "r1"})
    assert reply == {"error": "refused"} and world["forwarded"] == []
    assert rules(world)[-2:] == ["GW-REVOKE-CALLER", "GW-CALLER-REVOKED"]
    assert gateway.pending_audit() == 0
    world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": "r2"}, nonce="n2")
    assert rules(world).count("GW-REVOKE-CALLER") == 1


def test_key_rotation_holds_when_the_audit_log_fails(world, tmp_path):
    gateway, broken = _with_broken_log(world, tmp_path)
    new_pk, new_sk = world["signer"].sig_keygen()
    assert gateway.rotate_caller("maya-app", new_pk) is False
    broken.down = False
    reply, _ = world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": "r1"}, nonce="old")
    assert reply == {"error": "refused"} and rules(world)[-2:] == ["GW-ROTATE-CALLER", "GW-BAD-SIGNATURE"]
    reply, _ = world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": "r2"},
                             nonce="new", key=new_sk)
    assert reply == {"forwarded": "read"}


def test_requests_are_refused_while_a_pending_revocation_cannot_be_logged(world, tmp_path):
    gateway, broken = _with_broken_log(world, tmp_path)
    gateway.revoke_caller("ops")
    signed = sign_request(world["signer"], world["keys"]["maya-app"][1], caller="maya-app", op="read",
                          body={"actor": "maya", "asset": "plan", "request_id": "r1"}, nonce="n1", issued_at=NOW)
    assert gateway.handle(signed, NOW, lambda r: {"ok": True}) == {"error": "refused"}
    assert gateway.pending_audit() == 1


def test_revocation_and_rotation_report_a_written_audit_entry(world):
    assert world["gateway"].revoke_caller("ana") is True
    new_pk, _ = world["signer"].sig_keygen()
    assert world["gateway"].rotate_caller("maya-app", new_pk) is True
    assert world["gateway"].pending_audit() == 0
    assert rules(world)[-2:] == ["GW-REVOKE-CALLER", "GW-ROTATE-CALLER"]


# -- an older copy of the gateway's state cannot undo what its log already recorded -----------------


def _state(tmp_path):
    return (tmp_path / "gw" / "state.json").read_bytes()


def _put_back(tmp_path, saved):
    (tmp_path / "gw" / "state.json").write_bytes(saved)


def test_an_old_gateway_state_cannot_bring_back_a_revoked_caller(world, tmp_path):
    saved = _state(tmp_path)
    world["gateway"].revoke_caller("maya-app")
    reply, _ = world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": "r1"})
    assert reply == {"error": "refused"}
    _put_back(tmp_path, saved)
    reply, _ = world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": "r2"}, nonce="n2")
    assert reply == {"error": "refused"} and world["forwarded"] == []
    assert rules(world)[-2:] == ["GW-STATE-BEHIND-LOG", "GW-CALLER-REVOKED"]


def test_an_admin_change_after_a_rollback_does_not_hide_it(world, tmp_path):
    saved = _state(tmp_path)
    world["gateway"].revoke_caller("maya-app")
    _put_back(tmp_path, saved)
    new_pk, _ = world["signer"].sig_keygen()
    world["gateway"].rotate_caller("ops", new_pk)
    reply, _ = world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": "r1"})
    assert reply == {"error": "refused"} and rules(world)[-1] == "GW-CALLER-REVOKED"


def test_an_old_gateway_state_cannot_bring_back_a_rotated_key(world, tmp_path):
    saved = _state(tmp_path)
    new_pk, new_sk = world["signer"].sig_keygen()
    world["gateway"].rotate_caller("maya-app", new_pk)
    _put_back(tmp_path, saved)
    reply, _ = world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": "r1"}, nonce="old")
    assert reply == {"error": "refused"} and rules(world)[-1] == "GW-BAD-SIGNATURE"
    reply, _ = world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": "r2"},
                             nonce="new", key=new_sk)
    assert reply == {"forwarded": "read"}


def test_an_old_gateway_state_does_not_allow_a_replay(world, tmp_path):
    saved = _state(tmp_path)
    reply, signed = world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": "r1"})
    assert reply == {"forwarded": "read"}
    _put_back(tmp_path, saved)
    assert world["gateway"].handle(signed, NOW, lambda r: {"ok": True}) == {"error": "refused"}
    assert rules(world)[-1] == "GW-REPLAY" and len(world["forwarded"]) == 1


def test_an_old_gateway_state_keeps_later_enrolments_and_decisions(world, tmp_path):
    saved = _state(tmp_path)
    pk, sk = world["signer"].sig_keygen()
    world["gateway"].enroll("maya-tablet", "user", pk, actor="maya")
    world["send"]("ana", "decide", {"alert_id": "authority-4", "evidence": "a" * 64, "verdict": "reject", "reason": ""})
    _put_back(tmp_path, saved)
    reply, _ = world["send"]("maya-tablet", "read", {"actor": "maya", "asset": "plan", "request_id": "r1"},
                             nonce="t1", key=sk)
    assert reply == {"forwarded": "read"}
    world["send"]("ana", "decide", {"alert_id": "authority-4", "evidence": "a" * 64, "verdict": "reject",
                                    "reason": ""}, nonce="d2")
    assert rules(world)[-1] == "GW-DUPLICATE-DECISION"


def test_normal_operation_raises_no_rollback_alert(world, tmp_path):
    world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": "r1"})
    world["send"]("maya-app", "read", {"actor": "noor", "asset": "plan", "request_id": "r2"}, nonce="n2")
    new_pk, _ = world["signer"].sig_keygen()
    world["gateway"].rotate_caller("ops", new_pk)
    world["gateway"].revoke_caller("ana")
    world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": "r3"}, nonce="n3")
    assert "GW-STATE-BEHIND-LOG" not in rules(world)


def test_revocation_works_even_when_the_log_cannot_be_read(world, tmp_path):
    class Unreadable:
        def __getattr__(self, name):
            def fail(*args, **kwargs):
                raise OSError("audit log unavailable")
            return fail

    gateway = Gateway(tmp_path / "gw", world["signer"], Unreadable())
    assert gateway.revoke_caller("maya-app") is False
    reply, _ = world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": "r1"})
    assert reply == {"error": "refused"} and rules(world)[-2:] == ["GW-REVOKE-CALLER", "GW-CALLER-REVOKED"]



def test_a_user_audits_only_its_own_requests(world):
    signer, keys, gateway = world["signer"], world["keys"], world["gateway"]

    def audit(request_id, owner_lookup, nonce):
        signed = sign_request(signer, keys["maya-app"][1], caller="maya-app", op="audit",
                              body={"request_id": request_id}, nonce=nonce, issued_at=NOW)
        return gateway.handle(signed, NOW, lambda r: {"ok": r["request_id"]}, request_owner=owner_lookup)

    owners = {"mine": "maya", "theirs": "noor"}.get
    assert audit("mine", owners, "a1") == {"ok": "mine"}
    assert audit("theirs", owners, "a2") == {"error": "refused"} and rules(world)[-1] == "GW-NOT-OWNER"
    assert audit("unknown", owners, "a3") == {"error": "refused"}
    assert audit("mine", None, "a4") == {"error": "refused"}  # no way to check: refused
    reply, _ = world["send"]("ops", "audit", {"request_id": "theirs"}, nonce="a5")
    assert reply == {"forwarded": "audit"}  # admins are not limited


# -- resource limits: refusals that spent nothing cannot grow the signed log without bound ----------


def test_refusals_that_spent_no_nonce_are_logged_up_to_a_budget(world, monkeypatch):
    import t4.gateway as gateway_module

    monkeypatch.setattr(gateway_module, "DENIAL_LOG_LIMIT", 5)
    gateway = world["gateway"]
    for n in range(12):
        assert gateway.handle({"junk": n}, NOW, lambda r: {}) == {"error": "refused"}
    assert rules(world).count("GW-MALFORMED") == 5
    gateway.revoke_caller("ana")  # evidence of changes is always written
    reply, _ = world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": "r1"})
    assert reply == {"forwarded": "read"} and rules(world)[-2:] == ["GW-REVOKE-CALLER", "GW-FORWARDED"]
    later = NOW + gateway_module.RATE_WINDOW + 1
    assert gateway.handle({"junk": "late"}, later, lambda r: {}) == {"error": "refused"}
    entries = AuditLog(world["log"], None).entries()
    summary = [e for e in entries if e["rule"] == "GW-DENIALS-SUPPRESSED"]
    assert len(summary) == 1 and summary[0]["detail"]["suppressed"] == 7
    assert entries[-1]["rule"] == "GW-MALFORMED"


def test_a_rate_limited_request_spends_no_nonce(world):
    from t4.gateway import RATE_LIMIT

    for n in range(RATE_LIMIT):
        world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": f"r{n}"}, nonce=f"n{n}")
    _, signed = world["send"]("maya-app", "read", {"actor": "maya", "asset": "plan", "request_id": "x"}, nonce="over")
    assert rules(world)[-1] == "GW-RATE-LIMITED"
    assert "nonce_key" not in AuditLog(world["log"], None).entries()[-1]["detail"]
