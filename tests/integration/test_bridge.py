"""The frontend bridge (tools/bridge.py) against the real adapter and node layer.

Nothing here is mocked: each test starts a synthetic world in a temporary folder, drives the
real ``track4_service.py`` process and the real ``t4.node`` modules, and checks what the
frontend would be shown. The HTTP tests start the real server on a random local port.
"""
from __future__ import annotations

import http.client
import json
import threading
from http.server import ThreadingHTTPServer

import pytest

from tools import bridge as bridge_module
from tools.bridge import BridgeError, Workspace, make_handler

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    workspace = Workspace(tmp_path_factory.mktemp("bridge"), pins_root=tmp_path_factory.mktemp("pins"))
    yield workspace


@pytest.fixture()
def ws(world):
    world.start()  # a fresh synthetic world for every test
    return world


def act(ws, **body):
    return ws.act(body)


def test_a_new_world_is_consistent_and_every_log_verifies(ws):
    snap = ws.snapshot()
    assert snap["schemaVersion"] == 1
    assert {d["id"]: d["state"] for d in snap["devices"]} == {
        "eve-laptop": "active", "maya-phone": "active", "noor-tablet": "active"}
    assert {n["id"]: n["state"] for n in snap["nodes"]} == {
        "node-a": "current", "node-b": "current", "node-c": "current"}
    assert all(n["listVersion"] > 0 and len(n["deviceIds"]) == 3 for n in snap["nodes"])
    chains = [v for v in snap["verifications"] if v["kind"] == "audit-chain"]
    assert len(chains) == 6 and all(v["outcome"] == "valid" for v in chains)  # + the gateway log
    assert not any(v["outcome"] == "invalid" for v in snap["verifications"])


def test_lost_device_story_through_the_real_node_layer(ws):
    ok = act(ws, name="request", device_id="maya-phone", node_id="node-a", asset="plan")
    assert (ok["decision"], ok["rule"]) == ("allow", "NODE-ALLOW-OWNER")
    other = act(ws, name="request", device_id="noor-tablet", node_id="node-a", asset="plan")
    assert other["decision"] == "deny"

    act(ws, name="revoke_device", device_id="maya-phone")
    # Until a list is delivered the node does not know: the bounded window, not instant.
    assert act(ws, name="request", device_id="maya-phone", node_id="node-a", asset="plan")["decision"] == "allow"
    act(ws, name="deliver")
    denied = act(ws, name="request", device_id="maya-phone", node_id="node-a", asset="plan")
    assert (denied["decision"], denied["rule"]) == ("deny", "NODE-DEVICE-REVOKED")
    assert act(ws, name="request", device_id="noor-tablet", node_id="node-b", asset="budget")["decision"] == "allow"

    snap = ws.snapshot()
    assert {d["id"]: d["state"] for d in snap["devices"]}["maya-phone"] == "revoked"
    rules = {(row["actor"], row["rule"]) for row in snap["audit"] if row["decision"] == "deny"}
    assert ("maya", "NODE-DEVICE-REVOKED") in rules


def test_an_offline_node_goes_stale_and_denies_everyone(ws):
    act(ws, name="set_offline", node_id="node-c", offline=True)
    assert act(ws, name="deliver")["accepted"] == {"node-a": True, "node-b": True, "node-c": False}
    states = {n["id"]: n["state"] for n in ws.snapshot()["nodes"]}
    assert states["node-c"] == "offline"
    act(ws, name="advance", seconds=70)  # past T = 60 s
    stale = act(ws, name="request", device_id="noor-tablet", node_id="node-c", asset="budget")
    assert (stale["decision"], stale["rule"]) == ("deny", "NODE-STALE-LIST")
    states = {n["id"]: n["state"] for n in ws.snapshot()["nodes"]}
    assert states["node-a"] == "stale" and states["node-c"] == "offline"
    act(ws, name="set_offline", node_id="node-c", offline=False)
    act(ws, name="deliver")
    assert {n["id"]: n["state"] for n in ws.snapshot()["nodes"]} == {
        "node-a": "current", "node-b": "current", "node-c": "current"}


def test_a_request_changed_after_signing_is_refused_and_reported(ws):
    forged = act(ws, name="request", device_id="maya-phone", node_id="node-a", asset="plan", tamper=True)
    assert (forged["decision"], forged["rule"]) == ("deny", "NODE-BAD-SIGNATURE")
    checks = {v["id"]: v for v in ws.snapshot()["verifications"]}
    assert checks["signatures-node-a"]["outcome"] == "invalid"


def test_the_judged_adapter_is_called_for_real(ws):
    assert ws.call_adapter({"op": "read", "actor": "maya", "asset": "plan", "request_id": "r1"}) == {
        "decision": "allow", "body": "synthetic plan"}
    assert ws.call_adapter({"op": "revoke", "actor": "maya"}) == {}
    assert ws.call_adapter({"op": "read", "actor": "maya", "asset": "plan", "request_id": "r2"}) == {
        "decision": "deny"}
    assert ws.call_adapter({"op": "audit", "request_id": "r2"})["rule"] == "POL-REVOKED"
    rows = [r for r in ws.snapshot()["audit"] if r["action"] == "read"]
    assert [(r["actor"], r["decision"], r["rule"]) for r in rows] == [
        ("maya", "allow", "POL-ALLOW-OWNER"), ("maya", "deny", "POL-REVOKED")]


def test_protected_read_proof_is_checked_like_an_independent_client(ws):
    assert act(ws, name="protected_check", actor="noor", asset="budget")["outcome"] == "valid"
    assert act(ws, name="protected_check", actor="maya", asset="budget")["outcome"] == "not-checked"
    results = [v for v in ws.snapshot()["verifications"] if v["kind"] == "protected-read"]
    assert [v["outcome"] for v in results] == ["valid", "not-checked"]


def test_key_rotation_and_a_new_device(ws):
    act(ws, name="enroll", device_id="maya-laptop", owner="maya")
    act(ws, name="rotate", device_id="noor-tablet")
    snap = ws.snapshot()
    assert "maya-laptop" in {d["id"] for d in snap["devices"]}
    # The new key is not active until its activation time, so the version shown is still 1.
    assert {d["id"]: d["keyVersion"] for d in snap["devices"]}["noor-tablet"] == 1
    act(ws, name="advance", seconds=300)
    assert {d["id"]: d["keyVersion"] for d in ws.snapshot()["devices"]}["noor-tablet"] == 2


@pytest.mark.parametrize(
    "body",
    [
        {"name": "nope"},
        {"name": "advance", "seconds": -1},
        {"name": "advance", "seconds": 0},
        {"name": "advance", "seconds": True},
        {"name": "advance", "seconds": 10**9},
        {"name": "enroll", "device_id": "../escape", "owner": "maya"},
        {"name": "enroll", "device_id": "maya-phone", "owner": "maya"},
        {"name": "request", "device_id": "ghost", "node_id": "node-a", "asset": "plan"},
        {"name": "request", "device_id": "maya-phone", "node_id": "node-z", "asset": "plan"},
        {"name": "request", "device_id": "maya-phone", "node_id": "node-a", "asset": ""},
        {"name": "set_offline", "node_id": "node-a", "offline": "yes"},
        {"name": "deliver", "nodes": ["node-a", 7]},
        {"name": "protected_check", "actor": "maya", "asset": "no-such-file"},
    ],
)
def test_bad_actions_are_refused_with_a_fixed_label(ws, body):
    with pytest.raises(BridgeError) as error:
        ws.act(body)
    assert error.value.status == 400 and error.value.label.replace("_", "").isalpha()


def test_only_the_five_adapter_operations_are_reachable(ws):
    for request in ({"op": "dump_state"}, {"op": 7}, {}, [], "read"):
        with pytest.raises(BridgeError):
            ws.call_adapter(request)
    with pytest.raises(BridgeError) as error:  # the adapter itself refuses a malformed request
        ws.call_adapter({"op": "read", "actor": 1, "asset": "plan", "request_id": "x"})
    assert error.value.label == "adapter_refused_request"


def test_a_tampered_log_is_reported_invalid_by_the_backends_verifier(ws):
    act(ws, name="request", device_id="maya-phone", node_id="node-a", asset="plan")
    path = ws.base / "logs" / "node-a" / "audit.jsonl"
    data = path.read_bytes()
    assert b'"accept"' in data
    path.write_bytes(data.replace(b'"accept"', b'"reject"', 1))
    checks = {v["id"]: v for v in ws.snapshot()["verifications"]}
    assert checks["chain-node-a"]["outcome"] == "invalid"
    assert checks["chain-node-b"]["outcome"] == "valid"


def test_not_started_refuses_everything(tmp_path):
    fresh = Workspace(tmp_path / "w")
    for call in (fresh.snapshot, lambda: fresh.act({"name": "deliver"}),
                 lambda: fresh.call_adapter({"op": "audit", "request_id": "x"})):
        with pytest.raises(BridgeError) as error:
            call()
        assert error.value.status == 409


def test_a_workspace_folder_that_holds_files_is_never_adopted(tmp_path):
    (tmp_path / "important.txt").write_text("mine")
    with pytest.raises(BridgeError):
        Workspace(tmp_path)
    assert (tmp_path / "important.txt").read_text() == "mine"


# ------------------------------------------------------------------ HTTP ---


@pytest.fixture()
def http_server(ws, tmp_path):
    static = tmp_path / "dist"
    static.mkdir()
    (static / "index.html").write_text("<!doctype html><title>t</title>")
    (tmp_path / "secret.txt").write_text("outside the static folder")
    allowed: set[str] = set()
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(ws, static, allowed))
    port = server.server_address[1]
    allowed.update({f"127.0.0.1:{port}", f"localhost:{port}"})
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield port
    server.shutdown()
    server.server_close()


def fetch(port, method, path, body=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    connection.request(method, path, body=body, headers=headers or {})
    response = connection.getresponse()
    data = response.read()
    connection.close()
    return response.status, dict(response.getheaders()), data


JSON = {"Content-Type": "application/json"}


def test_http_serves_snapshot_actions_and_the_built_page(http_server):
    status, headers, data = fetch(http_server, "GET", "/api/health")
    assert status == 200 and json.loads(data) == {"ok": True, "started": True, "mode": "demo"}
    assert "Access-Control-Allow-Origin" not in headers  # no CORS: other sites cannot read answers
    assert headers["Cache-Control"] == "no-store" and "Content-Security-Policy" in headers
    status, _, data = fetch(http_server, "GET", "/api/snapshot")
    assert status == 200 and json.loads(data)["schemaVersion"] == 1
    status, _, data = fetch(http_server, "POST", "/api/action", json.dumps(
        {"name": "request", "device_id": "maya-phone", "node_id": "node-a", "asset": "plan"}), JSON)
    assert status == 200 and json.loads(data)["rule"] == "NODE-ALLOW-OWNER"
    status, _, data = fetch(http_server, "POST", "/api/adapter", json.dumps(
        {"op": "read", "actor": "noor", "asset": "plan", "request_id": "h1"}), JSON)
    assert status == 200 and json.loads(data) == {"decision": "deny"}
    status, headers, data = fetch(http_server, "GET", "/#/console")
    assert status == 200 and b"<title>t</title>" in data and headers["Content-Type"].startswith("text/html")


def test_http_refuses_a_foreign_host_origin_and_content_type(http_server):
    body = json.dumps({"name": "deliver"})
    assert fetch(http_server, "GET", "/api/health", headers={"Host": "evil.example"})[0] == 403
    assert fetch(http_server, "POST", "/api/action", body, {**JSON, "Origin": "http://evil.example"})[0] == 403
    assert fetch(http_server, "POST", "/api/action", body, {"Content-Type": "text/plain"})[0] == 415
    assert fetch(http_server, "POST", "/api/action", "not json", JSON)[0] == 400
    assert fetch(http_server, "POST", "/api/action", "[]", JSON)[0] == 400
    assert fetch(http_server, "POST", "/api/nope", "{}", JSON)[0] == 404
    assert fetch(http_server, "GET", "/api/nope")[0] == 404


def test_a_refused_post_is_always_answered_never_reset(http_server):
    # Answering before reading the body made Windows reset the connection now and then.
    body = json.dumps({"name": "deliver", "pad": "x" * 200_000})
    for _ in range(40):
        assert fetch(http_server, "POST", "/api/action", body, {**JSON, "Origin": "http://evil.example"})[0] == 403
        assert fetch(http_server, "POST", "/api/action", body, {"Content-Type": "text/plain"})[0] == 415
        assert fetch(http_server, "POST", "/api/nope", body, JSON)[0] == 404


def test_http_limits_the_request_size(http_server):
    big = json.dumps({"name": "deliver", "pad": "x" * (bridge_module.MAX_BODY + 10)})
    assert fetch(http_server, "POST", "/api/action", big, JSON)[0] == 413


def test_http_never_serves_files_outside_the_static_folder(http_server):
    status, _, data = fetch(http_server, "GET", "/..%2fsecret.txt")
    assert b"outside the static folder" not in data
    status, _, data = fetch(http_server, "GET", "/../secret.txt")
    assert b"outside the static folder" not in data


def test_http_adapter_errors_carry_only_a_label(http_server):
    status, _, data = fetch(http_server, "POST", "/api/adapter", json.dumps(
        {"op": "read", "actor": 1, "asset": "plan", "request_id": "x"}), JSON)
    assert status == 422 and json.loads(data) == {"error": "adapter_refused_request"}


# -- every backend feature reachable from the console -------------------------


def test_adapter_audit_explain_and_setup_again(ws):
    ws.call_adapter({"op": "read", "actor": "maya", "asset": "plan", "request_id": "ui-1"})
    assert ws.call_adapter({"op": "audit", "request_id": "ui-1"})["rule"] == "POL-ALLOW-OWNER"
    rows = act(ws, name="explain", request_id="ui-1")["rows"]
    assert [(r["log"], r["rule"]) for r in rows] == [("adapter", "POL-ALLOW-OWNER")]
    act(ws, name="setup", disabled=["noor"])
    assert ws.call_adapter({"op": "read", "actor": "noor", "asset": "budget", "request_id": "ui-2"}) == {"decision": "deny"}
    assert ws.call_adapter({"op": "audit", "request_id": "ui-2"})["rule"] == "POL-DISABLED"


def test_grants_reach_nodes_and_the_detector_flags_the_unapproved_one(ws):
    act(ws, name="grant", actor="eve", asset="budget", approved=False)
    act(ws, name="grant", actor="noor", asset="plan", approved=True)
    act(ws, name="deliver")
    assert act(ws, name="request", device_id="eve-laptop", node_id="node-b", asset="budget")["rule"] == "NODE-ALLOW-GRANT"
    assert act(ws, name="request", device_id="noor-tablet", node_id="node-a", asset="plan")["rule"] == "NODE-ALLOW-GRANT"
    for node_id in ("node-a", "node-c"):
        act(ws, name="request", device_id="eve-laptop", node_id=node_id, asset="plan")
    found = {(r["rule"], r["identity"]) for r in act(ws, name="detect")["rows"]}
    assert ("DET-UNAPPROVED-ROLE-CHANGE", "eve") in found
    assert ("DET-LATERAL-MOVEMENT", "eve") in found
    assert not any(identity == "noor" for _rule, identity in found)
    alerts = {r["rule"] for r in act(ws, name="alerts")["rows"]}
    assert "DET-UNAPPROVED-ROLE-CHANGE" in alerts
    act(ws, name="ungrant", actor="eve", asset="budget")
    act(ws, name="deliver")
    assert act(ws, name="request", device_id="eve-laptop", node_id="node-b", asset="budget")["decision"] == "deny"


def test_a_restore_keeps_a_revocation_made_after_the_backup(ws):
    act(ws, name="backup")
    act(ws, name="revoke_actor", actor="maya")
    act(ws, name="restore")
    act(ws, name="deliver")
    assert act(ws, name="request", device_id="maya-phone", node_id="node-a", asset="plan")["rule"] == "NODE-ACTOR-REVOKED"


def test_pins_verify_and_a_tampered_log_is_caught_and_refused_by_the_detector(ws):
    act(ws, name="request", device_id="eve-laptop", node_id="node-a", asset="plan")
    pinned = act(ws, name="pin")["rows"]
    assert all(r["pinned"] == "yes" for r in pinned)
    assert all(r["result"] == "ok" for r in act(ws, name="verify")["rows"])
    act(ws, name="tamper", log="node-a")
    rows = {r["log"]: r for r in act(ws, name="verify")["rows"]}
    assert rows["node-a"]["result"] == "FAILED" and rows["node-a"]["first_bad_entry"] != ""
    assert rows["node-b"]["result"] == "ok"
    with pytest.raises(BridgeError) as error:
        act(ws, name="detect")
    assert error.value.label == "detector_refused_a_log_that_does_not_verify"
    assert "pin" in {v["id"]: v for v in ws.snapshot()["verifications"]}["chain-node-b"]["detail"]


def test_health_reports_a_consistent_state(ws):
    rows = act(ws, name="health")["rows"]
    assert rows[0]["result"] == "ok" and rows[1]["result"] == "ok"


@pytest.mark.parametrize(
    "body",
    [
        {"name": "grant", "actor": "eve", "asset": "payroll"},
        {"name": "grant", "actor": "Eve!", "asset": "plan"},
        {"name": "revoke_actor", "actor": ""},
        {"name": "explain", "request_id": ""},
        {"name": "tamper", "log": "../state"},
        {"name": "setup", "disabled": ["mallory"]},
    ],
)
def test_bad_operator_actions_are_refused_with_a_fixed_label(ws, body):
    with pytest.raises(BridgeError) as error:
        ws.act(body)
    assert error.value.status == 400


def test_the_messaging_demo_hides_the_text_and_refuses_a_replay(ws):
    pytest.importorskip("cryptography")
    rows = act(ws, name="message", sender="noor", recipient="maya", text="meet at noon")["rows"]
    assert [r["result"] for r in rows] == ["text hidden", "delivered: text matches", "refused"]


def test_snapshot_shows_grants_and_alerts_and_pins_are_files(ws):
    act(ws, name="grant", actor="eve", asset="budget", approved=False)
    act(ws, name="grant", actor="noor", asset="plan", approved=True)
    for _ in range(5):
        ws.call_adapter({"op": "read", "actor": "eve", "asset": "plan", "request_id": "x"})
    snap = ws.snapshot()
    grants = {(g["actor"], g["asset"]): g.get("approvalId") for g in snap["grants"]}
    assert grants == {("eve", "budget"): None, ("noor", "plan"): "chg-1"}
    assert any(a["rule"] == "GRD-REPEATED-DENIAL" and a["source"] == "adapter" for a in snap["alerts"])
    act(ws, name="pin")
    pins = sorted(p.name for p in ws.pins_dir.iterdir())
    assert pins == ["adapter.json", "authority.json", "gateway.json", "node-a.json", "node-b.json", "node-c.json"]
    for log_dir in ws._log_dirs().values():  # pins are never kept inside a log folder
        assert log_dir.resolve() not in ws.pins_dir.resolve().parents and log_dir.resolve() != ws.pins_dir.resolve()
    pin = json.loads((ws.pins_dir / "node-a.json").read_text())
    assert pin["public_key"] and pin["seq"] >= 1


def test_one_key_version_is_revoked_on_every_node_and_survives_a_restore(ws):
    act(ws, name="backup")
    act(ws, name="revoke_key", device_id="noor-tablet")
    act(ws, name="restore")  # the vault ledger re-applies the key revocation
    act(ws, name="deliver")
    for node_id in ("node-a", "node-b"):
        assert act(ws, name="request", device_id="noor-tablet", node_id=node_id, asset="budget")["rule"] == "NODE-KEY-REVOKED"
    # Only that key: the device is still enrolled, and other devices are untouched.
    assert act(ws, name="request", device_id="maya-phone", node_id="node-a", asset="plan")["decision"] == "allow"
    # Still enrolled and not revoked, but it has no usable key until it rotates.
    assert {d["id"]: d["state"] for d in ws.snapshot()["devices"]}["noor-tablet"] == "no-usable-key"
    # Rotating to a new version restores access once the new key is active.
    act(ws, name="rotate", device_id="noor-tablet")
    act(ws, name="advance", seconds=70)
    act(ws, name="deliver")
    assert act(ws, name="request", device_id="noor-tablet", node_id="node-a", asset="budget")["decision"] == "allow"


def test_the_console_runs_the_adapter_with_the_strict_challenge_policy(ws):
    assert act(ws, name="protected_check", actor="maya", asset="plan")["outcome"] == "valid"


def test_the_gateway_authenticates_callers_in_front_of_the_real_adapter(ws):
    ok = act(ws, name="gateway", caller="maya-app", op="read", actor="maya", asset="plan")
    assert ok["rows"][0]["rule"] == "GW-FORWARDED" and '"allow"' in ok["rows"][0]["reply"]
    assert act(ws, name="gateway", caller="maya-app", op="read", actor="noor", asset="budget")["rows"][0]["rule"] == "GW-ACTOR-MISMATCH"
    assert act(ws, name="gateway", caller="maya-app", op="read", actor="maya", asset="plan",
               wrong_key=True)["rows"][0]["rule"] == "GW-BAD-SIGNATURE"
    act(ws, name="gateway", caller="noor-app", op="read", actor="noor", asset="budget")
    assert act(ws, name="gateway", replay=True)["rows"][0]["rule"] == "GW-REPLAY"
    assert act(ws, name="gateway", caller="maya-app", op="revoke", actor="noor")["rows"][0]["rule"] == "GW-NOT-PERMITTED"
    assert act(ws, name="gateway", caller="ops-console", op="revoke", actor="noor")["rows"][0]["rule"] == "GW-FORWARDED"
    assert act(ws, name="review", alert_id="authority-999", verdict="reject")["summary"].startswith("Decision GW-UNKNOWN-ALERT")
    for _ in range(5):  # five denials raise a real alert to review
        ws.call_adapter({"op": "read", "actor": "eve", "asset": "plan", "request_id": "x"})
    alert = next(a for a in ws.snapshot()["alerts"] if a["rule"] == "GRD-REPEATED-DENIAL")
    rows = act(ws, name="review", alert_id=alert["id"], verdict="reject", reason="probing")["rows"]
    assert rows == [{"alert": alert["id"], "verdict": "reject", "reviewer": "reviewer-ana",
                     "signature": "valid", "why": "probing"}]
    reviewed = next(a for a in ws.snapshot()["alerts"] if a["id"] == alert["id"])
    assert reviewed["review"] == "reject" and reviewed["reviewers"] == "reviewer-ana"
    assert {v["id"]: v["outcome"] for v in ws.snapshot()["verifications"]}["chain-gateway"] == "valid"


def test_the_session_demo_covers_loss_reordering_restart_and_forward_secrecy(ws):
    pytest.importorskip("cryptography")
    rows = {r["step"]: r["result"] for r in act(ws, name="session")["rows"]}
    assert rows["receiver reports missing"] == "[2]"
    assert rows["resend of 2"] == "two"
    assert rows["the original 2 arrives late"] == "refused"
    assert rows["forward secrecy"] == "prekey secrets of delivered messages deleted"


def test_a_log_is_archived_and_keeps_verifying(ws):
    act(ws, name="request", device_id="maya-phone", node_id="node-a", asset="plan")
    row = act(ws, name="archive", log="node-a")["rows"][0]
    assert row["segment"] == 1 and row["archived_to_entry"] >= 2
    act(ws, name="request", device_id="maya-phone", node_id="node-a", asset="plan")
    assert {r["log"]: r["result"] for r in act(ws, name="verify")["rows"]}["node-a"] == "ok"


def test_revoking_a_key_version_raises_no_detector_alert_against_the_authority(ws):
    act(ws, name="revoke_key", device_id="eve-laptop")
    act(ws, name="deliver")
    assert not any(r["identity"] == "authority" for r in act(ws, name="detect")["rows"])


def test_replay_resends_the_last_genuine_gateway_request(ws):
    act(ws, name="gateway", caller="maya-app", op="read", actor="maya", asset="plan")
    act(ws, name="gateway", caller="maya-app", op="read", actor="maya", asset="plan", wrong_key=True)
    assert act(ws, name="gateway", replay=True)["rows"][0]["rule"] == "GW-REPLAY"


def test_pins_survive_the_bridge_closing_and_a_new_world(tmp_path):
    pins_root = tmp_path / "pins"
    workspace = Workspace(None, pins_root=pins_root)  # the default temporary workspace
    workspace.start()
    workspace.act({"name": "pin"})
    first = workspace.pins_dir
    assert len(list(first.glob("*.json"))) == 6
    workspace.start()  # a new world: a new pin folder; the earlier pins stay
    assert workspace.pins_dir != first and len(list(first.glob("*.json"))) == 6
    workspace.close()  # the temporary workspace is deleted, the pins are not
    assert not workspace.base.exists() and len(list(first.glob("*.json"))) == 6


def test_a_pin_is_never_silently_replaced_for_a_rewritten_log(ws):
    act(ws, name="request", device_id="maya-phone", node_id="node-a", asset="plan")
    act(ws, name="pin")
    before = (ws.pins_dir / "node-a.json").read_text()
    act(ws, name="tamper", log="node-a")
    rows = {r["log"]: r for r in act(ws, name="pin")["rows"]}
    assert rows["node-a"]["pinned"] == "no"
    assert (ws.pins_dir / "node-a.json").read_text() == before


def test_pins_inside_the_workspace_are_refused(tmp_path):
    workspace = Workspace(tmp_path / "w", pins_root=tmp_path / "w" / "pins-inside")
    workspace.start()
    with pytest.raises(BridgeError):
        workspace.act({"name": "pin"})


def test_a_device_whose_current_key_is_revoked_is_not_shown_active(ws):
    act(ws, name="revoke_key", device_id="noor-tablet")
    states = {d["id"]: d["state"] for d in ws.snapshot()["devices"]}
    assert states["noor-tablet"] == "no-usable-key" and states["maya-phone"] == "active"


# -- an enforced gateway: callers hold their own keys; direct routes closed -------------------------


def test_gateway_only_mode_with_a_caller_held_key(tmp_path):
    import json as _json

    from tools import gateway_client

    admin_key, user_key = tmp_path / "ops.key.json", tmp_path / "maya.key.json"
    gateway_client.keygen(admin_key)
    gateway_client.keygen(user_key)
    callers = [("ops", "admin", None, bytes.fromhex(_json.loads(admin_key.read_text())["public_key"])),
               ("maya-cli", "user", "maya", bytes.fromhex(_json.loads(user_key.read_text())["public_key"]))]
    ws = Workspace(tmp_path / "w", pins_root=tmp_path / "pins", gateway_only=True, callers=callers)
    ws.start()
    for closed in (lambda: ws.call_adapter({"op": "revoke", "actor": "maya"}),
                   lambda: ws.act({"name": "revoke_device", "device_id": "maya-phone"}),
                   lambda: ws.act({"name": "grant", "actor": "eve", "asset": "plan"})):
        with pytest.raises(BridgeError) as error:
            closed()
        assert error.value.status == 403
    with pytest.raises(BridgeError) as error:  # monitoring is authenticated too (signed "verify")
        ws.act({"name": "verify"})
    assert error.value.status == 403
    now = ws.now()

    def send(key, caller, op, body):
        return ws.submit_signed({"signed": gateway_client.signed_request(key, caller, op, body, now=now)})

    read = send(user_key, "maya-cli", "read", {"actor": "maya", "asset": "plan", "request_id": "g1"})
    assert read["rule"] == "GW-FORWARDED" and read["reply"]["decision"] == "allow"
    assert send(user_key, "maya-cli", "read", {"actor": "noor", "asset": "budget", "request_id": "g2"})["rule"] == "GW-ACTOR-MISMATCH"
    assert send(user_key, "maya-cli", "grant", {"actor": "maya", "asset": "budget"})["rule"] == "GW-NOT-PERMITTED"
    for op, body in (("grant", {"actor": "eve", "asset": "plan", "approved": False}),
                     ("ungrant", {"actor": "eve", "asset": "plan"}),
                     ("revoke_key", {"device_id": "noor-tablet"}),
                     ("backup", {}), ("restore", {}),
                     ("enroll", {"device_id": "maya-laptop", "owner": "maya"}),
                     ("revoke_device", {"device_id": "maya-phone"}),
                     ("revoke_actor", {"actor": "eve"})):
        result = send(admin_key, "ops", op, body)
        assert result["rule"] == "GW-FORWARDED" and "error" not in result["reply"], (op, result)
    assert send(user_key, "ops", "revoke_actor", {"actor": "noor"})["rule"] == "GW-BAD-SIGNATURE"
    signed = gateway_client.signed_request(admin_key, "ops", "backup", {}, now=now)
    ws.submit_signed({"signed": signed})
    assert ws.submit_signed({"signed": signed})["rule"] == "GW-REPLAY"
    ws.gateway.revoke_caller("maya-cli")
    assert send(user_key, "maya-cli", "read", {"actor": "maya", "asset": "plan", "request_id": "g3"})["rule"] == "GW-CALLER-REVOKED"


def test_secure_mode_keeps_the_backup_key_in_the_os_keystore(tmp_path):
    pytest.importorskip("cryptography")
    from tools import keystore

    ws = Workspace(tmp_path / "w", pins_root=tmp_path / "pins", secure=True)
    if not keystore.available():
        with pytest.raises(BridgeError):
            ws.start()
        return
    ws.start()
    assert "OS keystore" in ws.act({"name": "backup"})["summary"]
    assert not (ws.base / "vault-key" / "vault.enc").exists()
    assert "restored" in ws.act({"name": "restore"})["summary"]

def test_gateway_only_start_route_cannot_reset_state(ws, http_server):
    ws.gateway_only = True
    before = ws.world_id
    try:
        status, _, _ = fetch(http_server, 'POST', '/api/start', '{}', JSON)
        assert status == 403 and ws.world_id == before
    finally:
        ws.gateway_only = False

def test_persistent_workspace_resumes_without_reset(tmp_path):
    base, pins = tmp_path / 'world', tmp_path / 'pins'
    first = Workspace(base, pins_root=pins)
    first.start()
    first.act({'name': 'revoke_actor', 'actor': 'maya'})
    first.act({'name': 'advance', 'seconds': 5})
    first.pin({})
    world_id = first.world_id
    first.close()
    second = Workspace(base, resume=True)
    try:
        assert second.world_id == world_id and second.offset == 5
        assert second.pins_dir == pins / world_id
        assert 'maya' in second.authority._record()['revoked_actors']
        assert second.verify({})['summary'] == 'Every log verifies.'
    finally:
        second.close()


def test_a_plaintext_workspace_never_writes_demo_secret_keys(tmp_path):
    base = tmp_path / 'plain'
    first = Workspace(base, pins_root=tmp_path / 'pins')
    first.start()
    for _ in range(5):  # five denials raise a real alert to review
        first.call_adapter({"op": "read", "actor": "eve", "asset": "plan", "request_id": "x"})
    alert = next(a for a in first.snapshot()["alerts"] if a["rule"] == "GRD-REPEATED-DENIAL")
    first.act({'name': 'review', 'alert_id': alert['id'], 'verdict': 'approve', 'reason': 'checked'})
    old = {caller: keys[1].hex() for caller, keys in first.gateway_keys.items()}
    first.close()
    meta = b"".join(p.read_bytes() for p in (base / 'workspace-meta').iterdir() if p.is_file())
    assert old and not any(secret.encode() in meta for secret in old.values())
    second = Workspace(base, resume=True)
    try:
        # Each demo caller got a new key (logged as GW-ROTATE-CALLER) and still works after the restart.
        assert second.gateway_keys.keys() == old.keys()
        assert all(second.gateway_keys[c][1].hex() != old[c] for c in old)
        reply = second.act({'name': 'gateway', 'caller': 'maya-app', 'op': 'read', 'actor': 'maya', 'asset': 'plan'})
        assert reply['rows'][0]['rule'] == 'GW-FORWARDED'
        rows = second.act({'name': 'review', 'alert_id': alert['id'], 'verdict': 'reject', 'reason': 'second look'})['rows']
        assert len(rows) == 2 and all(row['signature'] == 'valid' for row in rows)  # the old decision still verifies
        assert second.verify({})['summary'] == 'Every log verifies.'
    finally:
        second.close()


def test_encrypted_sqlite_workspace_and_session_resume(tmp_path, monkeypatch):
    pytest.importorskip("cryptography")
    from tools import keystore
    if not keystore.available():
        pytest.skip("requires OS keystore")
    monkeypatch.setenv("LATTICELOCK_STORAGE", "sqlite")
    base = tmp_path / "encrypted"
    first = Workspace(base, pins_root=tmp_path / "pins", secure=True)
    first.start()
    action = {"name": "session_message", "sender": "maya", "recipient": "noor", "text": "unique-secret-text"}
    sent = first.act(action)
    first.act({"name": "backup"})
    first.close()
    assert (base / "adapter-state" / "state.sqlite3").exists()
    from t4.persistence import MAGIC
    assert (base / "conversations" / "maya-noor" / "sender.json").read_bytes().startswith(MAGIC)
    monkeypatch.delenv("LATTICELOCK_STORAGE")
    second = Workspace(base, resume=True)
    try:
        again = second.act(action)
        assert sent["rows"][0] == again["rows"][0]
        assert again["rows"][-1]["result"] == "text matches"
        assert again["rows"][1]["result"] == "[]"
        assert second.secure
        assert "restored" in second.act({"name": "restore"})["summary"]
    finally:
        second.close()


def test_secure_start_without_keystore_refuses_before_creating_state(tmp_path, monkeypatch):
    from tools import keystore
    monkeypatch.setattr(keystore, "available", lambda: False)
    workspace = Workspace(tmp_path / "secure", pins_root=tmp_path / "pins", secure=True)
    with pytest.raises(BridgeError, match="secure_mode_needs"):
        workspace.start()
    assert not (workspace.base / "adapter-state").exists()
    assert not (workspace.base / "live-key.wrapped").exists()


# -- pins are an administrative write; gateway audit backlog is visible -----------------------------


def _caller_keys(tmp_path, *names):
    import json as _json

    from tools import gateway_client

    keys, public = {}, {}
    for name in names:
        keys[name] = tmp_path / f"{name}.key.json"
        gateway_client.keygen(keys[name])
        public[name] = bytes.fromhex(_json.loads(keys[name].read_text())["public_key"])
    return keys, public


def test_gateway_only_mode_creates_pins_only_for_a_signed_admin(tmp_path):
    from tools import gateway_client

    keys, public = _caller_keys(tmp_path, "ops", "maya-cli")
    ws = Workspace(tmp_path / "w", pins_root=tmp_path / "pins", gateway_only=True,
                   callers=[("ops", "admin", None, public["ops"]), ("maya-cli", "user", "maya", public["maya-cli"])])
    ws.start()
    with pytest.raises(BridgeError) as error:
        ws.act({"name": "pin"})
    assert error.value.status == 403
    assert not ws.pins_dir.exists() or not any(ws.pins_dir.iterdir())

    def send(caller, op, body):
        signed = gateway_client.signed_request(keys[caller], caller, op, body, now=ws.now())
        return ws.submit_signed({"signed": signed})

    assert send("maya-cli", "pin", {})["rule"] == "GW-NOT-PERMITTED"
    result = send("ops", "pin", {})
    assert result["rule"] == "GW-FORWARDED" and "error" not in result["reply"]
    assert (ws.pins_dir / "gateway.json").is_file()


def test_health_shows_gateway_audit_entries_that_are_still_waiting(ws):
    class Down:
        def __getattr__(self, name):
            def fail(*args, **kwargs):
                raise OSError("audit log unavailable")
            return fail

    real = ws.gateway.log
    ws.gateway.log = Down()
    try:
        assert ws.gateway.revoke_caller("noor-app") is False
        row = {r["check"]: r for r in act(ws, name="health")["rows"]}["Gateway audit logging"]
        assert row["result"] == "degraded" and row["why"].startswith("1 ")
    finally:
        ws.gateway.log = real
    assert ws.gateway.flush_audit() is True
    assert {r["check"]: r for r in act(ws, name="health")["rows"]}["Gateway audit logging"]["result"] == "ok"


# -- gateway-only monitoring: authenticated by role, users see only their own requests ---------------


def test_gateway_only_monitoring_needs_a_signed_caller_with_the_right_role(tmp_path):
    from tools import gateway_client

    keys, public = _caller_keys(tmp_path, "ops", "maya-cli", "noor-cli", "watch", "rev")
    ws = Workspace(tmp_path / "w", pins_root=tmp_path / "pins", gateway_only=True,
                   callers=[("ops", "admin", None, public["ops"]), ("maya-cli", "user", "maya", public["maya-cli"]),
                            ("noor-cli", "user", "noor", public["noor-cli"]),
                            ("watch", "auditor", None, public["watch"]), ("rev", "reviewer", None, public["rev"])])
    ws.start()
    for name in ("explain", "alerts", "verify", "health"):
        with pytest.raises(BridgeError) as error:
            ws.act({"name": name, "request_id": "x"})
        assert error.value.status == 403, name
    with pytest.raises(BridgeError) as error:
        ws.snapshot_request()
    assert error.value.status == 403

    def send(caller, op, body):
        signed = gateway_client.signed_request(keys[caller], caller, op, body, now=ws.now())
        return ws.submit_signed({"signed": signed})

    seen = send("watch", "snapshot", {})
    assert seen["rule"] == "GW-FORWARDED" and {d["id"] for d in seen["reply"]["devices"]} >= {"maya-phone"}
    for op in ("verify", "health"):
        assert send("watch", op, {})["reply"]["rows"], op
    assert "rows" in send("watch", "alerts", {})["reply"]  # a fresh world may have none
    assert send("watch", "explain", {"request_id": "x"})["rule"] == "GW-FORWARDED"
    assert send("watch", "pin", {})["rule"] == "GW-NOT-PERMITTED"
    assert send("watch", "grant", {"actor": "eve", "asset": "plan"})["rule"] == "GW-NOT-PERMITTED"
    assert send("rev", "alerts", {})["rule"] == "GW-FORWARDED"
    assert send("rev", "snapshot", {})["rule"] == "GW-NOT-PERMITTED"
    assert send("maya-cli", "snapshot", {})["rule"] == "GW-NOT-PERMITTED"
    assert send("ops", "snapshot", {})["rule"] == "GW-FORWARDED"

    assert send("maya-cli", "read", {"actor": "maya", "asset": "plan", "request_id": "m1"})["rule"] == "GW-FORWARDED"
    own = send("maya-cli", "audit", {"request_id": "m1"})
    assert own["rule"] == "GW-FORWARDED" and own["reply"]["decision"] == "allow"
    assert send("noor-cli", "audit", {"request_id": "m1"})["rule"] == "GW-NOT-OWNER"
    assert send("maya-cli", "audit", {"request_id": "nobody-made-this"})["rule"] == "GW-NOT-OWNER"
    assert send("ops", "audit", {"request_id": "m1"})["reply"]["decision"] == "allow"


def test_an_auditor_cannot_change_anything_through_the_gateway(tmp_path):
    from t4.gateway import ROLES

    assert ROLES["auditor"] == frozenset({"snapshot", "alerts", "explain", "verify", "health", "audit"})


# -- HTTP resource limits: decide from the headers, time out slow clients, cap connections ---------


def _bounded_server(ws, monkeypatch, *, timeout, connections):
    monkeypatch.setattr(bridge_module, "REQUEST_TIMEOUT", timeout)
    allowed: set[str] = set()
    server = bridge_module.BoundedHTTPServer(("127.0.0.1", 0), make_handler(ws, None, allowed),
                                             max_connections=connections)
    port = server.server_address[1]
    allowed.update({f"127.0.0.1:{port}", f"localhost:{port}"})
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, port


def _raw(port, data, *, wait=10.0):
    import socket

    with socket.create_connection(("127.0.0.1", port), timeout=wait) as connection:
        if data:
            connection.sendall(data)
        chunks = []
        while True:
            chunk = connection.recv(65536)
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)


def test_a_foreign_post_is_refused_before_its_body_is_read(http_server):
    head = (b"POST /api/action HTTP/1.1\r\nHost: evil.example\r\nContent-Type: application/json\r\n"
            b"Content-Length: 50000000\r\n\r\n")
    assert _raw(http_server, head).startswith(b"HTTP/1.0 403")  # no 50 MB was waited for or read


def test_a_slow_client_is_cut_off(ws, monkeypatch):
    server, port = _bounded_server(ws, monkeypatch, timeout=0.5, connections=4)
    try:
        assert _raw(port, b"GET /api/hea") == b""  # an unfinished request line: closed, no answer
        head = (f"POST /api/action HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n"
                f"Content-Length: 100\r\n\r\n{{").encode()
        assert _raw(port, head).startswith(b"HTTP/1.0 408")
    finally:
        server.shutdown()
        server.server_close()


def test_connections_over_the_cap_get_503(ws, monkeypatch):
    import socket

    server, port = _bounded_server(ws, monkeypatch, timeout=5.0, connections=2)
    idle = [socket.create_connection(("127.0.0.1", port), timeout=10) for _ in range(2)]
    try:
        assert _raw(port, b"").startswith(b"HTTP/1.0 503")
    finally:
        for connection in idle:
            connection.close()
    try:
        for _ in range(50):  # the idle connections' slots come back once they are closed
            reply = _raw(port, f"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode())
            if reply.startswith(b"HTTP/1.0 200"):
                break
        assert reply.startswith(b"HTTP/1.0 200")
    finally:
        server.shutdown()
        server.server_close()


# -- temporary sharing: the nodes end a grant on time; an approval caps it -------------------------


def test_a_temporary_grant_ends_on_the_nodes(ws):
    act(ws, name="grant", actor="noor", asset="plan", expires_in=30)
    act(ws, name="deliver")
    ask = dict(name="request", device_id="noor-tablet", node_id="node-a", asset="plan")
    assert act(ws, **ask)["rule"] == "NODE-ALLOW-GRANT"
    act(ws, name="advance", seconds=31)  # the delivered list is still fresh: the node decides alone
    assert act(ws, **ask)["rule"] == "NODE-GRANT-EXPIRED"
    act(ws, name="deliver")
    assert act(ws, **ask)["rule"] == "NODE-NOT-PERMITTED"  # and new lists leave it out


def test_an_approved_grant_ends_with_its_approval(ws):
    summary = act(ws, name="grant", actor="noor", asset="plan", approved=True)["summary"]
    assert "until the approval ends" in summary
    grant = ws.authority.issue_list(ws.now())["body"]["grants"][0]
    assert grant["approval_id"] == "chg-1" and grant["expires_at"] == pytest.approx(ws.now() + 3600, abs=5)
    with pytest.raises(BridgeError):
        act(ws, name="grant", actor="noor", asset="plan", expires_in=-1)


# -- production mode: authenticated everywhere, no demo identities, no reset, two-person grants ------


def _production(tmp_path, *names_roles):
    names = [name for name, _role, _actor in names_roles]
    keys, public = _caller_keys(tmp_path, *names)
    callers = [(name, role, actor, public[name]) for name, role, actor in names_roles]
    ws = Workspace(tmp_path / "w", pins_root=tmp_path / "pins", production=True, callers=callers)
    ws.start()
    return ws, keys


def test_production_mode_needs_an_admin_that_holds_its_own_key(tmp_path):
    _keys, public = _caller_keys(tmp_path, "maya-cli")
    for callers in ([], [("maya-cli", "user", "maya", public["maya-cli"])]):
        with pytest.raises(BridgeError) as error:
            Workspace(tmp_path / f"w{len(callers)}", pins_root=tmp_path / "pins", production=True, callers=callers)
        assert error.value.label == "production_mode_needs_an_enrolled_admin"


def test_production_mode_has_no_demo_callers_and_no_direct_routes(tmp_path):
    ws, _keys = _production(tmp_path, ("ops", "admin", None))
    assert ws.gateway_only and ws.gateway_keys == {}
    from t4.audit.log import AuditLog

    enrolled = {e["target"] for e in AuditLog(tmp_path / "w" / "logs" / "gateway", None).entries()
                if e["rule"] == "GW-ENROLL"}
    assert enrolled == {"ops"}
    for closed in (lambda: ws.act({"name": "tamper", "log": "gateway"}), lambda: ws.act({"name": "advance", "seconds": 5}),
                   lambda: ws.start_request(), lambda: ws.snapshot_request(),
                   lambda: ws.call_adapter({"op": "setup"})):
        with pytest.raises(BridgeError) as error:
            closed()
        assert error.value.status == 403


def test_production_mode_never_runs_setup_again(tmp_path):
    from tools import gateway_client

    ws, keys = _production(tmp_path, ("ops", "admin", None))

    def send(op, body):
        return ws.submit_signed({"signed": gateway_client.signed_request(keys["ops"], "ops", op, body, now=ws.now())})

    assert "error" not in send("revoke", {"actor": "eve"})["reply"]
    reply = send("setup", {"owners": {"plan": "maya"}, "contents": {"plan": "x"}, "disabled": [], "key_material": "0" * 32})
    assert reply["reply"] == {"error": "setup_is_closed_in_production_mode"}
    assert ws.adapter({"op": "read", "actor": "eve", "asset": "notes", "request_id": "p1"}) == {"decision": "deny"}


def test_production_grants_need_an_approval_from_another_admin(tmp_path):
    from tools import gateway_client

    ws, keys = _production(tmp_path, ("ops", "admin", None), ("lead", "admin", None))

    def send(caller, op, body):
        signed = gateway_client.signed_request(keys[caller], caller, op, body, now=ws.now())
        return ws.submit_signed({"signed": signed})["reply"]

    assert "error" in send("ops", "grant", {"actor": "noor", "asset": "plan"})
    assert "error" in send("ops", "grant", {"actor": "noor", "asset": "plan", "approved": True})
    assert "error" not in send("lead", "approve", {"approval_id": "chg-9", "actor": "noor", "asset": "plan",
                                                   "expires_in": 600})
    assert send("lead", "grant", {"actor": "noor", "asset": "plan", "approval_id": "chg-9"}) == {
        "error": "an_approval_cannot_be_used_by_its_approver"}
    assert "error" not in send("ops", "grant", {"actor": "noor", "asset": "plan", "approval_id": "chg-9"})
    assert "error" not in send("ops", "deliver", {})
    # A device's own signed request to a node (not a bridge route): the grant reached the nodes.
    reply = ws.signed_request({"device_id": "noor-tablet", "node_id": "node-a", "asset": "plan"})
    assert reply["rule"] == "NODE-ALLOW-GRANT"


def test_production_mode_survives_a_restart(tmp_path):
    ws, _keys = _production(tmp_path, ("ops", "admin", None))
    ws.close()
    again = Workspace(tmp_path / "w", pins_root=tmp_path / "pins", resume=True)
    assert again.production and again.gateway_only


def test_production_mode_cannot_be_switched_on_for_an_existing_demo_workspace(tmp_path):
    ws = Workspace(tmp_path / "w", pins_root=tmp_path / "pins")
    ws.start()
    ws.close()
    _keys, public = _caller_keys(tmp_path, "ops")
    with pytest.raises(BridgeError) as error:
        Workspace(tmp_path / "w", pins_root=tmp_path / "pins", resume=True, production=True,
                  callers=[("ops", "admin", None, public["ops"])])
    assert error.value.label == "production_mode_needs_a_new_workspace"


def test_a_malformed_signed_request_is_refused_not_an_error(tmp_path):
    ws, _keys = _production(tmp_path, ("ops", "admin", None))
    for signed in ({"body": ["not", "an", "object"]}, "text", None, {"body": {"caller": 5}}):
        assert ws.submit_signed({"signed": signed})["reply"] == {"error": "refused"}



def test_the_console_learns_the_bridge_mode_and_when_grants_end(ws, tmp_path):
    assert ws.mode == "demo"
    act(ws, name="grant", actor="noor", asset="plan", expires_in=60)
    grant = ws.snapshot()["grants"][0]
    assert grant["actor"] == "noor" and grant["expiresAt"].endswith("Z")
    _keys, public = _caller_keys(tmp_path, "ops")
    gated = Workspace(tmp_path / "g", pins_root=tmp_path / "pins", gateway_only=True,
                      callers=[("ops", "admin", None, public["ops"])])
    assert gated.mode == "gateway-only"
