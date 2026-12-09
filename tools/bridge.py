#!/usr/bin/env python3
"""Local bridge between the frontend and the real backend (demo tool, not the judged adapter).

    python tools/bridge.py [--port 8765] [--static frontend/dist] [--workspace DIR] [--no-start]

A browser cannot start a Python process, so this small HTTP server sits next to it and does what
``demo/run_demo.py`` does, on request:

  * every adapter call runs ``track4_service.py`` as a NEW process with a JSON request on stdin,
    exactly as the judges run it (ML-KEM-768 protected reads, HMAC proofs, the signed audit log);
  * a node layer (authority, three nodes, three enrolled devices) is driven through the real
    ``t4.node`` modules on a simulated clock, so key rotation, revocation and a stale node can be
    shown in a minute instead of waiting out the freshness bound;
  * ``GET /api/snapshot`` turns what those modules and logs hold into the frontend's snapshot
    format. The audit chains are checked here with ``t4.audit.verify``; the browser still runs no
    cryptography of its own.

Endpoints (JSON only):

    GET  /api/health      {"ok": true, "started": bool}
    POST /api/start       build a fresh workspace (synthetic data, temporary directories)
    GET  /api/snapshot    the frontend snapshot, schemaVersion 1
    POST /api/adapter     one adapter request: setup, read, revoke, audit, protected_read
    POST /api/action      one action. Node layer: request, deliver, revoke_device, revoke_actor,
                          set_offline, advance, rotate, enroll, grant, ungrant, protected_check.
                          Adapter: setup (run again, optionally disabling actors). Operator:
                          explain, alerts, pin, verify, tamper (edits a synthetic log on disk),
                          detect, health, backup, restore.

Safety, stated plainly:
  * It binds to 127.0.0.1 only and refuses a request whose Host header is not the address it
    listens on (DNS rebinding) or whose Origin is another site. It sends no CORS headers, so a web
    page on another origin cannot read its answers.
  * Request bodies are capped at 1 MiB and must be JSON. A foreign Host/Origin or an unknown route
    is refused from the headers, before any body is read or parsed. Every connection has a
    15 s socket deadline and at most 32 are served at once (more get 503). Adapter errors return
    a fixed label, never stderr, request data, keys or contents.
  * By default it is NOT an authentication layer. The adapter decides permission from the actor it is
    given (see the README's limits section), and so does this bridge: anyone who can reach this port can
    act as any actor, or reset the world. Run it on a developer machine, never on a shared host or a
    public interface. ``--gateway-only`` closes every direct route (changes and views alike) so only
    requests signed by enrolled callers get through; ``--production`` adds no bridge-held demo callers,
    no second adapter setup and two-person approved grants. Transport is still plain HTTP on 127.0.0.1.
  * Everything lives in a temporary directory outside the repository and holds synthetic data.
    This file is demo tooling and is not part of the judged runtime (check_all.py does not scan it).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

MAX_BODY = 1024 * 1024
REQUEST_TIMEOUT = 15.0  # seconds a connection may take to send its request line, headers or body
MAX_CONNECTIONS = 32  # connections served at once; more are answered 503 straight away
_BUSY = b'{"error": "busy"}'
BUSY_REPLY = (b"HTTP/1.0 503 Service Unavailable\r\nContent-Type: application/json\r\n"
              b"Content-Length: " + str(len(_BUSY)).encode() + b"\r\nConnection: close\r\n\r\n" + _BUSY)
MAX_AUDIT_ROWS = 5000
ADAPTER_OPS = frozenset({"setup", "read", "revoke", "audit", "protected_read"})
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
MAX_ADVANCE_SECONDS = 24 * 3600

OWNERS = {"plan": "maya", "budget": "noor", "notes": "eve"}
CONTENTS = {"plan": "synthetic plan", "budget": "synthetic budget", "notes": "synthetic notes"}
DEVICES = (("maya-phone", "maya"), ("noor-tablet", "noor"), ("eve-laptop", "eve"))
NODES = ("node-a", "node-b", "node-c")
APPROVER = "ops-lead"
# In gateway-only mode nothing is reachable without a signed request: views of identities, assets,
# decisions and alerts are gateway ops for the auditor, reviewer and admin roles (t4.gateway.ROLES),
# and creating or advancing a pin (it writes trusted checkpoints) is an admin op.
# Gateway callers the bridge plays (it holds their keys, as their client apps would).
GATEWAY_CALLERS = (("maya-app", "user", "maya"), ("noor-app", "user", "noor"),
                   ("ops-console", "admin", None), ("reviewer-ana", "reviewer", None))
MAX_ROWS = 200
SIGNATURE_UNCHECKED = {"NODE-STALE-LIST", "NODE-CLOCK-ROLLBACK", "NODE-UNKNOWN-DEVICE",
                       "NODE-KEY-INACTIVE", "NODE-KEY-REVOKED", "NODE-BAD-SIGNATURE"}


class BridgeError(Exception):
    """An error whose text is a fixed label that is safe to show a client."""

    def __init__(self, label: str, status: int = 400) -> None:
        super().__init__(label)
        self.label = label
        self.status = status


def default_pins_root() -> Path:
    """A persistent folder for trusted pins, outside every disposable workspace."""
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    else:
        base = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state")
    return base / "latticelock" / "pins"


def iso(moment: float) -> str:
    return datetime.fromtimestamp(moment, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Workspace:
    """One synthetic world: an adapter state folder, an authority, three nodes and some devices."""

    def __init__(self, base: Path | None = None, freshness: float = 60.0, skew: float = 2.0,
                 pins_root: Path | None = None, *, gateway_only: bool = False, secure: bool = False,
                 callers: list[tuple[str, str, str | None, bytes]] | None = None,
                 resume: bool = False, production: bool = False) -> None:
        # gateway_only: every change must arrive as a request signed by an enrolled caller
        # (POST /api/gateway); the direct adapter and authority routes are closed.
        # production: gateway_only, plus no demo callers whose keys the bridge holds, no second
        # adapter setup, grants only with an approval recorded by a different caller.
        self.production = production
        self.gateway_only = gateway_only or production
        if production and not resume and not any(role == "admin" for _name, role, _actor, _key in callers or []):
            raise BridgeError("production_mode_needs_an_enrolled_admin")
        self.current_caller: str | None = None  # the verified caller of the gateway request being served
        self.secure = secure  # encrypted live state and backups with OS-wrapped keys, or refuse
        # Callers enrolled from the command line with THEIR OWN public keys (they keep the secret).
        self.external_callers = list(callers or [])
        self._own_base = base is None
        # Pins outlive the workspace: closing or restarting the bridge never erases them.
        self.pins_root = Path(pins_root) if pins_root is not None else default_pins_root()
        self.world_id = ""
        if base is None:
            self.base = Path(tempfile.mkdtemp(prefix="t4-bridge-"))
        else:
            self.base = Path(base)
            self.base.mkdir(parents=True, exist_ok=True)
            # start() clears this folder, so never adopt one that already holds somebody's files.
            if any(self.base.iterdir()) and not resume:
                raise BridgeError("workspace_must_be_an_empty_folder")
        self.freshness, self.skew = freshness, skew
        self.check_count = 0
        self.lock = threading.RLock()
        self.started = False
        self.offset = 0.0
        self.offline: set[str] = set()
        self.checks: list[dict] = []
        self.approvals: dict[str, dict] = {}
        self.message_keys: dict[str, tuple] = {}
        self.gateway_retired: dict[str, list[str]] = {}  # earlier public keys of demo callers (hex)
        self.message_seq: dict[str, int] = {}
        self.started_at = time.time()
        if resume:
            if base is None:
                raise BridgeError("resume_requires_workspace")
            self.resume()

    def _save_workspace(self) -> None:
        from t4.node.state import FileStore
        with FileStore(self.base / "workspace-meta").locked() as txn:
            txn.put("workspace", {
                "version": 1, "world_id": self.world_id,
                "pins_root": str(self.pins_root.resolve()), "freshness": self.freshness,
                "skew": self.skew, "offset": self.offset, "offline": sorted(self.offline),
                "started_at": self.started_at, "approvals": self.approvals,
                "contents": self.contents, "devices": sorted(self.devices),
                "gateway_only": self.gateway_only, "secure": self.secure, "production": self.production,
                # Secret keys only when the metadata is encrypted (secure mode). A plaintext
                # workspace keeps public keys; on resume its demo callers get new keys.
                **({"gateway_keys": {k: [v.hex() for v in values] for k, values in self.gateway_keys.items()},
                    "message_keys": {k: [v.hex() for v in values] for k, values in self.message_keys.items()}}
                   if self.secure else
                   {"gateway_public": {k: values[0].hex() for k, values in self.gateway_keys.items()}}),
                "gateway_retired": self.gateway_retired,
                "message_seq": self.message_seq,
            })

    def resume(self) -> None:
        from t4.node.state import FileStore
        from t4.node.authority import Authority
        from t4.node.device import Device
        from t4.node.freshness import Node
        from t4.node.common import NodeError, load_signer, open_log
        from t4.gateway import Gateway
        from t4.backup import Vault
        from tools import keystore
        if (self.base / "live-key.wrapped").exists():
            from tools.live_storage import configure
            try:
                configure(self.base)
            except (OSError, ValueError, ImportError):
                raise BridgeError("secure_workspace_key_unavailable") from None
        with FileStore(self.base / "workspace-meta").locked() as txn:
            saved = txn.get("workspace")
        if not saved or saved.get("version") != 1:
            raise BridgeError("unsupported_workspace_metadata")
        # A restart cannot silently weaken the saved deployment policy.
        if self.production and not saved.get("production", False):
            # Its demo callers (keys held by the bridge) and approval-free authority would remain.
            raise BridgeError("production_mode_needs_a_new_workspace")
        self.production = saved.get("production", False)
        self.gateway_only = self.gateway_only or saved["gateway_only"] or self.production
        self.secure = self.secure or saved["secure"]
        if self.secure and not (self.base / "live-key.wrapped").exists():
            raise BridgeError("workspace_needs_offline_encryption_migration")
        if self.secure and not keystore.available():
            raise BridgeError("secure_mode_needs_an_os_keystore")
        for name in ("world_id", "freshness", "skew", "offset", "started_at", "approvals", "contents", "message_seq"):
            setattr(self, name, saved[name])
        self.pins_root = Path(saved["pins_root"])
        self.offline = set(saved["offline"])
        self.state = self.base / "adapter-state"
        self.signer = load_signer()
        logs = self.base / "logs"
        self.vault = Vault(self.base / "vault-key", self.base / "vault-backups",
                           key_unwrap=keystore.unwrap if keystore.available() else None)
        self.authority = Authority(self.base / "authority", self.signer, open_log(logs / "authority"))
        self.nodes = {name: Node(self.base / name, self.signer, open_log(logs / name)) for name in NODES}
        self.devices = {name: Device(self.base / f"dev-{name}", self.signer) for name in saved["devices"]}
        self.gateway = Gateway(self.base / "gateway", self.signer, open_log(logs / "gateway"))
        self.gateway_retired = {k: list(v) for k, v in saved.get("gateway_retired", {}).items()}
        self.message_keys = {k: tuple(bytes.fromhex(v) for v in values)
                             for k, values in saved.get("message_keys", {}).items()}
        if "gateway_keys" in saved:
            self.gateway_keys = {k: tuple(bytes.fromhex(v) for v in values) for k, values in saved["gateway_keys"].items()}
        else:
            self.gateway_keys = {}
        self.gateway_last = None
        self.started = True
        # Loading must expose damaged history, never replace it with a fresh world.
        if any(row["result"] != "ok" for row in self.verify({})["rows"]):
            self.started = False
            raise BridgeError("workspace_history_failed_verification")
        if "gateway_keys" not in saved:
            # No secret keys were saved (plaintext workspace): give each demo caller a new key,
            # logged by the gateway, only after the history verified. The old public key is
            # kept so decisions it signed still verify.
            for caller, public_hex in saved.get("gateway_public", {}).items():
                public_key, secret_key = self.signer.sig_keygen()
                try:
                    self.gateway.rotate_caller(caller, public_key)
                except NodeError:
                    continue  # a revoked caller stays without a key
                self.gateway_retired.setdefault(caller, []).append(public_hex)
                self.gateway_keys[caller] = (public_key, secret_key)
            self._save_workspace()

    # -- lifecycle ----------------------------------------------------------

    def close(self) -> None:
        if self.started and not self._own_base:
            self._save_workspace()
        if self._own_base:
            shutil.rmtree(self.base, ignore_errors=True)

    @property
    def mode(self) -> str:
        """What the console may do: everything (demo), or nothing without a signed caller."""
        return "production" if self.production else "gateway-only" if self.gateway_only else "demo"

    def start_request(self) -> dict:
        """The HTTP lifecycle route must respect the same boundary as other mutations."""
        if self.gateway_only:
            raise BridgeError("gateway_only_mode_restart_requires_local_operator", 403)
        self.start()
        return {"started": True}

    def now(self) -> float:
        return time.time() + self.offset

    def start(self) -> None:
        from t4.node.authority import Authority
        from t4.node.common import load_signer, open_log
        from t4.node.device import Device
        from t4.node.freshness import Node

        with self.lock:
            self.started = False
            for child in self.base.iterdir():
                shutil.rmtree(child, ignore_errors=True) if child.is_dir() else child.unlink()
            if os.name == "nt":
                # Private BEFORE any key or file is written into the workspace (fail closed).
                from tools.windows_private import make_private

                try:
                    make_private(self.base)
                except OSError:
                    raise BridgeError("workspace_could_not_be_made_private", 500) from None
            self.offset, self.offline, self.checks = 0.0, set(), []
            self.approvals = {}
            # Each new synthetic world gets its own pin folder; earlier worlds' pins stay on disk.
            self.world_id = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(4)}"
            self.message_keys, self.message_seq = {}, {}
            self.started_at = time.time()
            self.state = self.base / "adapter-state"
            if self.secure:
                from tools.live_storage import configure
                try:
                    configure(self.base, create=True)
                except (OSError, ValueError, ImportError):
                    raise BridgeError("secure_mode_needs_the_cryptography_package_and_an_os_keystore", 500) from None
            self.state.mkdir(mode=0o700)
            os.chmod(self.state, 0o700)
            logs = self.base / "logs"
            self.signer = load_signer()
            # The backup vault keeps its key and its backups apart from each other and from the authority.
            from t4.backup import Vault

            try:  # encrypted backups when the vetted cipher package is installed (requirements-demo.txt)
                import cryptography  # noqa: F401

                encrypt = True
            except ImportError:
                encrypt = False
            from tools import keystore

            wrap = keystore.wrap if encrypt and keystore.available() else None
            if self.secure and (not encrypt or wrap is None):
                # No downgrade in secure mode: plain backups or a key in a plain file are refused.
                raise BridgeError("secure_mode_needs_the_cryptography_package_and_an_os_keystore", 500)
            self.vault = Vault.create(self.base / "vault-key", self.base / "vault-backups", "authority",
                                      encrypt=encrypt, key_wrap=wrap,
                                      key_unwrap=keystore.unwrap if wrap else None)
            self.authority = Authority.create(self.base / "authority", self.signer, open_log(logs / "authority"),
                                              freshness=self.freshness, skew=self.skew,
                                              vault=self.vault.location(), require_approval=self.production)
            self.nodes = {nid: Node.provision(self.base / nid, self.signer, open_log(logs / nid), node_id=nid,
                                              authority_pk=self.authority.public_key, owners=OWNERS,
                                              contents=CONTENTS, freshness=self.freshness, skew=self.skew)
                          for nid in NODES}
            self.devices = {}
            for device_id, owner in DEVICES:
                device = Device.create(self.base / f"dev-{device_id}", self.signer, device_id, owner)
                device.enroll(self.authority, self.now())
                self.devices[device_id] = device
            self.contents = dict(CONTENTS)
            from t4.gateway import Gateway

            self.gateway = Gateway.create(self.base / "gateway", self.signer, open_log(logs / "gateway"))
            self.gateway_keys, self.gateway_last, self.gateway_retired = {}, None, {}
            for caller, role, actor in () if self.production else GATEWAY_CALLERS:
                public_key, secret_key = self.signer.sig_keygen()
                self.gateway.enroll(caller, role, public_key, actor=actor)
                self.gateway_keys[caller] = (public_key, secret_key)
            for caller, role, actor, public_key in self.external_callers:
                self.gateway.enroll(caller, role, public_key, actor=actor)  # the bridge holds no secret
            reply = self.adapter({"op": "setup", "owners": OWNERS, "contents": CONTENTS, "disabled": [],
                                  "key_material": secrets.token_hex(16)})
            if reply != {"ready": True}:
                raise BridgeError("setup_failed", 500)
            self.deliver()
            if os.name == "nt":
                # Windows has no 0700: make the whole synthetic workspace private to this user.
                from tools.windows_private import make_private

                try:
                    make_private(self.base)
                except OSError:
                    raise BridgeError("workspace_could_not_be_made_private", 500) from None
            self.started = True
            from t4.node.state import FileStore
            FileStore.create(self.base / "workspace-meta", {})
            self._save_workspace()

    def need_started(self) -> None:
        if not self.started:
            raise BridgeError("not_started", 409)

    # -- the judged adapter -------------------------------------------------

    def adapter(self, request: dict) -> dict:
        if not isinstance(request, dict) or request.get("op") not in ADAPTER_OPS:
            raise BridgeError("unsupported_operation")
        env = dict(os.environ)
        for name in ("TRACK4_STATE_DIR", "TMPDIR", "TEMP", "TMP"):
            env[name] = str(self.state)
        # The console shows the stricter setting: a protected_read challenge is answered once.
        env["TRACK4_CHALLENGE_POLICY"] = "once"
        entry = ROOT / "track4_service.py"
        if self.secure:
            env["LATTICELOCK_LIVE_ROOT"] = str(self.base.resolve())
            entry = ROOT / "tools" / "deployment_adapter.py"
        try:
            proc = subprocess.run([sys.executable, "-B", str(entry)],
                                  input=json.dumps(request).encode("utf-8"), cwd=ROOT, env=env,
                                  capture_output=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            raise BridgeError("adapter_unavailable", 502) from None
        if proc.returncode != 0:
            raise BridgeError("adapter_refused_request", 422)
        try:
            return json.loads(proc.stdout)
        except ValueError:
            raise BridgeError("adapter_bad_reply", 502) from None

    def call_adapter(self, request: dict) -> dict:
        if self.gateway_only:
            raise BridgeError("gateway_only_mode_send_a_signed_request", 403)
        with self.lock:
            self.need_started()
            return self.adapter(request)

    # -- node-layer actions -------------------------------------------------

    def act(self, body: dict) -> dict:
        name = body.get("name")
        handlers = {
            "request": self.signed_request, "deliver": self.deliver_action,
            "revoke_device": self.revoke_device, "set_offline": self.set_offline,
            "advance": self.advance, "rotate": self.rotate, "enroll": self.enroll,
            "protected_check": self.protected_check,
            "setup": self.setup, "revoke_actor": self.revoke_actor, "grant": self.grant,
            "ungrant": self.ungrant, "explain": self.explain, "alerts": self.alerts,
            "pin": self.pin, "verify": self.verify, "tamper": self.tamper, "detect": self.detect,
            "health": self.health, "backup": self.backup, "restore": self.restore, "message": self.message,
            "revoke_key": self.revoke_key, "gateway": self.gateway_request,
            "review": self.review, "session": self.session, "archive": self.archive,
            "session_message": self.session_message,
        }
        if name not in handlers:
            raise BridgeError("unknown_action")
        if self.gateway_only:
            raise BridgeError("gateway_only_mode_send_a_signed_request", 403)
        with self.lock:
            self.need_started()
            try:
                result = handlers[name](body)
                self._save_workspace()
                return result
            except BridgeError:
                raise
            except Exception as error:  # noqa: BLE001 - node errors carry fixed text; anything else is generic
                from t4.node.common import NodeError

                raise BridgeError(str(error) if isinstance(error, NodeError) else "action_failed") from None

    def _device(self, value: object):
        if not isinstance(value, str) or value not in self.devices:
            raise BridgeError("unknown_device")
        return self.devices[value]

    def _node(self, value: object):
        if not isinstance(value, str) or value not in self.nodes:
            raise BridgeError("unknown_node")
        return value, self.nodes[value]

    def signed_request(self, body: dict) -> dict:
        from t4.node.common import open_log
        from t4.node.request import respond

        device = self._device(body.get("device_id"))
        node_id, node = self._node(body.get("node_id"))
        asset = body.get("asset")
        if not isinstance(asset, str) or not asset or len(asset) > 200:
            raise BridgeError("bad_asset")
        now = self.now()
        signed = device.make_request(node_id, asset, now)
        if body.get("tamper") is True:
            signed["body"]["actor"] = "noor" if signed["body"]["actor"] != "noor" else "maya"
        reply = respond(node, signed, now)
        rule = ""
        for entry in reversed(open_log(self.base / "logs" / node_id).entries()):
            if entry["action"] == "read" and entry["decision"] in ("allow", "deny"):
                rule = entry["rule"]
                break
        return {"decision": reply["decision"], "rule": rule, "node_id": node_id}

    def deliver(self, only: list[str] | None = None) -> dict:
        now = self.now()
        signed = self.authority.issue_list(now)
        accepted = {}
        for node_id, node in self.nodes.items():
            if only is not None and node_id not in only:
                continue
            if node_id in self.offline:
                accepted[node_id] = False
                continue
            accepted[node_id] = node.accept_list(signed, now)
        return {"accepted": accepted}

    def deliver_action(self, body: dict) -> dict:
        only = body.get("nodes")
        if only is not None:
            if not isinstance(only, list) or not all(isinstance(n, str) and n in self.nodes for n in only):
                raise BridgeError("unknown_node")
        return self.deliver(only)

    def revoke_device(self, body: dict) -> dict:
        self._device(body.get("device_id"))
        at = self.authority.revoke_device(body["device_id"], self.now())
        return {"revoked": True, "effective_at": iso(at)}

    def set_offline(self, body: dict) -> dict:
        node_id, _ = self._node(body.get("node_id"))
        if not isinstance(body.get("offline"), bool):
            raise BridgeError("bad_value")
        (self.offline.add if body["offline"] else self.offline.discard)(node_id)
        return {"node_id": node_id, "offline": node_id in self.offline}

    def advance(self, body: dict) -> dict:
        seconds = body.get("seconds")
        if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or not 0 < seconds <= MAX_ADVANCE_SECONDS:
            raise BridgeError("bad_seconds")
        self.offset += float(seconds)
        return {"clock": iso(self.now())}

    def rotate(self, body: dict) -> dict:
        device = self._device(body.get("device_id"))
        now = self.now()
        activate = device.rotate(self.authority, now, now + self.freshness + self.skew + 5)
        return {"activates_at": iso(activate)}

    def enroll(self, body: dict) -> dict:
        from t4.node.device import Device

        device_id, owner = body.get("device_id"), body.get("owner")
        if not (isinstance(device_id, str) and NAME.match(device_id) and isinstance(owner, str) and NAME.match(owner)):
            raise BridgeError("bad_name")
        if device_id in self.devices:
            raise BridgeError("device_exists")
        device = Device.create(self.base / f"dev-{device_id}", self.signer, device_id, owner)
        device.enroll(self.authority, self.now())
        self.devices[device_id] = device
        return {"enrolled": device_id}

    def protected_check(self, body: dict) -> dict:
        """Ask the adapter for a protected read and verify its proof like an independent client."""
        from pqcrypto.kem import ml_kem_768

        actor, asset = body.get("actor"), body.get("asset")
        if not (isinstance(actor, str) and isinstance(asset, str) and asset in self.contents):
            raise BridgeError("bad_request")
        public_key, secret_key = ml_kem_768.generate_keypair()
        challenge = secrets.token_hex(8)
        reply = self.adapter({"op": "protected_read", "actor": actor, "asset": asset, "challenge": challenge,
                              "public_key": base64.b64encode(public_key).decode("ascii")})
        self.check_count += 1
        number = self.check_count
        if reply.get("decision") == "deny" or "ciphertext" not in reply:
            result = {"id": f"protected-read-{number}", "kind": "protected-read", "outcome": "not-checked",
                      "detail": f"{actor} asked for {asset}: the adapter denied the request, so there is no proof to check."}
        else:
            shared = ml_kem_768.decrypt(secret_key, base64.b64decode(reply["ciphertext"]))
            expected = hmac.new(shared, (challenge + self.contents[asset]).encode("utf-8"), hashlib.sha256).hexdigest()
            good = hmac.compare_digest(expected, str(reply.get("proof", "")))
            result = {"id": f"protected-read-{number}", "kind": "protected-read",
                      "outcome": "valid" if good else "invalid",
                      "detail": f"{actor} read {asset}: the client decapsulated the ML-KEM-768 secret and "
                                f"{'matched' if good else 'did not match'} the HMAC-SHA256 proof."}
        self.checks.append(result)
        del self.checks[:-200]
        return {"outcome": result["outcome"]}


    # -- adapter administration ---------------------------------------------

    def setup(self, body: dict) -> dict:
        """Run the adapter's setup again (a new generation), optionally disabling some actors."""
        disabled = body.get("disabled", [])
        actors = sorted(set(OWNERS.values()))
        if not isinstance(disabled, list) or not all(isinstance(a, str) and a in actors for a in disabled):
            raise BridgeError("unknown_actor")
        reply = self.adapter({"op": "setup", "owners": OWNERS, "contents": CONTENTS, "disabled": disabled,
                              "key_material": secrets.token_hex(16)})
        note = f"; disabled: {', '.join(disabled)}" if disabled else ""
        return {**reply, "summary": f"Setup ran again: a new generation, adapter revocations cleared{note}"}

    # -- authority -----------------------------------------------------------

    @staticmethod
    def _actor(value: object) -> str:
        if not isinstance(value, str) or not NAME.match(value):
            raise BridgeError("bad_name")
        return value

    @staticmethod
    def _asset(value: object) -> str:
        if not isinstance(value, str) or value not in CONTENTS:
            raise BridgeError("bad_asset")
        return value

    def revoke_actor(self, body: dict) -> dict:
        actor = self._actor(body.get("actor"))
        at = self.authority.revoke_actor(actor, self.now())
        return {"summary": f"Authority revoked {actor} on every device (effective {iso(at)}). "
                           "Nodes enforce it once they receive the next list."}

    def approve(self, body: dict) -> dict:
        """Record an approval for a later grant (signed ``approve``; in production, by another admin)."""
        approval_id = body.get("approval_id")
        if not isinstance(approval_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", approval_id):
            raise BridgeError("bad_approval_id")
        actor, asset = self._actor(body.get("actor")), self._asset(body.get("asset"))
        expires_in = body.get("expires_in")
        if isinstance(expires_in, bool) or not isinstance(expires_in, (int, float)) or not 0 < expires_in <= MAX_ADVANCE_SECONDS:
            raise BridgeError("bad_expires_in")
        moment, approver = self.now(), self.current_caller or APPROVER
        self.authority.approve(approval_id, actor, asset, moment, expires_at=moment + float(expires_in),
                               approved_by=approver)
        start = datetime.fromtimestamp(moment, timezone.utc)
        self.approvals[approval_id] = {  # the detector's approval list, same window
            "approval_id": approval_id, "approved_by": approver, "subject": actor,
            "operation": "grant_role", "role": f"read:{asset}", "scope": [f"{node_id}/{asset}" for node_id in NODES],
            "valid_from_utc": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "valid_until_utc": (start + timedelta(seconds=float(expires_in))).strftime("%Y-%m-%dT%H:%M:%SZ")}
        return {"summary": f"Approval {approval_id} recorded: {actor} may be granted {asset} for {float(expires_in):g} s."}

    def grant(self, body: dict) -> dict:
        """Grant read access; ``approved`` records an approval first, ``expires_in`` (seconds) ends it,
        ``approval_id`` cites one recorded earlier with ``approve``."""
        actor, asset = self._actor(body.get("actor")), self._asset(body.get("asset"))
        cited = body.get("approval_id")
        if cited is not None and not isinstance(cited, str):
            raise BridgeError("bad_approval_id")
        if self.production:
            if body.get("approved") is True:
                raise BridgeError("production_mode_needs_a_recorded_approval")
            recorded = self.authority._record().get("approvals", {}).get(cited or "")
            if recorded is not None and recorded["approved_by"] == self.current_caller:
                raise BridgeError("an_approval_cannot_be_used_by_its_approver")
        expires_in = body.get("expires_in")
        if expires_in is not None and (isinstance(expires_in, bool) or not isinstance(expires_in, (int, float))
                                       or not 0 < expires_in <= MAX_ADVANCE_SECONDS):
            raise BridgeError("bad_expires_in")
        moment = self.now()
        expires_at = moment + float(expires_in) if expires_in is not None else None
        approval_id = cited or ""
        if not cited and body.get("approved") is True:
            approval_id = f"chg-{len(self.approvals) + 1}"
            now = datetime.fromtimestamp(moment, timezone.utc)
            self.approvals[approval_id] = {
                "approval_id": approval_id, "approved_by": APPROVER, "subject": actor,
                "operation": "grant_role", "role": f"read:{asset}",
                "scope": [f"{node_id}/{asset}" for node_id in NODES],
                "valid_from_utc": (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "valid_until_utc": (now + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")}
            # The same window is recorded in the authority, which checks the grant against it.
            self.authority.approve(approval_id, actor, asset, moment, valid_from=moment - 3600,
                                   expires_at=moment + 3600, approved_by=APPROVER)
        self.authority.grant(actor, asset, moment, approval_id=approval_id, granted_by=APPROVER,
                             expires_at=expires_at)
        how = f"with approval {approval_id}" if approval_id else "with no approval on record"
        until = ("until the approval ends, in 1 h" if approval_id and expires_at is None else
                 f"for {float(expires_in):g} s" if expires_at is not None else "with no end")
        return {"summary": f"{actor} may now read {asset} ({how}, {until}). Deliver a list so the nodes learn it."}

    def revoke_key(self, body: dict) -> dict:
        """Revoke the key version the device signs with now (not the whole device)."""
        device_id = body.get("device_id")
        self._device(device_id)
        record = self.authority._record()["devices"][device_id]
        now = self.now()
        usable = [key for key in record["keys"] if key["activate_at"] <= now] or record["keys"]
        version = max(key["version"] for key in usable)
        at = self.authority.revoke_key(device_id, version, now)
        return {"summary": f"Key version {version} of {device_id} revoked (effective {iso(at)}). The device "
                           "must rotate to sign again; deliver a list so the nodes learn it."}

    def ungrant(self, body: dict) -> dict:
        actor, asset = self._actor(body.get("actor")), self._asset(body.get("asset"))
        self.authority.ungrant(actor, asset, self.now(), granted_by=APPROVER)
        return {"summary": f"Grant removed: {actor} on {asset}. Deliver a list so the nodes learn it."}

    # -- operator tools ------------------------------------------------------

    def _log_dirs(self) -> dict[str, Path]:
        from t4.store import prepare_state_dir

        logs = self.base / "logs"
        dirs = {"adapter": Path(prepare_state_dir(self.state)) / "audit", "authority": logs / "authority",
                "gateway": logs / "gateway"}
        dirs.update({node_id: logs / node_id for node_id in NODES})
        return dirs

    @property
    def pins_dir(self) -> Path:
        """This world's trusted pins: under ``pins_root``, outside the workspace and every log folder."""
        return self.pins_root / self.world_id

    def _pin_of(self, name: str) -> dict | None:
        try:
            return json.loads((self.pins_dir / f"{name}.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def _pin_args(self, name: str) -> tuple[dict | None, bytes | None]:
        pin = self._pin_of(name)
        return pin, (bytes.fromhex(pin["public_key"]) if pin else None)

    @staticmethod
    def _row(name: str, entry: dict) -> dict:
        detail = entry.get("detail", {})
        why = detail.get("explanation") or detail.get("reason") or ""
        return {"log": name, "seq": entry["seq"], "time": entry["ts"], "actor": entry["actor"][:80],
                "action": entry["action"], "target": entry["target"][:80], "decision": entry["decision"],
                "rule": entry["rule"], "request_id": entry["request_id"][:80], "why": str(why)[:300]}

    def explain(self, body: dict) -> dict:
        """Every entry, in every log, that carries this request ID (as ``audit.cli explain`` does)."""
        from t4.audit.log import AuditLog

        request_id = body.get("request_id")
        if not isinstance(request_id, str) or not request_id or len(request_id) > 200:
            raise BridgeError("bad_request_id")
        rows, damaged = [], []
        for name, directory in self._log_dirs().items():
            try:
                rows += [self._row(name, entry) for entry in AuditLog(directory, None).explain(request_id)]
            except Exception:  # noqa: BLE001 - a damaged log is named, never read past
                damaged.append(name)
        note = f" Could not read: {', '.join(damaged)}." if damaged else ""
        return {"summary": f"{len(rows)} log {'entry' if len(rows) == 1 else 'entries'} for {request_id}.{note}", "rows": rows[:MAX_ROWS]}

    def alerts(self, body: dict) -> dict:
        """Alerts from every log, and from the second log that records damage to the adapter's log."""
        from t4.audit.log import AuditLog
        from t4.store import prepare_state_dir

        sources = dict(self._log_dirs())
        sources["adapter-alerts"] = Path(prepare_state_dir(self.state)) / "alerts"
        rows, damaged = [], []
        for name, directory in sources.items():
            if not directory.is_dir():
                continue
            try:
                rows += [self._row(name, entry) for entry in AuditLog(directory, None).alerts()]
            except Exception:  # noqa: BLE001
                damaged.append(name)
        rows.sort(key=lambda row: row["time"], reverse=True)
        note = f" Could not read: {', '.join(damaged)}." if damaged else ""
        return {"summary": f"{len(rows)} alert{'' if len(rows) == 1 else 's'}.{note}", "rows": rows[:MAX_ROWS]}

    def pin(self, body: dict) -> dict:
        """Sign the head of every log that verifies and keep it here, outside the log folders."""
        from t4.audit.log import AuditLog, load_signer, read_bytes

        from t4.audit.verify import verify_log
        from t4.node.state import atomic_write

        workspace = self.base.resolve()
        pins = self.pins_dir.resolve()
        if pins == workspace or workspace in pins.parents:
            raise BridgeError("pins_must_be_outside_the_workspace")
        self.pins_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "nt":
            from tools.windows_private import make_private

            try:
                make_private(self.pins_dir)
            except OSError:
                raise BridgeError("pins_folder_could_not_be_made_private", 500) from None
        rows = []
        for name, directory in self._log_dirs().items():
            # Advance only from a pin that still checks (as 'audit.cli pin advance'): a log whose
            # key was replaced, or whose history no longer matches, is never silently re-pinned.
            archive_dir = self.base / "archive" / name
            report = verify_log(directory, *self._pin_args(name), archive_dir if archive_dir.is_dir() else None)
            if not report.ok:
                rows.append({"log": name, "pinned": "no",
                             "why": "the log does not verify against its trusted pin, so the pin was left unchanged"})
                continue
            head = AuditLog(directory, load_signer(directory)).head()
            pin = dict(head, public_key=read_bytes(directory / "audit.pub").hex())
            atomic_write(self.pins_dir / f"{name}.json", json.dumps(pin, sort_keys=True).encode("ascii"))
            rows.append({"log": name, "pinned": "yes", "seq": head["seq"], "hash": head["hash"][:16] + "…",
                         "why": ""})
        done = sum(1 for row in rows if row["pinned"] == "yes")
        return {"summary": f"Pinned {done} of {len(rows)} logs in {self.pins_dir} (kept after the bridge stops; "
                           "same format as 'audit.cli head --out').",
                "rows": rows}

    def verify(self, body: dict) -> dict:
        """Check every log from its first entry, against its pin when there is one (``verify-log``)."""
        from t4.audit.verify import verify_log

        rows = []
        for name, directory in self._log_dirs().items():
            archive_dir = self.base / "archive" / name
            report = verify_log(directory, *self._pin_args(name), archive_dir if archive_dir.is_dir() else None)
            rows.append({"log": name, "result": "ok" if report.ok else "FAILED", "entries": report.entries,
                         "signed_to": report.covered_seq, "pinned": "yes" if self._pin_of(name) else "no",
                         "first_bad_entry": report.first_bad_seq if report.first_bad_seq is not None else "",
                         "why": (report.errors[0] if report.errors else "")[:300]})
        bad = [row["log"] for row in rows if row["result"] != "ok"]
        return {"summary": f"Verification failed for: {', '.join(bad)}." if bad else "Every log verifies.",
                "rows": rows}

    def archive(self, body: dict) -> dict:
        """Archive the finished segment of one log (``t4.audit.archive``); the log continues from a signed anchor."""
        from t4.audit.archive import archive
        from t4.audit.log import AuditError

        dirs = self._log_dirs()
        name = body.get("log")
        if not isinstance(name, str) or name not in dirs:
            raise BridgeError("unknown_log")
        try:
            result = archive(dirs[name], self.base / "archive" / name)
        except AuditError:
            raise BridgeError("archive_refused_the_log_is_empty_or_does_not_verify") from None
        return {"summary": f"Archived the {name} log up to entry {result['seq']} as segment {result['segment']}; "
                           "new entries continue the same chain.",
                "rows": [{"log": name, "segment": result["segment"], "archived_to_entry": result["seq"],
                          "head": result["hash"][:16] + "…"}]}

    def tamper(self, body: dict) -> dict:
        """Edit one stored decision in a synthetic log file, as someone with disk access could."""
        dirs = self._log_dirs()
        name = body.get("log")
        if not isinstance(name, str) or name not in dirs:
            raise BridgeError("unknown_log")
        path = dirs[name] / "audit.jsonl"
        data = path.read_bytes() if path.is_file() else b""
        for old, new in ((b'"decision":"deny"', b'"decision":"allow"'),
                         (b'"decision":"allow"', b'"decision":"deny"')):
            if old in data:
                path.write_bytes(data.replace(old, new, 1))
                return {"summary": f"Edited one entry of the {name} log on disk ({old.decode()} became "
                                   f"{new.decode()}). Verify the logs to see it caught."}
        raise BridgeError("nothing_to_edit")

    def detect(self, body: dict) -> dict:
        """Verify our own signed logs, run the rule-based detector, append its alerts (``detect export``)."""
        from t4.detect import export as exp
        from t4.detect.ingest import parse_approvals

        dirs = self._log_dirs()
        sources = [exp.LogSource(dirs[name], "authority" if name == "authority" else "node", name,
                                 *self._pin_args(name)) for name in ("authority", *NODES)]
        register = parse_approvals({"changes": list(self.approvals.values())})
        try:
            result = exp.run_export(sources, register, owners={node_id: dict(OWNERS) for node_id in NODES},
                                    approvers=[APPROVER], alert_log=dirs["authority"])
        except exp.ExportError:
            raise BridgeError("detector_refused_a_log_that_does_not_verify") from None
        rows = [{"severity": alert.severity, "rule": alert.rule, "identity": alert.identity,
                 "services": ", ".join(alert.services), "why": alert.explanation[:300]}
                for alert in result.result.alerts]
        return {"summary": f"Verified {len(result.verified)} logs and {len(result.rows)} events: {len(rows)} alert{'' if len(rows) == 1 else 's'} "
                           f"({len(result.appended)} new, appended to the signed authority log).",
                "rows": rows[:MAX_ROWS]}

    def health(self, body: dict) -> dict:
        """State against audit log, and storage use (``t4.consistency``, ``t4.storage_status``)."""
        from t4.consistency import check
        from t4.storage_status import report

        consistent = check(self.state)
        storage = report(self.state)
        gateway_pending = self.gateway.pending_audit()
        good = consistent.get("checked") and not consistent.get("problems")
        rows = [{"check": "State matches the audit log", "result": "ok" if good else "PROBLEM",
                 "why": "; ".join(consistent.get("problems", []))[:300]},
                {"check": "Audit logging", "result": storage["audit_logging"],
                 "why": f"{storage['pending_audit_entries']} entries waiting to be written"},
                {"check": "Gateway audit logging", "result": "degraded" if gateway_pending else "ok",
                 "why": f"{gateway_pending} caller revocation or key change entries waiting to be written"
                        " (already in force)"},
                {"check": "State file", "result": f"{storage['state_file_bytes']} bytes",
                 "why": ("SQLite; limited by available disk space" if storage["storage_backend"] == "sqlite" else
                         f"{storage['state_limit_used_percent']}% of the write limit")},
                {"check": "Audit log", "result": f"{storage['audit_total_bytes']} bytes",
                 "why": "grows without limit; archive with a pin"}]
        rows += [{"check": "Warning", "result": "", "why": warning[:300]} for warning in storage["warnings"]]
        return {"summary": "Health checked." if good else "Health check found a problem.", "rows": rows}

    def backup(self, body: dict) -> dict:
        number = self.vault.backup(self.authority.store, "authority", self.now())
        key_dir = self.base / "vault-key"
        how = ("encrypted with ChaCha20-Poly1305, key held by the OS keystore" if (key_dir / "vault.enc.wrapped").exists()
               else "encrypted with ChaCha20-Poly1305, key in a file" if (key_dir / "vault.enc").exists()
               else "not encrypted")
        return {"summary": f"Authority backed up (backup {number}, {how}). Revocations made after it are kept "
                           "in the vault ledger, so a restore cannot undo them."}

    def restore(self, body: dict) -> dict:
        from t4.backup import BackupError

        try:
            report = self.vault.restore(self.base / "authority", "authority")
        except BackupError:
            raise BridgeError("no_backup_could_be_restored") from None
        damaged = f" Damaged backups skipped: {len(report.damaged)}." if report.damaged else ""
        return {"summary": f"Authority restored from backup {report.used_id}; revocations and key versions "
                           f"recorded after it were re-applied.{damaged}"}

    # -- authenticated gateway (t4.gateway) ----------------------------------

    def _gateway_send(self, caller: str, op: str, body: dict, *, wrong_key: bool = False) -> tuple[dict, str]:
        from t4.audit.log import AuditLog
        from t4.gateway import sign_request

        if caller not in self.gateway_keys:
            raise BridgeError("unknown_caller")
        key = self.gateway_keys["ops-console" if wrong_key and caller != "ops-console" else
                                "maya-app" if wrong_key else caller][1]
        signed = sign_request(self.signer, key, caller=caller, op=op, body=body,
                              nonce=secrets.token_hex(16), issued_at=self.now())
        if not wrong_key:
            self.gateway_last = signed  # "replay" re-sends the last genuine request
        reply = self.gateway.handle(signed, self.now(), self.adapter, self.alert_evidence, self.request_owner)
        rule = AuditLog(self.base / "logs" / "gateway", None).entries()[-1]["rule"]
        return reply, rule

    def alert_evidence(self, alert_id: str) -> str | None:
        """SHA-256 of the alert record ``<log>-<seq>`` as it is now, or ``None`` if there is no such alert."""
        from t4.audit.log import AuditLog, canonical

        name, _, seq = str(alert_id).rpartition("-")
        sources = dict(self._log_dirs())
        from t4.store import prepare_state_dir

        sources["adapter-alerts"] = Path(prepare_state_dir(self.state)) / "alerts"
        if name not in sources or not seq.isdigit() or not sources[name].is_dir():
            return None
        try:
            for entry in AuditLog(sources[name], None).alerts():
                if entry["seq"] == int(seq):
                    return hashlib.sha256(canonical(entry)).hexdigest()
        except Exception:  # noqa: BLE001 - a damaged log has no reviewable alert
            return None
        return None

    def snapshot_request(self) -> dict:
        """GET /api/snapshot: unauthenticated only outside gateway-only mode (signed "snapshot" there)."""
        if self.gateway_only:
            raise BridgeError("gateway_only_mode_send_a_signed_request", 403)
        return self.snapshot()

    def request_owner(self, request_id: str) -> str | None:
        """The actor a read was made as, from the adapter's signed log (``None`` if unknown or unclear)."""
        from t4.audit.log import AuditLog

        try:
            actors = {entry["actor"] for entry in AuditLog(self._log_dirs()["adapter"], None).explain(request_id)
                      if entry["action"] in ("read", "protected_read")}
        except Exception:  # noqa: BLE001 - a log that cannot be read proves nothing
            return None
        return actors.pop() if len(actors) == 1 else None

    def gateway_dispatch(self, request: dict) -> dict:
        """What a verified gateway request may reach: the adapter, a view, or one authority command."""
        op = request.get("op")
        if op == "setup" and self.production:
            return {"error": "setup_is_closed_in_production_mode"}  # a second setup clears revocations
        if op in ADAPTER_OPS:
            return self.adapter(request)
        views = {"snapshot": lambda _request: self.snapshot(), "alerts": self.alerts, "explain": self.explain,
                 "verify": self.verify, "health": self.health}
        if op in views:
            try:
                return views[op](request)
            except BridgeError as error:
                return {"error": error.label}
            except Exception:  # noqa: BLE001
                return {"error": "action_failed"}
        authority = {"grant": self.grant, "ungrant": self.ungrant, "revoke_device": self.revoke_device,
                     "revoke_actor": self.revoke_actor, "revoke_key": self.revoke_key, "enroll": self.enroll,
                     "backup": self.backup, "restore": self.restore, "rotate": self.rotate,
                     "session_message": self.session_message, "pin": self.pin,
                     "approve": self.approve, "deliver": self.deliver_action}
        if op not in authority:
            return {"error": "unsupported_operation"}
        try:
            reply = authority[op](request)
        except BridgeError as error:
            return {"error": error.label}
        except Exception:  # noqa: BLE001 - node errors stay generic for a remote caller
            return {"error": "action_failed"}
        return {key: value for key, value in reply.items() if key in ("summary", "revoked", "enrolled")}

    def submit_signed(self, body: dict) -> dict:
        """POST /api/gateway: a request signed by an enrolled caller's own key."""
        from t4.audit.log import AuditLog

        with self.lock:
            self.need_started()
            signed = body.get("signed")
            # Read only by operations the gateway forwards, i.e. after it verified this caller.
            inner = signed.get("body") if isinstance(signed, dict) else None
            self.current_caller = inner.get("caller") if isinstance(inner, dict) else None
            try:
                reply = self.gateway.handle(signed, self.now(), self.gateway_dispatch, self.alert_evidence,
                                            self.request_owner)
            finally:
                self.current_caller = None
            self._save_workspace()
            rule = AuditLog(self.base / "logs" / "gateway", None).entries()[-1]["rule"]
        return {"reply": reply, "rule": rule}

    def gateway_request(self, body: dict) -> dict:
        """Send a signed request through the gateway as one of its enrolled callers."""
        from t4.audit.log import AuditLog

        if body.get("replay") is True:
            if self.gateway_last is None:
                raise BridgeError("nothing_to_replay")
            reply = self.gateway.handle(self.gateway_last, self.now(), self.adapter)
            rule = AuditLog(self.base / "logs" / "gateway", None).entries()[-1]["rule"]
            return {"summary": f"Replayed the last signed request: {rule}", "rows": [{"rule": rule, "reply": json.dumps(reply)}]}
        caller, op = body.get("caller"), body.get("op")
        actor = self._actor(body.get("actor"))
        if op not in ("read", "audit", "revoke"):
            raise BridgeError("unsupported_operation")
        request = ({"actor": actor, "asset": self._asset(body.get("asset")), "request_id": f"gw-{secrets.token_hex(6)}"}
                   if op == "read" else {"actor": actor} if op == "revoke" else {"request_id": str(body.get("request_id", ""))})
        reply, rule = self._gateway_send(str(caller), op, request, wrong_key=body.get("wrong_key") is True)
        return {"summary": f"{caller} → {op}: {rule}", "rows": [{"rule": rule, "reply": json.dumps(reply)[:300]}]}

    def review(self, body: dict) -> dict:
        """A reviewer signs approve or reject for an alert; the gateway records it as evidence."""
        from t4.audit.log import AuditLog
        from t4.gateway import verify_decision

        alert_id, verdict = body.get("alert_id"), body.get("verdict")
        if not isinstance(alert_id, str) or not alert_id or len(alert_id) > 200 or verdict not in ("approve", "reject"):
            raise BridgeError("bad_decision")
        reason = body.get("reason", "")
        if not isinstance(reason, str) or len(reason) > 300:
            raise BridgeError("bad_decision")
        evidence = self.alert_evidence(alert_id) or "0" * 64  # an unknown alert is refused by the gateway
        reply, rule = self._gateway_send("reviewer-ana", "decide",
                                         {"alert_id": alert_id, "evidence": evidence, "verdict": verdict, "reason": reason})
        rows = []
        found = AuditLog(self.base / "logs" / "gateway", None).find(action="review")
        for entry in found:
            keys = [bytes.fromhex(k) for k in self.gateway_retired.get(entry["actor"], [])]
            if entry["actor"] in self.gateway_keys:
                keys.append(self.gateway_keys[entry["actor"]][0])
            good = any(verify_decision(self.signer, key, entry) for key in keys)
            rows.append({"alert": entry["target"], "verdict": entry["decision"], "reviewer": entry["actor"],
                         "signature": "valid" if good else "INVALID", "why": entry["detail"].get("reason", "")})
        return {"summary": f"Decision {rule}: {verdict} on {alert_id}, signed by reviewer-ana.", "rows": rows}

    # -- optional demo layer: signed, encrypted messages ---------------------

    def message(self, body: dict) -> dict:
        """Send one message with ``demo/messaging.py`` (ML-KEM-768, ML-DSA-65, ChaCha20-Poly1305).

        The receiver's replay counters live in a file (``FileReplayGuard``), so a replay is refused
        even across bridge restarts within this workspace. Not forward secret; demo layer only.
        """
        sender, recipient = self._actor(body.get("sender")), self._actor(body.get("recipient"))
        actors = set(OWNERS.values())
        if sender not in actors or recipient not in actors or sender == recipient:
            raise BridgeError("unknown_actor")
        text = body.get("text")
        if not isinstance(text, str) or not text or len(text) > 200:
            raise BridgeError("bad_text")
        try:
            from demo import messaging as m

            m._aead()
        except Exception:  # noqa: BLE001 - the optional package is missing
            raise BridgeError("messaging_needs_requirements_demo_txt") from None
        from t4.crypto import kem, sig

        for actor in (sender, recipient):
            if actor not in self.message_keys:
                self.message_keys[actor] = (*sig.sig_keygen(), *kem.keygen())
        sender_sig_pk, sender_sig_sk, _pk, _sk = self.message_keys[sender]
        _a, _b, recipient_kem_pk, recipient_kem_sk = self.message_keys[recipient]
        seq = self.message_seq.get(sender, 0) + 1
        self.message_seq[sender] = seq
        wire = json.dumps(m.seal(sender=sender, sender_sig_secret=sender_sig_sk, recipient=recipient,
                                 recipient_kem_public=recipient_kem_pk, plaintext=text, seq=seq))
        guard = m.FileReplayGuard(self.base / "messages" / f"{recipient}-replay.json")

        def receive() -> str:
            try:
                read = m.open_message(json.loads(wire), recipient=recipient, recipient_kem_secret=recipient_kem_sk,
                                      expected_sender=sender, sender_sig_public=sender_sig_pk, guard=guard)
                return "delivered: " + ("text matches" if read == text else "TEXT DIFFERS")
            except m.MessagingError:
                return "refused"

        rows = [{"step": "on the wire", "result": "text hidden" if text not in wire else "TEXT VISIBLE",
                 "why": f"{len(wire)} bytes: ML-KEM-768 capsule, ChaCha20-Poly1305 body, ML-DSA-65 signature"},
                {"step": f"{recipient} receives it", "result": receive(),
                 "why": f"signature from {sender} checked, then decrypted"},
                {"step": "the same message again", "result": receive(),
                 "why": f"sequence {seq} was already accepted, so a replay is refused"}]
        return {"summary": f"{sender} sent {recipient} an encrypted, signed message (demo layer, not forward secret).",
                "rows": rows}

    def session_message(self, body: dict) -> dict:
        """Persistent application conversation; queued messages survive workspace restarts."""
        from demo.sessions import Receiver, Sender
        from t4.crypto import sig
        sender, recipient = self._actor(body.get("sender")), self._actor(body.get("recipient"))
        actors = set(OWNERS.values())
        if sender not in actors or recipient not in actors or sender == recipient:
            raise BridgeError("unknown_actor")
        text = body.get("text")
        if not isinstance(text, str) or not text or len(text) > 200:
            raise BridgeError("bad_text")
        folder = self.base / "conversations" / f"{sender}-{recipient}"
        receiver_path, sender_path = folder / "receiver.json", folder / "sender.json"
        if receiver_path.exists():
            receiver = Receiver.load(receiver_path)
        else:
            sender_pk, sender_sk = sig.sig_keygen()
            recipient_pk, recipient_sk = sig.sig_keygen()
            # Publish both identities together in an authenticated store, so interrupted
            # session initialization can safely resume without changing either identity.
            from t4.node.state import FileStore
            identity = FileStore(folder / "identity")
            from t4 import document_db
            if not document_db.exists(identity.directory / "state.json"):
                identity = FileStore.create(identity.directory, {"keys": {
                    "sender_pk": sender_pk.hex(), "sender_sk": sender_sk.hex(),
                    "recipient_pk": recipient_pk.hex(), "recipient_sk": recipient_sk.hex()}})
            with identity.locked() as txn:
                keys = txn.get("keys")
            receiver = Receiver.create(receiver_path, me=recipient, peer=sender,
                peer_sig_public=bytes.fromhex(keys["sender_pk"]), identity_secret=bytes.fromhex(keys["recipient_sk"]))
        if sender_path.exists():
            outgoing = Sender.load(sender_path)
        else:
            from t4.node.state import FileStore
            with FileStore(folder / "identity").locked() as txn:
                keys = txn.get("keys")
            outgoing = Sender.create(sender_path, me=sender, peer=recipient,
                identity_secret=bytes.fromhex(keys["sender_sk"]), peer_sig_public=bytes.fromhex(keys["recipient_pk"]))
        outgoing.accept_bundle(receiver.bundle())
        delivered = 0
        for envelope in outgoing.resend(now=self.now()):
            received, ack = receiver.handle(envelope, now=self.now())
            if ack:
                outgoing.handle_ack(ack)
            delivered += received is not None
        envelope = outgoing.send(text, now=self.now())
        received, ack = receiver.handle(envelope, now=self.now())
        if ack:
            outgoing.handle_ack(ack)
        status = outgoing.status()
        return {"summary": f"Persistent session: message delivered to {recipient}.",
                "rows": [{"step": "session", "result": status["session"]},
                         {"step": "pending acknowledgements", "result": str(status["unacknowledged"])},
                         {"step": "retried deliveries", "result": str(delivered)},
                         {"step": "delivery", "result": "text matches" if received == text else "pending"}]}

    def session(self, body: dict) -> dict:
        """Run the demo-layer session (``demo/sessions.py``): a lost and a reordered message, a
        restart in the middle, and the forward-secrecy check after delivery."""
        try:
            from demo import messaging as m
            from demo.sessions import Receiver, Sender

            m._aead()
        except Exception:  # noqa: BLE001 - the optional package is missing
            raise BridgeError("messaging_needs_requirements_demo_txt") from None
        from t4.crypto import sig

        folder = self.base / "sessions" / secrets.token_hex(4)
        maya_pk, maya_sk = sig.sig_keygen()
        noor_pk, noor_sk = sig.sig_keygen()
        receiver = Receiver.create(folder / "noor.json", me="noor", peer="maya", peer_sig_public=maya_pk,
                                   identity_secret=noor_sk, prekeys=8)
        sender = Sender.create(folder / "maya.json", me="maya", peer="noor", identity_secret=maya_sk,
                               peer_sig_public=noor_pk)
        rows = [{"step": "signed prekey bundle", "result": f"{sender.accept_bundle(receiver.bundle())} prekeys accepted"}]
        one, two, three = (sender.send(text) for text in ("one", "two", "three"))
        rows.append({"step": "3 sent, 2 lost, 3 before 1", "result": f"{receiver.receive(three)}, {receiver.receive(one)}"})
        rows.append({"step": "receiver reports missing", "result": str(receiver.missing())})
        rows.append({"step": "signed ack to sender", "result": f"confirmed {sender.handle_ack(receiver.ack())}"})
        sender, receiver = Sender.load(sender.path), Receiver.load(receiver.path)
        rows.append({"step": "both sides restart and resume", "result": f"unacknowledged {sender.unacknowledged()}"})
        (again,) = sender.resend()
        rows.append({"step": "resend of 2", "result": receiver.receive(again)})
        try:
            receiver.receive(two)
            duplicate = "ACCEPTED"
        except m.MessagingError:
            duplicate = "refused"
        rows.append({"step": "the original 2 arrives late", "result": duplicate})
        rows.append({"step": "forward secrecy", "result": "prekey secrets of delivered messages deleted"
                     if not any(e["prekey"] in receiver.state["prekeys"] for e in (one, again, three)) else "KEPT"})
        return {"summary": "Session demo: loss, reordering, restart and forward secrecy (demo layer only).", "rows": rows}

    # -- snapshot -----------------------------------------------------------

    def snapshot(self) -> dict:
        from t4.audit.log import AuditLog
        from t4.audit.verify import verify_log
        from t4.node.freshness import RECORD
        from t4.node.common import require_record
        from t4.store import prepare_state_dir

        with self.lock:
            self.need_started()
            now = self.now()
            authority = self.authority._record()
            devices = []
            for device_id, device in sorted(authority["devices"].items()):
                keys = device["keys"]
                usable = [key for key in keys if key["activate_at"] <= now] or keys
                revoked = device_id in authority["revoked_devices"] or device["owner"] in authority["revoked_actors"]
                current = max(usable, key=lambda key: key["version"])
                key_revoked = f"{device_id}/{current['version']}" in authority.get("revoked_keys", {})
                devices.append({"id": device_id, "owner": device["owner"], "keyVersion": current["version"],
                                "state": "revoked" if revoked else "no-usable-key" if key_revoked else "active"})

            nodes = []
            for node_id, node in self.nodes.items():
                with node.store.locked() as txn:
                    record = require_record(txn.get(RECORD), "node")
                listed = record["list"]
                if listed is None:
                    state, version, ids, updated = "stale", 0, [], self.started_at
                else:
                    age = now - listed["issued_at"]
                    state = "stale" if age >= record["T"] else "current"
                    version, ids, updated = listed["seq"], sorted(listed["devices"]), listed["issued_at"]
                if node_id in self.offline:
                    state = "offline"
                nodes.append({"id": node_id, "state": state, "listVersion": int(version),
                              "deviceIds": ids, "lastUpdated": iso(updated)})

            adapter_logs = Path(prepare_state_dir(self.state)) / "audit"
            sources = [("adapter", adapter_logs, False)]
            sources += [(f"authority", self.base / "logs" / "authority", False),
                        ("gateway", self.base / "logs" / "gateway", False)]
            sources += [(node_id, self.base / "logs" / node_id, True) for node_id in NODES]

            audit, verifications = [], []
            for name, directory, is_node in sources:
                try:
                    entries = AuditLog(directory, None).entries()
                except Exception:  # noqa: BLE001 - a damaged log is reported below, never raised here
                    entries = None
                if name not in ("authority", "gateway") and entries is not None:
                    for entry in entries:
                        if entry["decision"] in ("allow", "deny") and entry["action"] in ("read", "protected_read"):
                            audit.append({"requestId": entry["request_id"], "timestamp": entry["ts"],
                                          "actor": entry["actor"] or "(none)",
                                          "action": f"{entry['action']} @ {name}" if is_node else entry["action"],
                                          "asset": entry["target"] or "(none)",
                                          "decision": entry["decision"], "rule": entry["rule"]})
                pin = self._pin_of(name)
                archive_dir = self.base / "archive" / name
                report = verify_log(directory, pin, bytes.fromhex(pin["public_key"]) if pin else None,
                                    archive_dir if archive_dir.is_dir() else None)
                if report.ok:
                    detail = (f"{report.entries} entries, hash chain intact. "
                              + (f"Matches the pin at entry {pin['seq']} and the pinned public key." if pin else
                                 "The signing key was read from the log folder, not pinned."))
                    verifications.append({"id": f"chain-{name}", "kind": "audit-chain", "outcome": "valid",
                                          "detail": f"{name}: {detail}"})
                    verifications.append({"id": f"checkpoint-{name}", "kind": "checkpoint",
                                          "outcome": "valid" if report.checkpoints else "not-checked",
                                          "detail": f"{name}: {report.checkpoints} signed ML-DSA-65 checkpoints, "
                                                    f"covering entries up to {report.covered_seq}."})
                else:
                    first = (report.errors[0] if report.errors else "verification failed")[:300]
                    verifications.append({"id": f"chain-{name}", "kind": "audit-chain", "outcome": "invalid",
                                          "detail": f"{name}: {first}"})
                    verifications.append({"id": f"checkpoint-{name}", "kind": "checkpoint", "outcome": "invalid",
                                          "detail": f"{name}: checkpoints not trusted because the log failed."})
                if is_node and entries is not None:
                    signed = [e for e in entries if e["action"] == "read" and e["decision"] in ("allow", "deny")]
                    bad = sum(1 for e in signed if e["rule"] == "NODE-BAD-SIGNATURE")
                    checked = sum(1 for e in signed if e["rule"] not in SIGNATURE_UNCHECKED)
                    if bad:
                        outcome, detail = "invalid", f"{bad} of {len(signed)} signed requests failed signature verification."
                    elif checked:
                        outcome, detail = "valid", f"{checked} of {len(signed)} signed requests verified against the enrolled key."
                    else:
                        outcome, detail = "not-checked", "No request reached the signature check on this node yet."
                    verifications.append({"id": f"signatures-{name}", "kind": "device-signature",
                                          "outcome": outcome, "detail": f"{name}: {detail}"})
            verifications.extend(self.checks)
            audit.sort(key=lambda row: row["timestamp"])
            grants = [{"actor": grant["actor"], "asset": grant["asset"],
                       **({"approvalId": grant["approval_id"]} if grant.get("approval_id") else {}),
                       **({"expiresAt": iso(grant["expires_at"])} if grant.get("expires_at") is not None else {})}
                      for _key, grant in sorted(authority["grants"].items())]
            reviews = self.gateway.review_status()
            alerts = []
            for row in self.alerts({})["rows"]:
                alert_id = f"{row['log']}-{row['seq']}"
                review = reviews.get(alert_id)
                alerts.append({"id": alert_id, "timestamp": row["time"], "rule": row["rule"], "source": row["log"],
                               "identity": row["actor"] or "(none)", "detail": row["why"] or row["rule"],
                               **({"evidence": evidence} if (evidence := self.alert_evidence(alert_id)) else {}),
                               **({"review": review["status"], "reviewers": ", ".join(review["reviewers"])}
                                  if review else {})})
            return {"schemaVersion": 1, "capturedAt": iso(time.time()), "devices": devices, "nodes": nodes,
                    "audit": audit[-MAX_AUDIT_ROWS:], "verifications": verifications[:MAX_AUDIT_ROWS],
                    "grants": grants[:MAX_AUDIT_ROWS], "alerts": alerts[:MAX_AUDIT_ROWS],
                    "clock": iso(now), "clockOffsetSeconds": round(self.offset, 3)}


# ---------------------------------------------------------------- HTTP ------

CSP = ("default-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


def make_handler(workspace: Workspace, static: Path | None, allowed_hosts: set[str]):
    class Handler(BaseHTTPRequestHandler):
        server_version = "t4-bridge"
        sys_version = ""
        timeout = REQUEST_TIMEOUT  # socket deadline for every read and write (slow clients are cut off)

        def log_message(self, *_args) -> None:  # request lines can carry identifiers: stay quiet
            return

        # -- helpers
        def send_bytes(self, status: int, data: bytes, content_type: str, extra: dict | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("Referrer-Policy", "no-referrer")
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(data)

        def send_json(self, status: int, value: object) -> None:
            self.send_bytes(status, json.dumps(value, allow_nan=False).encode("utf-8"), "application/json")

        def trusted(self) -> bool:
            if self.headers.get("Host", "").lower() not in allowed_hosts:
                return False
            origin = self.headers.get("Origin")
            return origin is None or origin.lower() in {f"http://{h}" for h in allowed_hosts}

        def take_body(self) -> BridgeError | bytes:
            """Read the request body before anything is answered.

            Answering without reading it makes the OS reset the connection on close, so a client
            sometimes sees a network error instead of our 4xx. A body over the cap is read and
            thrown away (up to a limit) for the same reason, then the connection is closed.
            """
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                length = -1
            if length < 0:
                self.close_connection = True
                return BridgeError("length_required", 411)
            try:
                if length > MAX_BODY:
                    remaining = min(length, 8 * MAX_BODY)
                    while remaining > 0:
                        chunk = self.rfile.read(min(65536, remaining))
                        if not chunk:
                            break
                        remaining -= len(chunk)
                    self.close_connection = True
                    return BridgeError("body_too_large", 413)
                return self.rfile.read(length)
            except (TimeoutError, OSError):
                self.close_connection = True
                return BridgeError("request_timeout", 408)

        def refuse_unread(self, status: int, label: str) -> None:
            """Answer a request decided from its headers. Its body is only read to be thrown away
            (an unread body can make the OS reset the connection before the answer arrives), and
            only when it is within the cap; a larger one closes the connection unread."""
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            self.close_connection = True
            if 0 < length <= MAX_BODY:
                try:
                    while length > 0:
                        chunk = self.rfile.read(min(65536, length))
                        if not chunk:
                            break
                        length -= len(chunk)
                except (TimeoutError, OSError):
                    return
            self.send_json(status, {"error": label})

        def read_json(self, data: bytes) -> dict:
            if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
                raise BridgeError("content_type_must_be_json", 415)
            try:
                value = json.loads(data.decode("utf-8"))
            except (UnicodeDecodeError, ValueError, RecursionError):
                raise BridgeError("body_is_not_json") from None
            if not isinstance(value, dict):
                raise BridgeError("body_must_be_an_object")
            return value

        def guarded(self, work) -> None:
            if not self.trusted():
                self.send_json(403, {"error": "untrusted_origin"})
                return
            try:
                self.send_json(200, work())
            except BridgeError as error:
                self.send_json(error.status, {"error": error.label})
            except Exception:  # noqa: BLE001 - never leak details
                self.send_json(500, {"error": "internal_error"})

        # -- routes
        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/api/health":
                self.guarded(lambda: {"ok": True, "started": workspace.started, "mode": workspace.mode})
            elif path == "/api/snapshot":
                self.guarded(workspace.snapshot_request)
            elif path.startswith("/api/"):
                self.send_json(404, {"error": "not_found"})
            else:
                self.serve_static(path)

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            # Admission from the headers alone: a foreign Host/Origin or an unknown route is
            # refused before any body is read or parsed.
            if not self.trusted():
                self.refuse_unread(403, "untrusted_origin")
                return
            if path not in ("/api/start", "/api/adapter", "/api/action", "/api/gateway"):
                self.refuse_unread(404, "not_found")
                return
            body = self.take_body()

            def need() -> dict:
                if isinstance(body, BridgeError):
                    raise body
                return self.read_json(body)

            routes = {
                "/api/start": lambda: (need(), workspace.start_request())[1],
                "/api/adapter": lambda: workspace.call_adapter(need()),
                "/api/action": lambda: workspace.act(need()),
                "/api/gateway": lambda: workspace.submit_signed(need()),
            }
            if path not in routes:
                self.send_json(404, {"error": "not_found"})
                return
            self.guarded(routes[path])

        def serve_static(self, path: str) -> None:
            if static is None or not self.trusted():
                self.send_json(404, {"error": "not_found"})
                return
            relative = path.lstrip("/") or "index.html"
            target = (static / relative).resolve()
            try:
                target.relative_to(static.resolve())
            except ValueError:
                self.send_json(404, {"error": "not_found"})
                return
            if not target.is_file():
                target = static / "index.html"  # single-page app: the console uses #/ routes
                if not target.is_file():
                    self.send_json(404, {"error": "not_found"})
                    return
            kind = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
            if kind.startswith("text/") or kind in ("application/javascript", "application/json"):
                kind += "; charset=utf-8"
            self.send_bytes(200, target.read_bytes(), kind)

    return Handler


class BoundedHTTPServer(ThreadingHTTPServer):
    """A threaded server that serves at most ``max_connections`` connections at once.

    A connection over the cap is answered ``503`` and closed at once, without a thread. With the
    handler's socket timeout this bounds both the threads and the time a client can hold one.
    """

    daemon_threads = True

    def __init__(self, address, handler, *, max_connections: int = MAX_CONNECTIONS) -> None:
        super().__init__(address, handler)
        self._slots = threading.BoundedSemaphore(max_connections)

    def process_request(self, request, client_address) -> None:
        if not self._slots.acquire(blocking=False):
            try:
                request.sendall(BUSY_REPLY)
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def serve(port: int, static: Path | None, base: Path | None, start: bool, pins_root: Path | None = None,
          gateway_only: bool = False, callers: list | None = None, secure: bool = False, resume: bool = False,
          production: bool = False) -> int:
    workspace = Workspace(base, pins_root=pins_root, gateway_only=gateway_only, callers=callers, secure=secure,
                          resume=resume, production=production)
    server = BoundedHTTPServer(("127.0.0.1", port), make_handler(
        workspace, static, {f"127.0.0.1:{port}", f"localhost:{port}"}))
    try:
        if start and not resume:
            print("building the synthetic workspace ...", flush=True)
            workspace.start()
        print(f"bridge ready: http://127.0.0.1:{server.server_address[1]}/  (Ctrl C stops it)", flush=True)
        if static is None:
            print("no built frontend found: use the Vite dev server, which proxies /api here", flush=True)
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        workspace.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Serve the frontend and connect it to the real backend.")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--static", default=str(ROOT / "frontend" / "dist"), help="built frontend folder")
    parser.add_argument("--workspace", help="keep the synthetic world here (default: a temporary folder)")
    parser.add_argument("--resume", action="store_true", help="reopen --workspace without resetting its state")
    parser.add_argument("--storage", choices=("json", "sqlite"), default="json",
                        help="storage for new state directories; existing databases are detected automatically")
    parser.add_argument("--no-start", action="store_true", help="wait for POST /api/start")
    parser.add_argument("--pins-dir", help="persistent folder for trusted pins (default: your local app-data "
                                           "folder, latticelock/pins); never inside the workspace")
    parser.add_argument("--secure", action="store_true",
                        help="encrypt live state, private keys and backups with OS-keystore-protected keys")
    parser.add_argument("--gateway-only", action="store_true",
                        help="close the direct adapter and authority routes; changes only via POST /api/gateway")
    parser.add_argument("--production", action="store_true",
                        help="--gateway-only, and no demo callers held by the bridge, no second adapter setup, "
                             "grants only with an approval recorded by another caller; needs an --enroll-caller admin")
    parser.add_argument("--enroll-caller", action="append", default=[], metavar="NAME:ROLE[:ACTOR]=PUBKEY_FILE",
                        help="enroll a caller with its own public key file (from tools/gateway_client.py keygen)")
    args = parser.parse_args(argv)
    if args.storage == "sqlite":
        os.environ["LATTICELOCK_STORAGE"] = "sqlite"
    callers = []
    for spec in args.enroll_caller:
        who, _, key_file = spec.partition("=")
        parts = who.split(":")
        if len(parts) not in (2, 3) or not key_file:
            parser.error(f"bad --enroll-caller {spec!r}")
        callers.append((parts[0], parts[1], parts[2] if len(parts) == 3 else None,
                        bytes.fromhex(json.loads(Path(key_file).read_text(encoding="ascii"))["public_key"])))
    static = Path(args.static)
    return serve(args.port, static if static.is_dir() else None,
                 Path(args.workspace) if args.workspace else None, not args.no_start,
                 Path(args.pins_dir) if args.pins_dir else None, args.gateway_only, callers, args.secure, args.resume,
                 args.production)


if __name__ == "__main__":
    sys.exit(main())
