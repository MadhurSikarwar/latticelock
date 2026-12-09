import { useState } from "react";
import { bridge, BridgeError, type ActionResult } from "../lib/api.ts";
import type { Snapshot } from "../snapshot.ts";
import "./live.css";

const ASSETS = ["plan", "budget", "notes"];
const ACTORS = ["maya", "noor", "eve"];
const LOGS = ["adapter", "authority", "gateway", "node-a", "node-b", "node-c"];
const CALLERS = ["maya-app", "noor-app", "ops-console"];

type Row = Record<string, string | number>;
/** One finished action, newest first in the panel's history. */
interface Done {
  id: number;
  text: string;
  ok: boolean;
  at: string;
}
const HISTORY = 5;
/** How long a new grant lasts ("" = no end); nodes refuse it afterwards on their own. */
const GRANT_ENDS = [
  { value: "", label: "No end" },
  { value: "60", label: "1 minute" },
  { value: "600", label: "10 minutes" },
  { value: "3600", label: "1 hour" },
];

interface Props {
  snapshot: Snapshot;
  /** Re-read the snapshot from the bridge after something changed. */
  refresh: () => Promise<void>;
  reset: () => Promise<void>;
}

/** Keep only flat rows of text and numbers; anything else from the bridge is ignored. */
function rowsOf(raw: Record<string, unknown>): Row[] {
  if (!Array.isArray(raw.rows)) return [];
  return raw.rows
    .filter(
      (row): row is Record<string, unknown> => !!row && typeof row === "object",
    )
    .map(
      (row) =>
        Object.fromEntries(
          Object.entries(row).filter(
            ([, v]) => typeof v === "string" || typeof v === "number",
          ),
        ) as Row,
    );
}

function Results({ rows }: { rows: Row[] }) {
  if (rows.length === 0) return null;
  const columns = [...new Set(rows.flatMap((row) => Object.keys(row)))];
  return (
    <div className="table-wrap live-table">
      <table>
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c} scope="col">
                {c.replaceAll("_", " ")}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={i}>
              {columns.map((c) => (
                <td key={c}>{row[c] ?? ""}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Pick({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: string;
  options: { value: string; label?: string }[];
  onChange: (value: string) => void;
}) {
  return (
    <label>
      {label}
      <select value={value} onChange={(e) => onChange(e.target.value)}>
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label ?? o.value}
          </option>
        ))}
      </select>
    </label>
  );
}

/** Controls that drive the real adapter, node layer and operator tools through the bridge. */
export default function LivePanel({ snapshot, refresh, reset }: Props) {
  const devices = snapshot.devices;
  const nodes = snapshot.nodes;
  const [device, setDevice] = useState("");
  const [node, setNode] = useState("");
  const [asset, setAsset] = useState("plan");
  const [forged, setForged] = useState(false);
  const [actor, setActor] = useState("maya");
  const [seconds, setSeconds] = useState(70);
  const [requestId, setRequestId] = useState("");
  const [disable, setDisable] = useState(false);
  const [newDevice, setNewDevice] = useState("maya-laptop");
  const [log, setLog] = useState("node-a");
  const [recipient, setRecipient] = useState("maya");
  const [caller, setCaller] = useState("maya-app");
  const [gwOp, setGwOp] = useState("read");
  const [alertId, setAlertId] = useState("");
  const [verdict, setVerdict] = useState("reject");
  const [message, setMessage] = useState("meet at noon");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState("");
  const [rows, setRows] = useState<Row[]>([]);
  const [failed, setFailed] = useState(false);
  const [history, setHistory] = useState<Done[]>([]);
  const [grantEnds, setGrantEnds] = useState("");
  const chosenDevice = device || devices[0]?.id || "";
  const to =
    recipient !== actor ? recipient : (ACTORS.find((a) => a !== actor) ?? "");
  const chosenNode = node || nodes[0]?.id || "";
  const deviceOptions = devices.map((d) => ({
    value: d.id,
    label: `${d.id} (${d.owner}, ${d.state})`,
  }));
  const plain = (values: string[]) => values.map((value) => ({ value }));

  const remember = (text: string, ok: boolean) =>
    setHistory((earlier) =>
      [
        {
          id: (earlier[0]?.id ?? 0) + 1,
          text,
          ok,
          at: new Date().toLocaleTimeString([], {
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit",
          }),
        },
        ...earlier,
      ].slice(0, HISTORY),
    );
  async function run(label: string, work: () => Promise<ActionResult>) {
    setBusy(true);
    setFailed(false);
    try {
      const reply = await work();
      setResult(`${label}: ${reply.summary}`);
      setRows(rowsOf(reply.raw));
      remember(`${label}: ${reply.summary}`, true);
    } catch (error) {
      const text = `${label}: ${error instanceof BridgeError ? error.message : "failed"}`;
      setFailed(true);
      setRows([]);
      setResult(text);
      remember(text, false);
    }
    try {
      await refresh();
    } catch {
      /* the connection banner reports a lost bridge */
    }
    setBusy(false);
  }
  const action = (label: string, body: Record<string, unknown>) =>
    void run(label, () => bridge.action(body));
  const adapter = (
    label: string,
    body: Record<string, unknown>,
    done?: string,
  ) => void run(label, () => bridge.adapter(body, done));
  const reviewed = alertId || snapshot.alerts[0]?.id || "";
  const button = (label: string, onClick: () => void) => (
    <button className="button button-small" onClick={onClick}>
      {label}
    </button>
  );

  return (
    <section className="panel live" aria-labelledby="live-title">
      <div className="panel-head">
        <h2 id="live-title">Backend controls</h2>
        <span>Runs the real adapter, node layer and operator tools</span>
      </div>
      <div className="live-grid">
        <fieldset disabled={busy}>
          <legend>The judged adapter (one process per call)</legend>
          <Pick
            label="Actor"
            value={actor}
            options={plain(ACTORS)}
            onChange={setActor}
          />
          <Pick
            label="File"
            value={asset}
            options={plain(ASSETS)}
            onChange={setAsset}
          />
          <div className="live-row">
            {button("Read", () => {
              const id = `ui-${Date.now().toString(36)}`;
              setRequestId(id);
              adapter("Adapter read", {
                op: "read",
                actor,
                asset,
                request_id: id,
              });
            })}
            {button("Protected read and check proof", () =>
              action("Protected read", {
                name: "protected_check",
                actor,
                asset,
              }),
            )}
            {button("Revoke actor", () =>
              adapter(
                "Adapter revoke",
                { op: "revoke", actor },
                `${actor} is revoked in the adapter`,
              ),
            )}
          </div>
          <label>
            Request ID
            <input
              value={requestId}
              onChange={(e) => setRequestId(e.target.value)}
              placeholder="Read something first"
              maxLength={200}
            />
          </label>
          <div className="live-row">
            <button
              className="button button-small"
              disabled={!requestId}
              onClick={() =>
                adapter("Audit", { op: "audit", request_id: requestId })
              }
            >
              Audit: why was it decided?
            </button>
            <button
              className="button button-small"
              disabled={!requestId}
              onClick={() =>
                action("Explain", { name: "explain", request_id: requestId })
              }
            >
              Explain from every log
            </button>
          </div>
          <label className="check">
            <input
              type="checkbox"
              checked={disable}
              onChange={(e) => setDisable(e.target.checked)}
            />
            Disable {actor} in the new setup
          </label>
          {button("Run setup again", () =>
            action("Setup", {
              name: "setup",
              disabled: disable ? [actor] : [],
            }),
          )}
          <p className="live-note">
            The adapter does not authenticate the actor you pick. It decides
            from the name it is given.
          </p>
        </fieldset>

        <fieldset disabled={busy}>
          <legend>Send a signed request to a node</legend>
          <Pick
            label="Device"
            value={chosenDevice}
            options={deviceOptions}
            onChange={setDevice}
          />
          <Pick
            label="Node"
            value={chosenNode}
            options={plain(nodes.map((n) => n.id))}
            onChange={setNode}
          />
          <Pick
            label="File"
            value={asset}
            options={plain(ASSETS)}
            onChange={setAsset}
          />
          <label className="check">
            <input
              type="checkbox"
              checked={forged}
              onChange={(e) => setForged(e.target.checked)}
            />
            Change the request after signing
          </label>
          {button("Send request", () =>
            action("Request", {
              name: "request",
              device_id: chosenDevice,
              node_id: chosenNode,
              asset,
              tamper: forged,
            }),
          )}
        </fieldset>

        <fieldset disabled={busy}>
          <legend>Authority: devices and revocation lists</legend>
          <Pick
            label="Device"
            value={chosenDevice}
            options={deviceOptions}
            onChange={setDevice}
          />
          <div className="live-row">
            {button("Revoke device", () =>
              action("Revoke device", {
                name: "revoke_device",
                device_id: chosenDevice,
              }),
            )}
            {button("Revoke current key version", () =>
              action("Revoke key", {
                name: "revoke_key",
                device_id: chosenDevice,
              }),
            )}
            {button("Rotate key", () =>
              action("Rotate key", { name: "rotate", device_id: chosenDevice }),
            )}
          </div>
          <div className="live-row">
            <label>
              New device ID
              <input
                value={newDevice}
                onChange={(e) => setNewDevice(e.target.value)}
                maxLength={32}
              />
            </label>
            {button(`Enrol for ${actor}`, () =>
              action("Enrol", {
                name: "enroll",
                device_id: newDevice,
                owner: actor,
              }),
            )}
          </div>
          <div className="live-row">
            {button("Deliver new list", () =>
              action("Deliver", { name: "deliver" }),
            )}
          </div>
          <div className="live-row" role="group" aria-label="Node connectivity">
            {nodes.map((n) => (
              <button
                key={n.id}
                className="button button-small node-toggle"
                aria-pressed={n.state === "offline"}
                title={
                  n.state === "offline"
                    ? `${n.id} gets no new lists. Press to reconnect it.`
                    : `Cut ${n.id} off so it stops receiving lists.`
                }
                onClick={() =>
                  action(n.id, {
                    name: "set_offline",
                    node_id: n.id,
                    offline: n.state !== "offline",
                  })
                }
              >
                <span
                  className={`dot dot-${n.state === "offline" ? "off" : "on"}`}
                  aria-hidden="true"
                />
                {n.state === "offline"
                  ? `Bring ${n.id} online`
                  : `Take ${n.id} offline`}
              </button>
            ))}
          </div>
          <div className="live-row">
            <Pick
              label="Move the clock forward"
              value={String(seconds)}
              options={[
                { value: "30", label: "30 seconds" },
                { value: "70", label: "70 seconds (past the 60 s bound)" },
                { value: "300", label: "5 minutes" },
              ]}
              onChange={(v) => setSeconds(Number(v))}
            />
            {button("Advance", () =>
              action("Clock", { name: "advance", seconds }),
            )}
          </div>
          {snapshot.clock && (
            <p className="live-note">Simulated clock: {snapshot.clock}</p>
          )}
        </fieldset>

        <fieldset disabled={busy}>
          <legend>Authority: who may read what</legend>
          <Pick
            label="Actor"
            value={actor}
            options={plain(ACTORS)}
            onChange={setActor}
          />
          <Pick
            label="File"
            value={asset}
            options={plain(ASSETS)}
            onChange={setAsset}
          />
          <Pick
            label="Grant lasts"
            value={grantEnds}
            options={GRANT_ENDS}
            onChange={setGrantEnds}
          />
          <div className="live-row">
            {button("Grant with approval", () =>
              action("Grant", {
                name: "grant",
                actor,
                asset,
                approved: true,
                ...(grantEnds ? { expires_in: Number(grantEnds) } : {}),
              }),
            )}
            {button("Grant without approval", () =>
              action("Grant", {
                name: "grant",
                actor,
                asset,
                approved: false,
                ...(grantEnds ? { expires_in: Number(grantEnds) } : {}),
              }),
            )}
            {button("Remove grant", () =>
              action("Remove grant", { name: "ungrant", actor, asset }),
            )}
          </div>
          {button(`Revoke ${actor} on every device`, () =>
            action("Revoke actor", { name: "revoke_actor", actor }),
          )}
          <div className="live-row">
            {button("Back up authority", () =>
              action("Backup", { name: "backup" }),
            )}
            {button("Restore authority", () =>
              action("Restore", { name: "restore" }),
            )}
          </div>
          <p className="live-note">
            Grants and revocations reach nodes with the next delivered list. A
            grant with an end is refused by every node once it ends, even before
            a new list arrives; an approved grant ends with its approval (1
            hour) at the latest. A restore re-applies revocations made after the
            backup.
          </p>
        </fieldset>

        <fieldset disabled={busy}>
          <legend>Operator: evidence and checks</legend>
          <div className="live-row">
            {button("Pin every log", () => action("Pin", { name: "pin" }))}
            {button("Verify logs", () => action("Verify", { name: "verify" }))}
          </div>
          <div className="live-row">
            {button("Run the detector", () =>
              action("Detector", { name: "detect" }),
            )}
            {button("Show alerts", () => action("Alerts", { name: "alerts" }))}
            {button("Health check", () => action("Health", { name: "health" }))}
          </div>
          <div className="live-row">
            <Pick
              label="Log"
              value={log}
              options={plain(LOGS)}
              onChange={setLog}
            />
            <button
              className="button button-small button-deny"
              onClick={() => action("Tamper", { name: "tamper", log })}
            >
              Edit one entry on disk
            </button>
            {button("Archive this log", () =>
              action("Archive", { name: "archive", log }),
            )}
          </div>
          <p className="live-note">
            Editing a log imitates an attacker with disk access. It changes only
            this synthetic workspace; Start over makes a fresh one.
          </p>
        </fieldset>
        <fieldset disabled={busy}>
          <legend>Authenticated gateway (signed callers)</legend>
          <Pick
            label="Caller"
            value={caller}
            options={plain(CALLERS)}
            onChange={setCaller}
          />
          <Pick
            label="Operation"
            value={gwOp}
            options={plain(["read", "revoke", "audit"])}
            onChange={setGwOp}
          />
          <Pick
            label="As actor"
            value={actor}
            options={plain(ACTORS)}
            onChange={setActor}
          />
          <div className="live-row">
            {button("Send signed", () =>
              action("Gateway", {
                name: "gateway",
                caller,
                op: gwOp,
                actor,
                asset,
                request_id: requestId,
              }),
            )}
            {button("Sign with the wrong key", () =>
              action("Gateway", {
                name: "gateway",
                caller,
                op: gwOp,
                actor,
                asset,
                wrong_key: true,
              }),
            )}
            {button("Replay last request", () =>
              action("Gateway", { name: "gateway", replay: true }),
            )}
          </div>
          <label>
            Alert ID to review
            <input
              value={reviewed}
              onChange={(e) => setAlertId(e.target.value)}
              placeholder="No alerts yet: run the detector"
              maxLength={200}
            />
          </label>
          <div className="live-row">
            <Pick
              label="Verdict"
              value={verdict}
              options={plain(["approve", "reject"])}
              onChange={setVerdict}
            />
            <button
              className="button button-small"
              disabled={!reviewed}
              onClick={() =>
                action("Review", {
                  name: "review",
                  alert_id: reviewed,
                  verdict,
                  reason: "reviewed in the console",
                })
              }
            >
              Sign decision as reviewer-ana
            </button>
          </div>
          <p className="live-note">
            Each caller signs with its own ML-DSA-65 key. A user may act only as
            its own actor. The judged adapter behind it is unchanged.
          </p>
        </fieldset>

        <fieldset disabled={busy}>
          <legend>Messages (optional demo layer)</legend>
          <Pick
            label="From"
            value={actor}
            options={plain(ACTORS)}
            onChange={setActor}
          />
          <Pick
            label="To"
            value={to}
            options={plain(ACTORS.filter((a) => a !== actor))}
            onChange={setRecipient}
          />
          <label>
            Message (synthetic text only)
            <input
              value={message}
              onChange={(e) => setMessage(e.target.value)}
              maxLength={200}
            />
          </label>
          {button("Send, then replay it", () =>
            action("Message", {
              name: "message",
              sender: actor,
              recipient: to,
              text: message,
            }),
          )}
          {button("Run session demo: loss, reordering, restart", () =>
            action("Session", { name: "session" }),
          )}
          {button("Send through persistent session", () =>
            action("Persistent session", {
              name: "session_message",
              sender: actor,
              recipient: to,
              text: message,
            }),
          )}
          <p className="live-note">
            ML-KEM-768 and ChaCha20-Poly1305 encrypt messages; ML-DSA-65 signs
            them. Persistent sessions delete delivered prekey secrets and resume
            pending delivery after restart. These application features are
            separate from the judged adapter.
          </p>
        </fieldset>
      </div>
      <div className="live-foot">
        <p role="status" className={failed ? "live-result bad" : "live-result"}>
          {busy ? "Working…" : result || "No action taken yet."}
        </p>
        <button
          className="button button-small button-light"
          disabled={busy}
          onClick={() => {
            setBusy(true);
            setRows([]);
            void reset()
              .then(() => setResult("Started a new synthetic world."))
              .catch(() => {
                setFailed(true);
                setResult("Could not start over.");
              })
              .finally(() => setBusy(false));
          }}
        >
          Start over
        </button>
      </div>
      {history.length > 1 && (
        <ol className="live-history" aria-label="Recent actions, newest first">
          {history.slice(1).map((item) => (
            <li key={item.id} className={item.ok ? "" : "bad"}>
              <time>{item.at}</time>
              <span>{item.text}</span>
            </li>
          ))}
        </ol>
      )}
      <Results rows={rows} />
    </section>
  );
}
