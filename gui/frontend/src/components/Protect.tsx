import { useState } from "react";
import { backend } from "../backend";
import type { Binding, Incident } from "../store";

interface Props {
  bindings: Binding[];
  incidents: Incident[];
  platform: string;
  iface?: string;
  selfIPs: string[];
}

type PinState =
  | { kind: "idle" }
  | { kind: "confirm" }
  | { kind: "working" }
  | { kind: "done"; message: string }
  | { kind: "error"; message: string };

function errorText(err: unknown): string {
  if (err && typeof err === "object" && "message" in err) {
    return String((err as { message: unknown }).message);
  }
  return String(err);
}

function staticCommands(
  platform: string,
  iface: string,
  ip: string,
  mac: string,
) {
  if (platform === "windows") {
    const dashed = mac.split(":").join("-");
    return {
      add: `netsh interface ipv4 add neighbors "${iface}" ${ip} ${dashed} store=active`,
      undo: `netsh interface ipv4 delete neighbors "${iface}" ${ip} store=active`,
      note: "Run in an administrator terminal. List interface names with: netsh interface show interface",
    };
  }
  return {
    add: `sudo ip neigh replace ${ip} lladdr ${mac} nud permanent dev ${iface}`,
    undo: `sudo ip neigh del ${ip} dev ${iface}`,
    note: "The entry stays until it is removed or the computer restarts.",
  };
}

function CopyLine({ label, text }: { label: string; text: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  };
  return (
    <div className="cmd">
      <span className="eng">{label}</span>
      <code className="cmd__code">{text}</code>
      <button
        className="btn btn--ghost btn--sm"
        onClick={copy}
        aria-label={`Copy: ${label}`}
      >
        {copied ? "Copied" : "Copy"}
      </button>
    </div>
  );
}

function PinControl({
  ip,
  mac,
  platform,
}: {
  ip: string;
  mac: string;
  platform: string;
}) {
  const [state, setState] = useState<PinState>({ kind: "idle" });
  const busy = state.kind === "working";

  const run = async (action: "pin" | "unpin") => {
    setState({ kind: "working" });
    try {
      if (action === "pin") {
        await backend.pin(ip, mac);
        setState({
          kind: "done",
          message: `Pinned. This computer now ignores any reply claiming another MAC for ${ip}.`,
        });
      } else {
        await backend.unpin(ip);
        setState({
          kind: "done",
          message: `Pin removed. ${ip} is resolved normally again.`,
        });
      }
    } catch (err) {
      setState({ kind: "error", message: errorText(err) });
    }
  };

  if (state.kind === "confirm") {
    return (
      <div
        className="pin pin__confirm"
        role="alertdialog"
        aria-label="Confirm the static entry"
      >
        <p>
          Pin <b className="mono">{ip}</b> to <b className="mono">{mac}</b>?
          Replies claiming any other MAC for this address will be ignored.
          {platform === "windows"
            ? " Windows will ask for administrator permission."
            : ""}
        </p>
        <div className="pin__actions">
          <button className="btn btn--start btn--sm" onClick={() => run("pin")}>
            Pin it
          </button>
          <button
            className="btn btn--ghost btn--sm"
            onClick={() => setState({ kind: "idle" })}
          >
            Cancel
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="pin">
      <div className="pin__actions">
        <button
          className="btn btn--start btn--sm"
          onClick={() => setState({ kind: "confirm" })}
          disabled={busy}
        >
          {busy ? "Applying…" : "Pin this address"}
        </button>
        <button
          className="btn btn--ghost btn--sm"
          onClick={() => run("unpin")}
          disabled={busy}
        >
          Remove pin
        </button>
      </div>
      {state.kind === "done" && (
        <p className="pin__status pin__status--ok" role="status">
          {state.message}
        </p>
      )}
      {state.kind === "error" && (
        <p className="pin__status pin__status--err" role="alert">
          {state.message}
        </p>
      )}
    </div>
  );
}

export function Protect({
  bindings,
  incidents,
  platform,
  iface,
  selfIPs,
}: Props) {
  const candidates = bindings.filter(
    (b) =>
      b.trustedMac &&
      b.trustedMac !== "00:00:00:00:00:00" &&
      !selfIPs.includes(b.ip),
  );
  const defaultIP =
    incidents.find((i) => !selfIPs.includes(i.ip))?.ip ??
    candidates[0]?.ip ??
    "";
  const [chosen, setChosen] = useState("");
  const ip =
    chosen && candidates.some((c) => c.ip === chosen) ? chosen : defaultIP;
  const target = candidates.find((c) => c.ip === ip);
  const trusted =
    incidents.find((i) => i.ip === ip)?.trustedMac || target?.trustedMac || "";
  const ifName = platform === "windows" ? "Ethernet" : (iface ?? "eth0");
  const cmds =
    target && trusted ? staticCommands(platform, ifName, ip, trusted) : null;

  return (
    <div className="protect">
      <article className="measure">
        <h3>Pin the real MAC with a static ARP entry</h3>
        <p className="measure__scope">
          Protects <b>this computer</b> · takes effect <b>immediately</b>
        </p>
        <p className="measure__why">
          A static entry makes this computer ignore every ARP reply for that
          address, forged or not. It works right away and needs no network
          change, but it only protects the machine it is set on and must be
          updated by hand if the real hardware changes. Use it for the gateway
          and critical servers.
        </p>
        {candidates.length === 0 ? (
          <p className="empty empty--inline">
            Start monitoring to pick an address from the hosts seen on the
            network.
          </p>
        ) : (
          <>
            <label className="field field--inline">
              <span className="eng">Address to pin</span>
              <select value={ip} onChange={(e) => setChosen(e.target.value)}>
                {candidates.map((c) => (
                  <option key={c.ip} value={c.ip}>
                    {c.ip} · {c.trustedMac}
                  </option>
                ))}
              </select>
            </label>
            {target && trusted && (
              <PinControl key={ip} ip={ip} mac={trusted} platform={platform} />
            )}
            {cmds && (
              <>
                <p className="measure__note">Or run it yourself:</p>
                <CopyLine label="Apply" text={cmds.add} />
                <CopyLine label="Undo" text={cmds.undo} />
                <p className="measure__note">{cmds.note}</p>
              </>
            )}
          </>
        )}
      </article>

      <article className="measure">
        <h3>Turn on Dynamic ARP Inspection on the switch</h3>
        <p className="measure__scope">
          Protects <b>every machine on the switch</b> · the lasting fix
        </p>
        <p className="measure__why">
          A managed switch checks every ARP reply against its DHCP snooping
          table and drops the ones that do not match, so a forged reply never
          reaches any victim. This protects every machine at once and is the
          lasting fix, but it requires a switch that supports it.
        </p>
        <pre className="snippet mono">{`ip dhcp snooping
ip dhcp snooping vlan 10
ip arp inspection vlan 10
interface Gi0/1
 ip dhcp snooping trust
 ip arp inspection trust`}</pre>
        <p className="measure__note">
          Cisco IOS example. Mark only the uplink to the router as trusted.
        </p>
      </article>

      <article className="measure">
        <h3>Encrypt traffic with HTTPS or a VPN</h3>
        <p className="measure__scope">
          Protects <b>the data itself</b> · even if an attack succeeds
        </p>
        <p className="measure__why">
          Encryption does not stop the interception, it makes it useless: the
          attacker relays only ciphertext. Our tests showed a login form
          readable on the attacker's machine over HTTP and unreadable over
          HTTPS. Enforce HTTPS with HSTS on internal sites and use a VPN on
          networks you do not control.
        </p>
      </article>
    </div>
  );
}
