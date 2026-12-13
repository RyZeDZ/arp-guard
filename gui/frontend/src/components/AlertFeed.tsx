import type { AlertItem } from "../store";
import { clock } from "../useNow";

const KIND: Record<string, { label: string; cls: string }> = {
  S1: { label: "MAC changed", cls: "alert--alarm" },
  S2: { label: "One MAC, several IPs", cls: "alert--amber" },
  S3: { label: "Unsolicited reply", cls: "alert--amber" },
  S4: { label: "Reply flood", cls: "alert--amber" },
  RECOVERED: { label: "Back to normal", cls: "alert--safe" },
};

function describe(a: AlertItem) {
  switch (a.sig) {
    case "S1":
      return (
        <>
          <b className="mono">{a.ip}</b> now answers from{" "}
          <b className="mono">{a.mac}</b>
          <span className="alert__was mono">trusted MAC was {a.old_mac}</span>
        </>
      );
    case "S2":
      return (
        <>
          <b className="mono">{a.mac}</b> claims <b className="mono">{a.ip}</b>
          <span className="alert__was mono">
            already claimed {(a.other_ips ?? []).join(", ")}
          </span>
        </>
      );
    case "S3":
      return (
        <>
          <b className="mono">{a.ip}</b> sent a reply nobody asked for
          <span className="alert__was mono">claims to be at {a.mac}</span>
        </>
      );
    case "S4":
      return (
        <>
          <b className="mono">{a.mac}</b> is flooding ARP replies
          <span className="alert__was mono">many replies in a few seconds</span>
        </>
      );
    case "RECOVERED":
      return (
        <>
          <b className="mono">{a.ip}</b> stopped receiving forged replies
          <span className="alert__was mono">
            quiet for 10 s, real MAC back in use
          </span>
        </>
      );
    default:
      return <span className="mono">{a.message}</span>;
  }
}

export function AlertFeed({ alerts }: { alerts: AlertItem[] }) {
  if (alerts.length === 0) {
    return (
      <p className="empty">
        No alerts. One appears the moment a known IP address answers from a new
        MAC, or one MAC answers for several IP addresses.
      </p>
    );
  }
  return (
    <ol className="alerts">
      {alerts.map((a) => {
        const k = KIND[a.sig] ?? { label: a.sig, cls: "" };
        return (
          <li key={a.id} className={`alert ${k.cls}`}>
            <div className="alert__meta">
              <span className="alert__sig">
                {a.sig === "RECOVERED" ? "OK" : a.sig}
              </span>
              <span className="alert__kind">{k.label}</span>
              {a.count > 1 && <span className="alert__count">×{a.count}</span>}
              <time className="mono">{clock(a.lastT, true)}</time>
            </div>
            <p className="alert__body">{describe(a)}</p>
          </li>
        );
      })}
    </ol>
  );
}
