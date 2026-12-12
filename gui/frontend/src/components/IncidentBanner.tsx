import type { Binding, Incident } from "../store";
import { ago, clock, useTicker } from "../useNow";

interface Props {
  incidents: Incident[];
  recovered: Map<string, number>;
  bindings: Binding[];
  onShowProtect: () => void;
}

const RECOVERED_SHOWN_MS = 30_000;

export function attackerOf(
  inc: Incident,
  bindings: Binding[],
): string | undefined {
  return bindings.find((b) => b.ip !== inc.ip && b.trustedMac === inc.fakeMac)
    ?.ip;
}

export function IncidentBanner({
  incidents,
  recovered,
  bindings,
  onShowProtect,
}: Props) {
  const now = useTicker(1000);

  if (incidents.length > 0) {
    const inc = incidents[0];
    const attacker = attackerOf(inc, bindings);
    return (
      <section className="banner banner--alarm" role="alert">
        <div className="banner__lead">
          <span className="banner__siren" aria-hidden="true" />
          <div>
            <p className="banner__title">Attack in progress</p>
            <p className="banner__sub">
              Started {clock(inc.since)} · {ago(now - inc.since)} ago
              {incidents.length > 1
                ? ` · ${incidents.length} addresses affected`
                : ""}
            </p>
          </div>
        </div>
        <dl className="banner__facts">
          <div>
            <dt className="eng">Impersonated</dt>
            <dd className="mono">{inc.ip}</dd>
          </div>
          <div>
            <dt className="eng">Real MAC</dt>
            <dd className="mono">{inc.trustedMac || "unknown"}</dd>
          </div>
          <div>
            <dt className="eng">Forged by</dt>
            <dd className="mono">
              {inc.fakeMac}
              {attacker && (
                <span className="banner__who">
                  also {attacker} · likely the attacker
                </span>
              )}
            </dd>
          </div>
        </dl>
        <button className="btn btn--onalarm" onClick={onShowProtect}>
          Show countermeasures
        </button>
      </section>
    );
  }

  const latest = [...recovered.entries()].sort((a, b) => b[1] - a[1])[0];
  if (latest && now - latest[1] < RECOVERED_SHOWN_MS) {
    return (
      <section className="banner banner--safe" role="status">
        <div className="banner__lead">
          <span className="banner__check" aria-hidden="true" />
          <div>
            <p className="banner__title">Back to normal</p>
            <p className="banner__sub">
              {latest[0]} is back on its real MAC. Recovered at{" "}
              {clock(latest[1])}, after 10 s without a forged reply.
            </p>
          </div>
        </div>
      </section>
    );
  }

  return null;
}
