import type { Binding, Incident } from "../store";
import { ago, useTicker } from "../useNow";

interface Props {
  bindings: Binding[];
  incidents: Incident[];
  recovered: Map<string, number>;
  claims: Map<string, string[]>;
  selfIPs: string[];
}

export function Bindings({
  bindings,
  incidents,
  recovered,
  claims,
  selfIPs,
}: Props) {
  const now = useTicker(1000);
  const byIP = new Map(incidents.map((i) => [i.ip, i]));
  const fakeMacs = new Set(incidents.map((i) => i.fakeMac));

  return (
    <section className="card bindings" aria-labelledby="bindings-title">
      <header className="card__head">
        <h2 id="bindings-title" className="eng">
          Address bindings
        </h2>
        <p className="card__hint">
          First MAC seen for each IP is treated as trusted
        </p>
      </header>

      {bindings.length === 0 ? (
        <p className="empty">
          Hosts appear here as soon as they send ARP traffic.
        </p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>IP address</th>
                <th>Trusted MAC</th>
                <th>Status</th>
                <th className="num">Last seen</th>
                <th className="num">Packets</th>
              </tr>
            </thead>
            <tbody>
              {bindings.map((b) => {
                const inc = byIP.get(b.ip);
                const rec = recovered.get(b.ip);
                const shared = (claims.get(b.trustedMac)?.length ?? 0) > 1;
                const suspect = fakeMacs.has(b.trustedMac);
                return (
                  <tr key={b.ip} className={inc ? "row--alarm" : undefined}>
                    <td className="mono strong">
                      {b.ip}
                      {selfIPs.includes(b.ip) && (
                        <span className="tag tag--quiet">this computer</span>
                      )}
                    </td>
                    <td className="mono">{b.trustedMac}</td>
                    <td>
                      <div className="chips">
                        {inc && (
                          <span
                            className="chip chip--alarm"
                            title={`Now answering from ${inc.fakeMac}`}
                          >
                            Impersonated
                          </span>
                        )}
                        {suspect && (
                          <span className="chip chip--alarm-outline">
                            Likely attacker
                          </span>
                        )}
                        {!inc && shared && !suspect && (
                          <span className="chip chip--amber">Shared MAC</span>
                        )}
                        {!inc && rec !== undefined && now - rec < 60_000 && (
                          <span className="chip chip--safe">Recovered</span>
                        )}
                        {!inc &&
                          !suspect &&
                          !shared &&
                          (rec === undefined || now - rec >= 60_000) && (
                            <span className="chip">Trusted</span>
                          )}
                      </div>
                      {inc && <div className="mono sub">now {inc.fakeMac}</div>}
                    </td>
                    <td className="num mono">{ago(now - b.lastSeen)}</td>
                    <td className="num mono">{b.count}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
