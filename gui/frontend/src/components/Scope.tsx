import type { Pkt } from "../store";
import { useNow } from "../useNow";

const WINDOW_MS = 60_000;
const W = 1200;
const H = 180;
const BASE = 150;

interface Props {
  packets: Pkt[];
  running: boolean;
  iface?: string;
  hosts: number;
  alerts: number;
  total: number;
}

export function Scope({
  packets,
  running,
  iface,
  hosts,
  alerts,
  total,
}: Props) {
  const now = useNow(running);
  const from = now - WINDOW_MS;
  const x = (t: number) => ((t - from) / WINDOW_MS) * W;

  const gridLines: number[] = [];
  for (let g = Math.ceil(from / 5_000) * 5_000; g <= now; g += 5_000)
    gridLines.push(g);

  const visible = packets.filter((p) => p.t >= from - 1_000);
  const anyForged = visible.some((p) => p.forged);

  return (
    <section className="scope" aria-label="Live ARP trace">
      <header className="scope__head">
        <div className="scope__title">
          <span className="eng">ARP trace</span>
          <span className="scope__iface">{iface ?? "no interface"}</span>
        </div>
        <dl className="readouts">
          <div>
            <dt className="eng">Packets</dt>
            <dd>{total}</dd>
          </div>
          <div>
            <dt className="eng">Hosts</dt>
            <dd>{hosts}</dd>
          </div>
          <div>
            <dt className="eng">Alerts</dt>
            <dd className={alerts > 0 ? "is-alarm" : undefined}>{alerts}</dd>
          </div>
        </dl>
        <ul className="legend" aria-label="Legend">
          <li>
            <i className="lg lg--req" />
            Request
          </li>
          <li>
            <i className="lg lg--rep" />
            Reply
          </li>
          <li>
            <i className="lg lg--forged" />
            Forged reply
          </li>
        </ul>
      </header>

      <div className={`screen${anyForged ? " screen--hot" : ""}`}>
        <svg
          viewBox={`0 0 ${W} ${H}`}
          preserveAspectRatio="none"
          role="img"
          aria-label={`${visible.length} ARP packets in the last 60 seconds`}
        >
          <defs>
            <filter
              id="glow"
              filterUnits="userSpaceOnUse"
              x={-20}
              y={-20}
              width={W + 40}
              height={H + 40}
            >
              <feGaussianBlur stdDeviation="3" result="b" />
              <feMerge>
                <feMergeNode in="b" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          </defs>
          {[0.25, 0.5, 0.75].map((f) => (
            <line
              key={f}
              x1={0}
              x2={W}
              y1={BASE * f}
              y2={BASE * f}
              className="gl gl--h"
            />
          ))}
          {gridLines.map((g) => (
            <line
              key={g}
              x1={x(g)}
              x2={x(g)}
              y1={0}
              y2={H}
              className={g % 30_000 === 0 ? "gl gl--major" : "gl"}
            />
          ))}
          <line x1={0} x2={W} y1={BASE} y2={BASE} className="baseline" />
          {visible.map((p) => {
            const age = (now - p.t) / WINDOW_MS;
            const h = p.forged ? 128 : p.op === "REPLY" ? 72 : 36;
            const opacity = Math.max(0.18, 1 - age * 0.85);
            return (
              <line
                key={p.id}
                x1={x(p.t)}
                x2={x(p.t)}
                y1={BASE}
                y2={BASE - h}
                className={
                  p.forged
                    ? "tick tick--forged"
                    : p.op === "REPLY"
                      ? "tick tick--rep"
                      : "tick"
                }
                style={{ opacity }}
                filter={p.forged || age < 0.04 ? "url(#glow)" : undefined}
              />
            );
          })}
        </svg>
        <div className="screen__axis" aria-hidden="true">
          <span>−60 s</span>
          <span>−30 s</span>
          <span>now</span>
        </div>
        {running && <span className="screen__cursor" aria-hidden="true" />}
        {!running && packets.length === 0 && (
          <p className="screen__empty">
            No signal. Pick an interface and start monitoring.
          </p>
        )}
      </div>
    </section>
  );
}
