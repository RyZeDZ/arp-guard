import type { Pkt } from "../store";
import { clock } from "../useNow";

const SHOWN = 200;

export function PacketLog({ packets }: { packets: Pkt[] }) {
  if (packets.length === 0) {
    return (
      <p className="empty">
        Every ARP packet the interface receives is listed here, newest first.
      </p>
    );
  }
  const rows = packets.slice(-SHOWN).reverse();
  return (
    <ol className="packets mono">
      {rows.map((p) => (
        <li key={p.id} className={p.forged ? "pkt pkt--forged" : "pkt"}>
          <time>{clock(p.t, true)}</time>
          <span className={`pkt__op pkt__op--${p.op.toLowerCase()}`}>
            {p.op === "REQUEST" ? "REQ" : p.op === "REPLY" ? "REP" : p.op}
          </span>
          {p.op === "REQUEST" ? (
            <span className="pkt__text">
              who-has <b>{p.target_ip}</b> tell {p.sender_ip}
            </span>
          ) : (
            <span className="pkt__text">
              <b>{p.sender_ip}</b> is-at {p.sender_mac}{" "}
              <span className="pkt__to">→ {p.target_ip}</span>
            </span>
          )}
        </li>
      ))}
    </ol>
  );
}
