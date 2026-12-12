import type { Iface, Status } from "../backend/types";
import type { Theme } from "../theme";

interface Props {
  ifaces: Iface[];
  ifacesLoaded: boolean;
  selected: string;
  onSelect: (name: string) => void;
  status: Status;
  underAttack: boolean;
  onStart: () => void;
  onStop: () => void;
  theme: Theme;
  onToggleTheme: () => void;
}

export function TopBar(props: Props) {
  const {
    ifaces,
    ifacesLoaded,
    selected,
    onSelect,
    status,
    underAttack,
    onStart,
    onStop,
    theme,
    onToggleTheme,
  } = props;
  const busy = status.state === "starting";
  const running = status.state === "running";

  let pill = { cls: "pill", text: "Idle" };
  if (busy) pill = { cls: "pill", text: "Starting…" };
  if (running)
    pill = { cls: "pill pill--live", text: `Monitoring ${status.iface ?? ""}` };
  if (running && underAttack)
    pill = { cls: "pill pill--alarm", text: "Attack detected" };
  if (status.state === "error")
    pill = { cls: "pill pill--alarm", text: "Stopped" };

  return (
    <header className="topbar">
      <div className="brand">
        <svg className="brand__mark" viewBox="0 0 32 32" aria-hidden="true">
          <path
            className="brand__shield"
            d="M16 2 4 7v8c0 7.2 5 12.9 12 15 7-2.1 12-7.8 12-15V7L16 2Z"
          />
          <path className="brand__pulse" d="M8 17h4l2-5 3 9 2-6 1.5 2H24" />
        </svg>
        <span className="brand__name">ARP-Guard</span>
      </div>

      <div className="controls">
        <label className="field">
          <span className="eng">Interface</span>
          <select
            value={selected}
            onChange={(e) => onSelect(e.target.value)}
            disabled={running || busy || ifaces.length === 0}
          >
            {!ifacesLoaded && <option value="">Looking for interfaces…</option>}
            {ifacesLoaded && ifaces.length === 0 && (
              <option value="">No capture interface found</option>
            )}
            {ifaces.map((i) => (
              <option key={i.name} value={i.name}>
                {i.name}
                {i.addresses[0] ? `  ·  ${i.addresses[0]}` : ""}
              </option>
            ))}
          </select>
        </label>

        {running || busy ? (
          <button className="btn btn--stop" onClick={onStop} disabled={busy}>
            <span className="btn__icon btn__icon--stop" aria-hidden="true" />
            Stop monitoring
          </button>
        ) : (
          <button
            className="btn btn--start"
            onClick={onStart}
            disabled={!selected}
          >
            <span className="btn__icon btn__icon--start" aria-hidden="true" />
            Start monitoring
          </button>
        )}

        <span className={pill.cls} role="status">
          <span className="pill__dot" aria-hidden="true" />
          {pill.text}
        </span>

        <button
          className="btn btn--icon"
          onClick={onToggleTheme}
          aria-label={
            theme === "dark" ? "Switch to light theme" : "Switch to dark theme"
          }
          title={theme === "dark" ? "Light theme" : "Dark theme"}
        >
          {theme === "dark" ? (
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <circle cx="12" cy="12" r="4" />
              <path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" />
            </svg>
          ) : (
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <path d="M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5Z" />
            </svg>
          )}
        </button>
      </div>
    </header>
  );
}
