import { useEffect, useState } from "react";
import { backend } from "./backend";
import type { Iface } from "./backend/types";
import { store, useSnapshot } from "./store";
import { useTheme } from "./theme";
import { TopBar } from "./components/TopBar";
import { Scope } from "./components/Scope";
import { IncidentBanner } from "./components/IncidentBanner";
import { Bindings } from "./components/Bindings";
import { AlertFeed } from "./components/AlertFeed";
import { PacketLog } from "./components/PacketLog";
import { Protect } from "./components/Protect";

type Tab = "alerts" | "packets" | "protect";

function message(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

export default function App() {
  const snap = useSnapshot();
  const [theme, toggleTheme] = useTheme();
  const [ifaces, setIfaces] = useState<Iface[]>([]);
  const [ifacesLoaded, setIfacesLoaded] = useState(false);
  const [selected, setSelected] = useState("");
  const [platform, setPlatform] = useState("linux");
  const [tab, setTab] = useState<Tab>("alerts");
  const [actionError, setActionError] = useState("");

  useEffect(() => {
    const offs = [
      backend.onEvent((e) => store.addEvent(e)),
      backend.onAlert((a) => store.addAlert(a)),
      backend.onStatus((s) => store.setStatus(s)),
    ];
    backend
      .interfaces()
      .then((list) => {
        setIfaces(list);
        const preferred =
          list.find((i) => i.name.startsWith("vboxnet")) ?? list[0];
        if (preferred) setSelected(preferred.name);
      })
      .catch((err: unknown) =>
        setActionError(`Could not list network interfaces: ${message(err)}`),
      )
      .finally(() => setIfacesLoaded(true));
    backend
      .platform()
      .then(setPlatform)
      .catch(() => {});
    return () => offs.forEach((off) => off());
  }, []);

  const start = async () => {
    setActionError("");
    try {
      await backend.start(selected);
    } catch (err) {
      setActionError(message(err));
    }
  };

  const stop = async () => {
    try {
      await backend.stop();
    } catch (err) {
      setActionError(message(err));
    }
  };

  const running = snap.status.state === "running";
  const underAttack = snap.incidents.length > 0;
  const activeIface = snap.status.iface ?? selected;
  const selfIPs = ifaces.find((i) => i.name === activeIface)?.addresses ?? [];
  const error =
    actionError ||
    (snap.status.state === "error"
      ? (snap.status.message ?? "Monitoring stopped unexpectedly.")
      : "");

  return (
    <div className={`app${underAttack ? " app--alarm" : ""}`}>
      <TopBar
        ifaces={ifaces}
        ifacesLoaded={ifacesLoaded}
        selected={selected}
        onSelect={setSelected}
        status={snap.status}
        underAttack={underAttack}
        onStart={start}
        onStop={stop}
        theme={theme}
        onToggleTheme={toggleTheme}
      />

      {error && (
        <div className="errorbar" role="alert">
          <span className="eng">Can't monitor</span>
          <span className="errorbar__msg">{error}</span>
        </div>
      )}

      <Scope
        packets={snap.packets}
        running={running}
        iface={activeIface || undefined}
        hosts={snap.bindings.length}
        alerts={snap.alerts.filter((a) => a.sig !== "RECOVERED").length}
        total={snap.total}
      />

      <IncidentBanner
        incidents={snap.incidents}
        recovered={snap.recovered}
        bindings={snap.bindings}
        onShowProtect={() => setTab("protect")}
      />

      <main className="grid">
        <Bindings
          bindings={snap.bindings}
          incidents={snap.incidents}
          recovered={snap.recovered}
          claims={snap.claims}
          selfIPs={selfIPs}
        />

        <section className="card side" aria-label="Details">
          <nav className="tabs" role="tablist">
            <button
              role="tab"
              aria-selected={tab === "alerts"}
              className="tab"
              onClick={() => setTab("alerts")}
            >
              Alerts
              {snap.alerts.length > 0 && (
                <span className="tab__count">{snap.alerts.length}</span>
              )}
            </button>
            <button
              role="tab"
              aria-selected={tab === "packets"}
              className="tab"
              onClick={() => setTab("packets")}
            >
              Packets
            </button>
            <button
              role="tab"
              aria-selected={tab === "protect"}
              className="tab"
              onClick={() => setTab("protect")}
            >
              Countermeasures
              {underAttack && (
                <span className="tab__dot" aria-label="recommended now" />
              )}
            </button>
          </nav>
          <div className="side__body" role="tabpanel">
            {tab === "alerts" && <AlertFeed alerts={snap.alerts} />}
            {tab === "packets" && <PacketLog packets={snap.packets} />}
            {tab === "protect" && (
              <Protect
                bindings={snap.bindings}
                incidents={snap.incidents}
                platform={platform}
                iface={activeIface}
                selfIPs={selfIPs}
              />
            )}
          </div>
        </section>
      </main>

      <footer className="footer">
        <span>
          {snap.status.logPath
            ? `Alerts are saved to ${snap.status.logPath}`
            : "Alerts are saved to a log file while monitoring runs"}
        </span>
        <span>ARP-Guard 1.0</span>
      </footer>
    </div>
  );
}
