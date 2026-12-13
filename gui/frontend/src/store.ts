import { useSyncExternalStore } from "react";
import type { ArpAlert, ArpEvent, Status } from "./backend/types";

export interface Pkt extends ArpEvent {
  id: number;
  t: number;
  forged: boolean;
}

export interface Binding {
  ip: string;
  trustedMac: string;
  lastMac: string;
  lastSeen: number;
  count: number;
}

export interface Incident {
  ip: string;
  trustedMac: string;
  fakeMac: string;
  since: number;
  lastForged: number;
}

export interface AlertItem extends ArpAlert {
  id: number;
  t: number;
  count: number;
  firstT: number;
  lastT: number;
}
export interface Snapshot {
  status: Status;
  packets: Pkt[];
  alerts: AlertItem[];
  bindings: Binding[];
  incidents: Incident[];
  recovered: Map<string, number>;
  claims: Map<string, string[]>;
  total: number;
}

const MAX_PACKETS = 800;
const UNSPECIFIED = "0.0.0.0";

export function parseTime(s: string): number {
  const t = Date.parse(s.replace(/(\.\d{3})\d+/, "$1"));
  return Number.isNaN(t) ? Date.now() : t;
}

export function compareIP(a: string, b: string): number {
  const pa = a.split(".").map(Number);
  const pb = b.split(".").map(Number);
  if (pa.length !== 4 || pb.length !== 4) return a.localeCompare(b);
  for (let i = 0; i < 4; i++) if (pa[i] !== pb[i]) return pa[i] - pb[i];
  return 0;
}

class Store {
  private listeners = new Set<() => void>();
  private nextId = 1;
  private status: Status = { state: "idle" };
  private packets: Pkt[] = [];
  private alerts: AlertItem[] = [];
  private bindings = new Map<string, Binding>();
  private incidents = new Map<string, Incident>();
  private recovered = new Map<string, number>();
  private claims = new Map<string, Set<string>>();
  private total = 0;
  private snap: Snapshot | null = null;
  private scheduled = false;

  subscribe = (fn: () => void) => {
    this.listeners.add(fn);
    return () => {
      this.listeners.delete(fn);
    };
  };

  getSnapshot = (): Snapshot => {
    if (!this.snap) {
      const claims = new Map<string, string[]>();
      this.claims.forEach((ips, mac) =>
        claims.set(mac, [...ips].sort(compareIP)),
      );
      this.snap = {
        status: this.status,
        packets: this.packets,
        alerts: this.alerts,
        bindings: [...this.bindings.values()].sort((a, b) =>
          compareIP(a.ip, b.ip),
        ),
        incidents: [...this.incidents.values()],
        recovered: new Map(this.recovered),
        claims,
        total: this.total,
      };
    }
    return this.snap;
  };

  private changed() {
    this.snap = null;
    if (this.scheduled) return;
    this.scheduled = true;
    requestAnimationFrame(() => {
      this.scheduled = false;
      this.listeners.forEach((fn) => fn());
    });
  }

  reset() {
    this.packets = [];
    this.alerts = [];
    this.bindings.clear();
    this.incidents.clear();
    this.recovered.clear();
    this.claims.clear();
    this.total = 0;
    this.changed();
  }

  setStatus(s: Status) {
    if (s.state === "starting") this.reset();
    this.status = s;
    this.changed();
  }

  addEvent(e: ArpEvent) {
    const t = parseTime(e.time);
    const mac = e.sender_mac.toLowerCase();
    const inc = this.incidents.get(e.sender_ip);
    const forged = !!inc && inc.fakeMac === mac;
    if (inc && forged) inc.lastForged = t;

    this.packets = [
      ...this.packets.slice(-(MAX_PACKETS - 1)),
      { ...e, sender_mac: mac, id: this.nextId++, t, forged },
    ];
    this.total++;

    if (e.sender_ip !== UNSPECIFIED) {
      const b = this.bindings.get(e.sender_ip);
      if (b) {
        b.lastMac = mac;
        b.lastSeen = t;
        b.count++;
      } else {
        this.bindings.set(e.sender_ip, {
          ip: e.sender_ip,
          trustedMac: mac,
          lastMac: mac,
          lastSeen: t,
          count: 1,
        });
      }
      let set = this.claims.get(mac);
      if (!set) {
        set = new Set();
        this.claims.set(mac, set);
      }
      set.add(e.sender_ip);
    }
    this.changed();
  }

  addAlert(a: ArpAlert) {
    const t = parseTime(a.time);
    const mac = a.mac.toLowerCase();
    const recent = this.alerts.find(
      (x) =>
        x.sig === a.sig &&
        x.ip === a.ip &&
        x.mac === mac &&
        t - x.lastT < 30_000,
    );
    if (recent) {
      recent.count += 1;
      recent.lastT = t;
      this.alerts = [...this.alerts];
    } else {
      this.alerts = [
        { ...a, mac, id: this.nextId++, t, count: 1, firstT: t, lastT: t },
        ...this.alerts,
      ];
    }

    if (a.sig === "S1") {
      const trusted = (a.old_mac ?? "").toLowerCase();
      this.incidents.set(a.ip, {
        ip: a.ip,
        trustedMac: trusted,
        fakeMac: mac,
        since: t,
        lastForged: t,
      });
      this.recovered.delete(a.ip);
      const b = this.bindings.get(a.ip);
      if (b && trusted) b.trustedMac = trusted;
      this.packets = this.packets.map((p) =>
        !p.forged &&
        p.sender_ip === a.ip &&
        p.sender_mac === mac &&
        p.t >= t - 1_000
          ? { ...p, forged: true }
          : p,
      );
    } else if (a.sig === "RECOVERED") {
      this.incidents.delete(a.ip);
      this.recovered.set(a.ip, t);
    }
    this.changed();
  }
}

export const store = new Store();

export function useSnapshot(): Snapshot {
  return useSyncExternalStore(store.subscribe, store.getSnapshot);
}
