import { Events } from "@wailsio/runtime";
import { ArpService } from "../../bindings/github.com/RyZeDZ/arp-guard/gui";
import type { ArpAlert, ArpEvent, Backend, Iface, Status } from "./types";

function payload<T>(ev: { data?: unknown }): T {
  const d = ev.data;
  return (Array.isArray(d) && d.length === 1 ? d[0] : d) as T;
}

function listen<T>(name: string, cb: (value: T) => void): () => void {
  return Events.On(name, (ev: { data?: unknown }) => cb(payload<T>(ev)));
}

export const wailsBackend: Backend = {
  interfaces: async () =>
    ((await ArpService.Interfaces()) ?? []) as unknown as Iface[],
  platform: () => ArpService.Platform(),
  start: (iface) => ArpService.Start(iface),
  stop: () => ArpService.Stop(),
  onEvent: (cb) => listen<ArpEvent>("arp:event", cb),
  onAlert: (cb) => listen<ArpAlert>("arp:alert", cb),
  onStatus: (cb) => listen<Status>("arp:status", cb),
  pin: (ip, mac) => ArpService.Pin(ip, mac),
  unpin: (ip) => ArpService.Unpin(ip),
};
