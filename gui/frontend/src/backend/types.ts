export interface ArpEvent {
  time: string;
  op: string;
  sender_ip: string;
  sender_mac: string;
  target_ip: string;
  target_mac: string;
}

export interface ArpAlert {
  time: string;
  sig: string;
  ip: string;
  mac: string;
  old_mac?: string;
  other_ips?: string[];
  message: string;
}

export interface Iface {
  name: string;
  description: string;
  addresses: string[];
}

export type RunState = "idle" | "starting" | "running" | "error";

export interface Status {
  state: RunState;
  iface?: string;
  message?: string;
  logPath?: string;
}

export interface Backend {
  interfaces(): Promise<Iface[]>;
  platform(): Promise<string>;
  start(iface: string): Promise<void>;
  stop(): Promise<void>;
  pin(ip: string, mac: string): Promise<void>;
  unpin(ip: string): Promise<void>;
  onEvent(cb: (e: ArpEvent) => void): () => void;
  onAlert(cb: (a: ArpAlert) => void): () => void;
  onStatus(cb: (s: Status) => void): () => void;
}
