<div align="center">

# 🛡️ ARP-Guard

**Real-time ARP spoofing detector for Linux and Windows, with a live desktop dashboard.**

![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows%2010%2F11-5b6873)
![GUI](https://img.shields.io/badge/UI-Wails%20%2B%20React-d2263b)

</div>

ARP-Guard watches the ARP traffic on your machine and raises a clear alert the moment someone tries to poison your network — the classic man-in-the-middle attack behind traffic interception on a LAN. It names the impersonated address, the forged MAC and the likely attacker, logs every alert, and tells you when the attack is over.

![ARP-Guard detecting an attack](docs/screenshots/gui-02-attack.png)

---

## How it detects an attack

|        | Signature                          | What it catches                         |
| ------ | ---------------------------------- | --------------------------------------- |
| **S1** | A known IP answers from a new MAC  | The attacker claiming to be the gateway |
| **S2** | One MAC answers for several IPs    | The attacker impersonating a victim     |
| **S3** | A reply nobody requested           | `arpspoof` spraying forged replies      |
| **S4** | A burst of replies from one source | An aggressive flooder                   |

It alerts **once per attack** (not once per packet), reports **“back to normal”** when the attack stops, and stays **silent on normal traffic** — no false alarms.

## Features

- **Live dashboard** — an oscilloscope-style ARP trace, a per-host binding table, and a streaming alert feed, in light or dark theme.
- **Names the attacker** — cross-references the forged MAC against known hosts.
- **One-click protection** — pin an address to its real MAC as a static ARP entry from the app, after confirmation (Windows asks for administrator permission).
- **Offline analysis** — replay a saved `.pcap` through the same detector: `arpguardd -pcap capture.pcap`.
- **Countermeasures built in** — copy-ready commands for your OS, plus Dynamic ARP Inspection and HTTPS/VPN guidance.
- **Evidence log** — every alert appended to `alerts.jsonl` (one JSON object per line).
- **Cross-platform** — one codebase, Linux and Windows 10/11.

## Download

Grab the latest build from the [**Releases**](../../releases) page:

- **Windows 10/11** — download the installer, run it, and install [Npcap](https://npcap.com/) (required for packet capture; it can't be bundled for licensing reasons).
- **Linux** — download the archive, then:
  ```bash
  tar xzf arp-guard-linux-amd64.tar.gz && cd arp-guard
  sudo setcap cap_net_raw,cap_net_admin+eip ./arpguardd
  ./arpguard
  ```
  `setcap` lets the capture helper run without full root.

## Build from source

Requires Go 1.25+, Node.js, and [Wails v3](https://v3.wails.io/). Linux also needs `libpcap`; Windows needs Npcap.

```bash
git clone https://github.com/RyZeDZ/arp-guard && cd arp-guard

# CLI engine only
go build -o bin/arpguardd ./cmd/arpguardd

# the GUI (runs the engine under the hood)
cd gui/frontend && npm install && npm run build && cd ..
wails3 build            # produces bin/arpguard
```

Run the engine on its own to see raw detection in the terminal:

```bash
sudo setcap cap_net_raw,cap_net_admin+eip bin/arpguardd   # once
bin/arpguardd -i vboxnet0                                     # live
bin/arpguardd -pcap testdata/dryrun_fake_ip.pcap              # replay a saved capture
bin/arpguardd -pin 192.168.56.1 -mac 0a:00:27:00:00:00        # static ARP entry
bin/arpguardd -unpin 192.168.56.1                             # remove it
```

## How it works

```
  network interface
        |   (ARP only, filtered in the kernel by BPF)
        v
  capture  -->  arp.Event  -->  detector  -->  alerts  -->  log file + GUI
```

- **`internal/capture`** opens the interface (libpcap / Npcap), keeps only ARP, and emits clean `Event` values.
- **`internal/detect`** holds all the logic (S1–S4, incidents, recovery) and does **no I/O**, so it is fully unit-tested by replaying events.
- **`cmd/arpguardd`** is a small privileged helper that prints events and alerts as JSON.
- **`gui`** is a Wails app whose Go service launches the helper and streams its output to a React UI.

The privileged part is kept deliberately small: only `arpguardd` needs capture rights; the GUI runs as a normal user.

## Tests

```bash
go test ./... -v
```

The detector is covered by table-driven tests for every signature, including recovery timing. The tool was validated against `arpspoof` on an isolated VirtualBox host-only network (T1–T4: quiet network, live attack, HTTP-vs-HTTPS interception, and recovery).

## Limitations

- Sees only ARP that reaches the host — run it on the machines you want to protect.
- Trusts the first MAC it sees for an IP, so start it on a known-clean network.
- A genuine hardware or DHCP change can look like S1; the tool reports it and leaves the call to you.

## About

Built for the Ethical Hacking module as the defensive counterpart to two offensive labs (ARP spoofing and an HTTP/HTTPS MITM). See [`docs/report.md`](docs/report.md) for the full security audit report.
