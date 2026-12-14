---
title: "ARP-Guard — Security Audit Report"
author: "Mohamed El Kamel Bensmaine"
subject: "Ethical Hacking — Prof. Chikh Mohamed"
---

**Engagement:** Detection of ARP spoofing on the local network
**Author:** Mohamed El Kamel Bensmaine
**Module:** Ethical Hacking — Prof. Chikh Mohamed

---

## 1. Executive summary

In the first two labs we demonstrated, as an attacker, that any machine on a local network can silently place itself between two others and read their traffic. The technique, **ARP spoofing**, needs no password, no software vulnerability, and no privilege beyond being on the same network. A login submitted over plain HTTP was fully readable on the attacker's machine.

The client asked for a tool that detects this in real time. We delivered **ARP-Guard**, a cross-platform (Linux and Windows 10/11) application with a graphical interface. It watches ARP traffic on the host, raises a clear alert within seconds of an attack, logs every alert, reports when the attack ends, and recommends countermeasures. Over a five-minute baseline of normal traffic it produced **no false alerts**.

---

## 2. The vulnerability

ARP maps an IP address to a MAC address on a local network: a machine broadcasts _"who has 192.168.56.1?"_ and the owner answers _"it is at `<MAC>`"_. The answer is cached and used.

The weakness is that **ARP has no authentication**. Any machine can send a reply at any time, for any IP, and most systems believe it even if they never asked. An attacker sends forged replies telling the victim that the gateway is at the attacker's MAC, and telling the gateway that the victim is at the attacker's MAC. Both caches are poisoned, and their traffic now flows through the attacker, who forwards it so nothing looks broken — a **man-in-the-middle** position. The `arpspoof` tool refreshes the lie about once every two seconds.

---

## 3. Proof of the attack

In Lab 1, from Kali Linux, `arpspoof` poisoned the caches of two targets and gave us the man-in-the-middle position. In Lab 2 we showed the consequence: a login form submitted over **HTTP** appeared in clear text in Wireshark on the attacker's machine, while the same form over **HTTPS** showed only encrypted TLS. ARP spoofing gives a real interception position; whether the data is exposed then depends entirely on encryption.

---

## 4. The solution: ARP-Guard

### 4.1 What it does

ARP-Guard listens to ARP traffic on a chosen interface and applies detection rules. A match raises an alert naming the affected IP, the suspicious MAC, and the time — on screen and in a log file. It also detects when an attack has stopped and reports a return to normal. Beyond live monitoring, it can replay a saved capture file and, after confirmation, apply a static ARP entry that protects the host.

### 4.2 Architecture

Written in **Go**, the tool is split into small, independent, testable parts:

```
  network interface
        |   (ARP only, filtered in the kernel)
        v
  capture  -->  arp.Event  -->  detector  -->  alerts  -->  log file + GUI
```

- **Capture** opens the interface, keeps only ARP packets via a kernel BPF filter, and turns each into a clean `Event`.
- **The detector** takes events and returns alerts with no input/output of its own, which makes it deterministic and testable by replaying events — no live network needed.
- **The log** appends each alert as one JSON object per line (append-only, suited to evidence).
- **The interface** is a desktop app. The privileged work (capturing) is done by a small separate helper; the GUI runs as a normal user and reads the helper's output, keeping the privileged part minimal.

### 4.3 Detection signatures

| ID     | Pattern                                          | Status    |
| ------ | ------------------------------------------------ | --------- |
| **S1** | A known IP suddenly answers from a different MAC | Mandatory |
| **S2** | One MAC answers for several IPs                  | Mandatory |
| **S3** | A reply arrives that no one requested            | Bonus     |
| **S4** | A burst of replies from a single source          | Bonus     |

**S1 — MAC change.** The detector remembers the first MAC seen for each IP as trusted; a later different MAC for that IP raises an alert. This catches the attacker claiming to be the gateway.

**S2 — one MAC, several IPs.** Impersonating a victim makes the attacker's MAC claim both its own IP and the victim's. The detector tracks, per MAC, the set of IPs claimed; more than one is suspicious.

**S3 — unsolicited reply.** A legitimate reply answers a recent request. The detector records the requests it sees and flags a reply with no matching request, while deliberately excluding self-announcements (gratuitous ARP) to avoid false alerts.

**S4 — reply burst.** The detector counts replies per MAC over a sliding ten-second window and alerts when one source crosses a threshold, catching an aggressive flooder.

### 4.4 Design decisions

- **Trust on first use** (as SSH uses for host keys): the first MAC seen for an IP is trusted. Its limit is noted in Section 7.
- **One alert per incident, not per packet.** A continuous attack on an IP is grouped into a single incident: one alert at the start, silence while it continues, a recovery report at the end — avoiding endless repetition.
- **Recovery detection.** When the attacker stops, it sends corrective replies restoring the real MAC. Rather than reading those as another MAC change, ARP-Guard waits for ten seconds with no forged reply, then reports "back to normal", which also prevents the tool from flapping.
- **No false alerts on a normal network.** Meeting this required handling legitimate traffic that resembles an attack: self-announcements, address probes from `0.0.0.0`, and duplicate frames from the virtual network.

### 4.5 Cross-platform

The same code runs on Linux and Windows 10/11, using libpcap on Linux and Npcap on Windows through one common library. On Windows the capture is pure Go and loads Npcap at runtime, needing no extra build tools. The countermeasure commands adapt to the operating system.

### 4.6 Offline analysis and one-click protection

**Offline analysis.** `arpguardd -pcap <file>` replays a saved capture through the same detector used live. The detector's clock is driven by the packets' own timestamps rather than the wall clock, so incidents and recoveries are judged exactly as they happened during the capture, even though the replay takes milliseconds. Replaying our Lab 1 dry-run capture reproduces the S2, S3 and S4 alerts seen live.

**One-click static entry.** From the Countermeasures tab, the operator can pin an address to its trusted MAC after an in-app confirmation. The GUI never changes the network itself: it asks the privileged helper, which writes a permanent ARP entry (through netlink on Linux; on Windows, through `netsh` after the system's administrator prompt). The tool then reads the entry back and reports success only if it is really in place. During a live attack, pinning the gateway on the victim kept the real MAC in its cache while forged replies continued to arrive, breaking the interception.

---

## 5. Acceptance tests

The lab was a private, isolated VirtualBox host-only network, with no connection to any real network:

| Machine         | Role                          | IP             | MAC               |
| --------------- | ----------------------------- | -------------- | ----------------- |
| Arch Linux host | ARP-Guard (server for T3)     | 192.168.56.1   | 0a:00:27:00:00:00 |
| Kali Linux      | Attacker                      | 192.168.56.103 | 08:00:27:c3:fb:76 |
| Windows 11      | Victim / ARP-Guard on Windows | 192.168.56.105 | 08:00:27:56:71:7d |

### T1 — Normal traffic, no false alerts

Five minutes of ordinary traffic between all three machines. **No alert was raised.**

![T1 — normal traffic, no alerts](screenshots/gui-01-normal.png)

### T2 — Attack detected within seconds

With the baseline learned, the attacker launched `arpspoof`. ARP-Guard raised **S1** (the victim now answering from the attacker's MAC) and **S2** (one MAC claiming two IPs) within seconds, and named the likely attacker.

![T2 — attack detected](screenshots/gui-02-attack.png)

### T3 — HTTP readable, HTTPS protected

During the attack the victim submitted a login form over HTTP, then HTTPS. On the attacker's machine the HTTP submission was readable in Wireshark; the HTTPS submission showed only encrypted TLS. ARP-Guard alerted during both — encryption protects the data, not against the interception.

![T3 — HTTP form readable on the attacker](screenshots/T3-01-http-readable.png)

![T3 — HTTPS form, only encrypted traffic](screenshots/T3-03-https-encrypted.png)

### T4 — Return to normal

When the attack stopped, ARP-Guard waited out the quiet period and reported the address back to normal, without a false alert on the attacker's cleanup traffic.

![T4 — recovery reported](screenshots/gui-04-recovered.png)

### Bonus — S3, S4, offline analysis, static entry, and Windows

The unsolicited-reply (S3) and reply-burst (S4) signatures were demonstrated during the attack; repeated unsolicited replies are grouped with a running count. Replaying the saved dry-run capture with `-pcap` produced the same alerts as the live run. Pinning the gateway from the app on the Windows victim turned its entry static (`arp -a`), so the ongoing attack no longer redirected its traffic; removing the pin restored normal resolution. The tool was built and run on Windows 11, where it detected the same attack.

![S3 and S4 during the attack](screenshots/gui-05-s3s4.png)

---

## 6. Recommended countermeasures

No single measure suffices; defense works in layers. The tool presents these in-app:

![Countermeasures shown in ARP-Guard](screenshots/gui-03-countermeasures.png)

**1. Static ARP entry for critical addresses (immediate, per machine).** Pinning the gateway's MAC makes a machine ignore all ARP replies for it, forged or not. Immediate and needs no equipment, but protects only that machine and must be updated if hardware changes. For the gateway and critical servers. ARP-Guard can apply and remove this entry itself after confirmation.

- Linux: `ip neigh replace <ip> lladdr <mac> nud permanent dev <iface>`
- Windows: `netsh interface ipv4 add neighbors "<iface>" <ip> <mac>`

**2. Dynamic ARP Inspection on the switch (structural, whole network).** A managed switch with DHCP snooping and DAI checks every ARP reply against a trusted table and drops mismatches, so forged replies never reach any victim. The lasting fix; requires a capable switch.

**3. Encrypt traffic — HTTPS and VPN (defense in depth).** Encryption does not prevent interception but makes the data useless, as T3 showed. Enforce HTTPS with HSTS internally; use a VPN on untrusted networks.

**4. Run a detector.** ARP-Guard gives early, clear warning so the other measures can be applied and the attacker identified.

---

## 7. Limitations

- **It sees only ARP that reaches the host** — attacks on its own segment, not one aimed solely at a machine it cannot observe. Run it on the machines to be protected.
- **Trust on first use:** if started during an attack, it may learn the attacker's MAC as trusted. Starting on a clean network avoids this; a future version could read the OS ARP table at startup.
- **A legitimate MAC change** (new card, new DHCP lease) resembles S1; the tool reports it and leaves the judgment to the operator.
- **S4 threshold:** `arpspoof` is slow (~one reply per two seconds), so the burst signature mainly catches more aggressive attackers; S1 and S2 remain the primary detectors.
- **Observation:** on the test network, Linux with default settings did not cache an IP it had never used even while forged replies arrived — yet the forged packets still reached ARP-Guard, so the attempt was detected regardless.

---

## 8. Conclusion

ARP spoofing is simple, old, and still effective because the protocol cannot tell a true answer from a false one, and it cannot be patched at the protocol level on an existing network. The practical response is to **detect it quickly, encrypt sensitive traffic, and harden the switch**. ARP-Guard provides the detection: it identifies the attack within seconds, records it, points to the likely attacker, reports when it is over, and guides the operator toward the right countermeasures — on both Linux and Windows.

_Source code and build instructions accompany this report in the project repository._
