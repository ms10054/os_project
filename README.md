# Comparative Analysis of Operating System Resilience to Network Attacks on a Shared Wi-Fi Network

**Operating Systems — Course Project**
Muhammad Saad · Krish Kumar · M. Abdullah Siddiqui
Dhanani School of Science and Engineering, Habib University

---

## 1. Overview

On a shared Wi-Fi network (campus, café, airport), every device is reachable by
every other device. This project asks a simple question:

> **Does the operating system change how exposed a device is to network attacks —
> and how good are its default defences?**

We put **Windows, Android, Linux (Ubuntu) and macOS** on one network and ran the
same four attacks against each, then compared the results:

1. **OS fingerprinting** — identifying the OS from how it answers probes.
2. **Attack-surface scan** — finding open/closed/filtered ports (plus our own C scanner).
3. **Man-in-the-middle (MITM)** — ARP spoofing to intercept traffic.
4. **Denial of service (DoS)** — a bandwidth flood to test resilience.

**Headline finding:** the OS decisively shapes exposure. Modern TLS encryption
defeats the classic MITM (we read *zero* plaintext), so the real risks shift to
**metadata** (traffic analysis) and **availability** (DoS). No single OS was
safest at everything — Windows was most DoS-resilient, Android the most private,
macOS the most exposed.

---

## 2. Ethics and scope

> **All testing was performed only on our own devices, on a private network we
> fully control (a personal Wi-Fi hotspot). No third-party device or traffic was
> ever scanned, intercepted, or disrupted.**

The tools here (nmap, arpspoof, hping3) are real attack tools. Do **not** run
them against any network or device you do not own and have explicit permission
to test. Doing so is illegal in most jurisdictions.

---

## 3. Repository structure

```
.
├── README.md              This file.
├── commands.txt           Every command we ran, grouped by attack phase, with comments.
├── src/
│   └── portscan.c         Our C port scanner (the code deliverable). See Section 5.
├── docs/
│   ├── report.pdf         Full written report (IEEE format).
│   └── slides.pdf         Presentation slides.
├── results/
│   ├── nmap_windows.txt    Saved nmap fingerprint/scan output per OS.
│   ├── nmap_android.txt
│   ├── nmap_linux.txt
│   └── nmap_macos.txt
└── captures/
    ├── windows.pcap        Wireshark captures from the MITM phase per OS.
    ├── android.pcap
    └── linux.pcap
```

> If your local copy is missing a folder (e.g. `captures/` or `results/`), create
> it before saving outputs there, or adjust the paths in `commands.txt`.

---

## 4. Lab setup (how to reproduce)

**Attacker:** Kali Linux (in a VirtualBox/VMware VM), network set to **Bridged**
so the VM gets its own IP on the Wi-Fi.

**Targets:** a Windows laptop, an Android phone, an Ubuntu machine, and a macOS
laptop — all joined to the **same** Wi-Fi network as the attacker.

**Tools (pre-installed on Kali, or install with):**
```bash
sudo apt update
sudo apt install nmap dsniff wireshark hping3 tcpdump
# dsniff provides arpspoof
```

Find each device's IP before you start:
```bash
ip addr                 # the attacker's own IP + subnet
nmap -sn 192.168.1.0/24 # sweep the subnet to list live hosts
arp -a                  # IP <-> MAC of known devices
```
Replace the example IPs throughout with the real ones for your network.
See **`commands.txt`** for the exact command for every step below.

---

## 5. Building and running the C code (`src/portscan.c`)

`portscan.c` is a TCP port scanner we wrote in C. It classifies each port as
**open**, **closed**, or **filtered** — the same three states nmap reports —
to reproduce our attack-surface finding in our own code.

### Build
```bash
cd src
gcc -o portscan portscan.c
```
No external libraries are required — it uses only the standard C socket API.
(Builds on Linux and macOS. On Windows, use WSL or MinGW.)

### Run
```bash
# Scan a default list of common ports on a target:
./portscan 192.168.1.103

# Scan a specific port range:
./portscan 192.168.1.103 1 1024
```

### Example output
```
Scanning 192.168.1.103 ...
PORT     STATE
-------------------
22       filtered
80       filtered
443      filtered
-------------------
Summary: 0 open, 0 closed, 3 filtered
=> All FILTERED: a firewall is silently dropping probes (e.g. Windows Public profile).
```

### How it works (the key idea)
For each port it opens a **non-blocking** socket and calls `connect()`, then uses
`select()` with a timeout to decide the result:

| Result of the attempt                    | Port state | Meaning                          |
|------------------------------------------|------------|----------------------------------|
| `connect()` succeeds                     | **open**   | a service is listening           |
| no reply before the timeout (`select`)   | **filtered** | a firewall silently dropped it |
| `ECONNREFUSED` via `getsockopt(SO_ERROR)`| **closed** | host replied with a RST          |

OS concepts demonstrated: **sockets, non-blocking I/O, `select()` multiplexing,
and system-call error handling.**

---

## 6. Reproducing the four attacks

Full commands with comments are in **`commands.txt`**. In brief:

**Attack 1 — Fingerprinting**
```bash
nmap -A <TARGET_IP>       # aggressive: OS + version + scripts + traceroute
```

**Attack 2 — Attack-surface scan**
```bash
nmap -p- <TARGET_IP>      # all ports with nmap
./src/portscan <TARGET_IP>  # same result with our C scanner
```

**Attack 3 — MITM (ARP spoofing)**
```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo arpspoof -i eth0 -t <VICTIM_IP> <GATEWAY_IP>   # terminal 1
sudo arpspoof -i eth0 -t <GATEWAY_IP> <VICTIM_IP>   # terminal 2
# capture in Wireshark (filter: dns, mdns, tls) while the spoof runs
```

**Attack 4 — DoS flood**
```bash
sudo hping3 --icmp --flood -d 1400 <TARGET_IP>
# measure from another device:  ping <TARGET_IP>
```

---

## 7. Results summary

| | Windows | Android | Linux | macOS |
|---|---|---|---|---|
| **Fingerprint resistance** | Medium | High | Low | Low |
| **Attack surface** | None (filtered) | None (closed) | SSH + HTTP | 6 open (AirPlay/VNC) |
| **MITM payload** | TLS-protected | TLS-protected | TLS-protected | TLS-protected |
| **DoS resilience** | High | Low | — | Collapsed |

- **Fingerprinting:** Android hardest (randomised MAC); Linux/macOS easiest (they
  advertise services). Windows scan ran ~10× slower because its firewall drops probes.
- **Attack surface:** Windows all *filtered*, Android all *closed* (zero surface);
  macOS had the **widest** surface with 6 open ports.
- **MITM:** 100% of web traffic was TLS-encrypted — **0 plaintext packets**. We were
  in the path but could read nothing. Metadata (DNS sites, mDNS device names) still leaked.
- **DoS:** Windows unaffected (~6 ms, 0% loss); Android degraded ~6× (214 ms); macOS
  **collapsed** (66.2% packet loss, round-trips over 20 s — bufferbloat).

**Conclusion:** encryption moved the real risk from stolen content to **metadata +
availability**. On shared Wi-Fi, the OS you choose is part of your security posture.

---

## 8. Limitations

- Targets ran in VMs bridged over Wi-Fi, whose MAC translation resisted ARP
  poisoning and limited the active MITM.
- Some macOS open ports were user-enabled (sharing features), so its surface is
  partly a configuration choice, not pure default.
- The macOS DoS flood ran longer than the others — not a strict like-for-like.
- Linux was not flood-tested.

