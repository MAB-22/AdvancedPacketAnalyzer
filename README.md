# Advanced Packet Analyzer

A real-time CLI network packet analyzer for Windows, written in modern C++ on top of **Npcap/libpcap**. It captures live traffic, decodes Ethernet/IPv4/TCP/UDP/ICMP headers, applies BPF capture filters, flags suspicious traffic patterns (port scans, SYN floods), and exports everything to CSV for later analysis.

Built as a hands-on exercise in low-level networking, packet structure, and the kind of traffic-analysis logic a SOC analyst uses day to day.

## Features

- **Live packet capture** on any local network interface via Npcap (WinPcap-compatible)
- **Full header decoding** — Ethernet, IPv4, TCP, UDP, ICMP — with TCP flag breakdown (SYN/ACK/FIN/RST/PSH/URG) and ICMP type identification
- **BPF capture filters** — pass any standard filter expression (`tcp port 443`, `udp and host 10.0.0.5`, etc.), same syntax as Wireshark/tcpdump
- **Protocol display filtering** — show only TCP, UDP, or ICMP traffic without changing the capture filter
- **Real-time anomaly detection** — lightweight heuristics for:
  - **Port scans**: one source IP touching many distinct destination ports in a short window
  - **SYN floods**: one source IP sending an abnormal volume of unanswered SYN packets
- **CSV export** of every captured packet (timestamp, protocol, IPs, ports, TTL, length, flags) for analysis in Excel/Pandas or cross-referencing with Wireshark
- **Live statistics** — protocol breakdown, packets/sec, and top talkers, printed as a summary report when capture stops
- **Clean Ctrl+C shutdown** — no abrupt kill, capture stops gracefully and prints the summary
- **Modular architecture** — capture, decoding, detection, logging, and display are separate, independently testable components

## Architecture

```
include/            Header files (one class per responsibility)
  PacketCapture.h      libpcap device enumeration + live capture session
  PacketDecoder.h      Raw bytes -> structured PacketInfo
  ProtocolParser.h     Ethernet/IPv4/TCP/UDP/ICMP header layouts + helpers
  PacketInfo.h         Common struct passed between all modules
  AnomalyDetector.h    Port scan / SYN flood heuristics
  TrafficStatistics.h  Running counters + top talkers
  CsvLogger.h          CSV export
  ConsoleReporter.h    Colored terminal output
  CommandLineOptions.h CLI argument parsing

src/                 Implementations matching the headers above, plus main.cpp
```

The flow is linear and easy to reason about:

```
PacketCapture (libpcap) -> PacketDecoder -> PacketInfo
                                               |
                  +----------------------------+----------------------------+
                  v                            v                            v
          TrafficStatistics            AnomalyDetector              CsvLogger / ConsoleReporter
```

## Requirements

- Windows 10/11
- Visual Studio 2022 (Desktop development with C++ workload)
- [Npcap](https://npcap.com/#download) — install the runtime **with "Install Npcap in WinPcap API-compatible Mode" checked**
- [Npcap SDK](https://npcap.com/#download) — needed at build time for `pcap.h` and `wpcap.lib`

## Build

1. Install the Npcap runtime and the Npcap SDK (links above).
2. Set two environment variables (or edit them directly in the `.vcxproj`):
   ```
   NPCAP_SDK_INCLUDE = C:\path\to\npcap-sdk\Include
   NPCAP_SDK_LIB     = C:\path\to\npcap-sdk\Lib\x64
   ```
3. Open `AdvancedPacketAnalyzer.slnx` in Visual Studio 2022.
4. Set the platform to **x64**, build (`Ctrl+Shift+B`).
5. Run from an **elevated (Administrator)** terminal — raw packet capture requires admin privileges on Windows.

## Usage

```bash
# List available network interfaces
AdvancedPacketAnalyzer.exe --list

# Capture everything on interface 3
AdvancedPacketAnalyzer.exe -i 3

# Capture only HTTP traffic, log it to a CSV file
AdvancedPacketAnalyzer.exe -i 3 -f "tcp port 80" -o capture.csv

# Show only ICMP packets on the console (capture filter unaffected)
AdvancedPacketAnalyzer.exe -i 3 -p icmp

# Tune anomaly detection sensitivity
AdvancedPacketAnalyzer.exe -i 3 --portscan-threshold 20 --synflood-threshold 100 --window 15
```

Full flag reference:

| Flag | Description |
|---|---|
| `-l, --list` | List capture interfaces and exit |
| `-i, --interface <n>` | Interface index from `--list` |
| `-f, --filter "<expr>"` | BPF capture filter (Wireshark/tcpdump syntax) |
| `-p, --protocol <tcp\|udp\|icmp>` | Console display filter |
| `-o, --log <path.csv>` | Export captured packets to CSV |
| `--portscan-threshold <n>` | Distinct ports to trigger a port-scan alert (default 15) |
| `--synflood-threshold <n>` | SYN count to trigger a flood alert (default 50) |
| `--window <seconds>` | Sliding detection window (default 10s) |
| `-h, --help` | Show usage |

## Sample Output

```
==============================================
  Advanced Packet Analyzer
==============================================
Interface : Intel(R) Wi-Fi 6 AX201 160MHz
Filter    : tcp port 80
Press Ctrl+C to stop and view the summary report.

[    1] 14:32:10  TCP     192.168.1.12:51422  ->  93.184.216.34:80   | TTL=64  | Len=66B  | Flags=SYN
[    2] 14:32:10  TCP     93.184.216.34:80     ->  192.168.1.12:51422 | TTL=51  | Len=66B  | Flags=SYN ACK
[ALERT] Possible port scan from 192.168.1.55 — 15 distinct ports contacted within 10s

==============================================
  Capture Summary
==============================================
Duration       : 42.3 sec
Total packets  : 1,204
Avg rate       : 28.5 packets/sec
TCP            : 980
UDP            : 190
ICMP           : 30
Other          : 4

Top talkers:
  192.168.1.12  —  640 packets
  93.184.216.34  —  340 packets
```

## What I learned

This project pushed me past "print the packet" toward thinking about the tool the way a SOC analyst would: not just what's on the wire, but what *pattern* of traffic over time actually indicates something worth flagging. Building the port-scan/SYN-flood heuristics from scratch — sliding time windows, per-source state, threshold tuning — gave me a much better intuition for why real IDS/IPS systems like Snort and Suricata are tuned the way they are, and how easy it is to either miss real attacks (threshold too high) or drown in false positives (threshold too low).

## Disclaimer

This tool is for educational use and analysis of networks you own or are authorized to monitor. Capturing traffic on networks without authorization may be illegal in your jurisdiction.

## License

MIT
