# Undertow

Network detection and response in one Rust binary. Undertow reads packets from a capture
file or a live interface, rebuilds the conversations in them, and reports intrusions:
- Suricata-compatible rules.
- Behavioural detectors for what rules can't express, such as beacons, tunnels, Kerberoasting,
  DCSync, Zerologon, PsExec and ransomware on a file share.
- Alerts grouped into incidents along the MITRE ATT&CK chain.
- A web console for the analyst.

![The console after replaying a simulated working day with a planted intrusion](docs/img/console-overview.png)

## What it does, and how it is checked

| Claim | Evidence |
|---|---|
| Rules behave like Suricata's | 365 of 378 rule and capture pairs from Suricata's own test suite give the same verdict. Where they differ, the suite's expectations side with Undertow in 2 cases. [compatibility.md](docs/compatibility.md) |
| Attacks are found, and ordinary traffic isn't flagged | An attack lab simulates an office with 30 attacks, a 7-stage intrusion and look-alike admin traffic. Over 8 seeds: **100% recall, 100% precision**, and the intrusion lands in one incident every time. An 8-hour day with 200 workstations and nothing planted gives 0 alerts. [lab.md](docs/lab.md) |
| It works on traffic it was not written against | 12 of 26 real attack-tool captures (Mimikatz, Impacket, Kerbrute, public exploits) are reported, with no settings. Each miss is explained. bigFlows, 355 MB of real enterprise traffic, gives 0 alerts. [real-captures.md](docs/real-captures.md) |
| Hostile input doesn't crash it | Five cargo-fuzz targets cover the whole engine, frame decoding, capture files, rule text and each protocol parser on its own. 48 million inputs, no crash. CI fuzzes on every push. |
| It is fast enough to sit on a link | See below. |

## Performance

Four vCPUs (Xeon, 2.3 GHz), reading from page cache.

| Capture | Rules | 1 thread | 3 threads |
|---|---|---|---|
| bigFlows, 791k packets, 355 MB | none | 5.6 Gbit/s | 10.6 Gbit/s |
| bigFlows | 20,000 generated (`tools/bench_rules.py`) | 0.8 Gbit/s | 2.0 Gbit/s |
| Lab day, 804k packets, 776 MB | the lab's | 14.6 Gbit/s | 14.4 Gbit/s |

The lab day is a few large flows, so it is limited by the thread that reads and decodes
packets, not by analysis. With 20k rules, the time goes into the multi-pattern search, which
runs over every TCP payload twice: once as a packet and once as part of the stream, as in
Suricata. Results don't depend on the number of threads; a test checks this.

## Run it on Windows

1. Download `undertow-windows-x64.exe` from the [latest release](https://github.com/AshRiverTwT/undertow/releases/latest),
   or the `undertow-windows` file of the latest successful run on the [Actions tab](https://github.com/AshRiverTwT/undertow/actions/workflows/ci.yml)
   (unzip it; that copy is already called `undertow.exe`, so skip step 2).
   Windows may warn that the program is unrecognised, because it isn't signed. Choose *More info*,
   then *Run anyway*.
2. Open PowerShell in the folder you downloaded it to, and rename it:

   ```powershell
   Rename-Item undertow-windows-x64.exe undertow.exe
   ```

3. Watch it find attacks in a simulated office:

   ```powershell
   .\undertow.exe lab
   ```

4. Open the console. This writes a simulated day to a folder, replays it, and serves the console
   at http://127.0.0.1:8080. Stop it with Ctrl+C.

   ```powershell
   .\undertow.exe lab --write day
   .\undertow.exe serve --replay day\lab-1.pcap -c day\lab.toml -r day\lab.rules --intel day\lab-intel.csv
   ```

5. Check your own traffic. Record it with [Wireshark](https://www.wireshark.org/) and save it as
   `.pcapng`, then:

   ```powershell
   .\undertow.exe analyze mytraffic.pcapng
   .\undertow.exe serve --replay mytraffic.pcapng
   ```

Watching a network card live (`serve -i`) needs Linux. On Windows, record with Wireshark and
replay the file. To build it yourself instead, install Rust from [rustup.rs](https://rustup.rs) and run
`cargo build --release`. The program is then at `target\release\undertow.exe`.

## Inside

```
crates/
  packet   capture files (pcap, pcapng), link layers and tunnels (VLAN, QinQ, MPLS, GRE,
           ERSPAN, VXLAN, GENEVE, NSH, PPPoE, Linux SLL...), IPv4/IPv6 with defragmentation, TCP, UDP, ICMP
  engine   TCP reassembly with per-host overlap policies, protocol parsers, the rule engine,
           the behavioural detectors, incident correlation and the multi-threaded pipeline
  sensor   live capture (AF_PACKET with a TPACKET_V3 memory-mapped ring), SQLite storage,
           the HTTP API and the web console
  lab      the simulated office and its attacks, and the scorer
  cli      the undertow command
fuzz/      cargo-fuzz targets
tools/     comparison with Suricata and Wireshark, the domain model trainer, the rule benchmark
```

**Protocols:** HTTP/1.x (chunked, gzip, deflate), TLS with JA3 and JA4 and certificates, QUIC
Initial decryption, DNS over UDP and TCP, SSH, SMB 1/2/3 with named pipes, DCE/RPC over TCP and
SMB, NTLM, Kerberos, ARP and ICMP.

**Rules:** Suricata syntax: content with all modifiers, pcre, byte_test, byte_jump,
byte_extract, isdataat, flowbits, threshold, detection_filter, the sticky buffers for
the protocols above, and transforms. Multi-pattern prefiltering uses Aho-Corasick. Rules that
use something unsupported are refused with a reason (`undertow rules FILE`), never guessed at.

**Detectors:**

| Area | Finds |
|---|---|
| Command and control | Beacons, scored on the regularity of intervals and sizes and on how long they keep up. DGA domains, with a character model trained on real and generated names. DNS and ICMP tunnels. Scripts in DNS TXT answers. Self-signed TLS on odd ports. Protocol on the wrong port. |
| Credentials | Brute force, including slow brute force over an hour. Password spraying, Kerberos account sweeps, user enumeration, Kerberoasting (RC4, and AES by breadth), AS-REP roasting, DCSync, remote registry hive dumps, LSA secret reads, coerced authentication (PetitPotam, PrinterBug, DFSCoerce). |
| Lateral movement | PsExec and its imitations (a program dropped on an admin share, then a service created), remote services, scheduled tasks, WMI, Zerologon (zero credential, or brute force when sealed), PrintNightmare, SMBGhost, SIGRed. |
| Discovery | Port scans with sequential hypothesis testing (catches slow scans), SMB sweeps, BloodHound-style session mapping, RPC endpoint enumeration. |
| Impact and evasion | Ransomware on file shares, mass exfiltration, ARP spoofing, clearing event logs remotely, contradictory TCP or IP fragments. |
| Intelligence | IP addresses, domains, JA3 and JA4 fingerprints from a CSV list. |

Alerts carry an ATT&CK technique, a plain-language explanation and the evidence. The
correlator joins alerts into incidents when one host's activity leads to another's, for
example a beacon from a machine that then runs PsExec on a server. Incidents are scored by how
far along the attack chain they reach.

## Use

```
cargo build --release
B=target/release/undertow

$B analyze capture.pcap                          # incidents and alerts
$B analyze -c undertow.example.toml -r rules/ --intel intel.csv -o eve.json capture.pcap
$B rules rules/                                  # which rules load, and why the rest do not
$B lab                                           # build a day with attacks in it and score it
$B lab --seeds 8 --check                         # fail on any miss or false alert
$B serve --replay capture.pcap                   # replay into the console on :8080
sudo $B serve -i eth0                            # watch an interface live
```

`-o` writes Suricata-style EVE JSON, one object per line, with community IDs, so the output
goes straight into tooling that already reads Suricata. The intel file is a CSV with the
columns `kind,value,description`, where kind is `ip`, `domain`, `ja3` or `ja4`.

The console shows incidents, alerts, a host's history and any flow's events by community ID.
It updates live while capturing.

![An incident: the intrusion from first download to ransomware](docs/img/console-incident.png)

## Development

```
cargo test --release --workspace     # unit, property and end-to-end tests, including the console's HTTP API
cargo clippy --all-targets -- -D warnings
cd fuzz && cargo +nightly fuzz run engine
python3 tools/compare_suricata.py target/release/undertow path/to/suricata-verify/tests
```

CI runs formatting, clippy, the tests, the lab with `--check` on four seeds plus a quiet day,
and two minutes of fuzzing per target.

## Limits

- HTTP/2, SMTP, LDAP and RDP contents aren't parsed. Rules for HTTP/2 match nothing.
- No inline blocking. Undertow watches a copy of the traffic.
- Live capture is Linux only. Windows and macOS analyse and replay capture files.
- Behavioural thresholds are set for a small to medium office. A large network may need the
  `[detect]` values raised. The defaults are in `undertow.example.toml`.
- A beacon that sleeps a random exponential time between check-ins has no period to find
  ([lab.md](docs/lab.md)).

## License

MIT
