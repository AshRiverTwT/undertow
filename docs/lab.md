# The attack lab

Detection claims mean little without a way to check them. `undertow lab` builds a working day
of a small company network, plants attacks in it, runs the engine over the result and scores
what it reported against what was planted. Everything comes from a seed, so a run can be
repeated exactly, and `--write DIR` saves the capture with its ground truth for use in other
tools.

```
undertow lab                      # all attacks plus one multi-stage intrusion, seed 1
undertow lab --seeds 8            # eight different days
undertow lab --evasive            # slower, smaller and noisier versions
undertow lab --quiet --hours 8    # an ordinary day with nothing planted
undertow lab --write out/         # out/lab-1.pcap, out/lab-1.truth.json, settings and rules
```

## The office

60 workstations (by default), two domain controllers, a file server, an intranet web server, an
SSH jump host, a monitoring server and a vulnerability scanner, behind one router. Each
person's day is a Poisson process of:

- a Kerberos logon in the morning, sometimes after one or two mistyped passwords, and service
  tickets for the file server and LDAP
- HTTPS visits to 24 well-known sites, with Chrome or Firefox ClientHellos, DNS lookups first
  and CA-issued certificates
- intranet pages over HTTP, and the odd typo or stale name that does not resolve
- documents read from and saved to the file share over SMB2, with Office's save-by-rename
- a chat client that keeps one TLS connection open and sends a heartbeat every 30 seconds
- for some, a Windows update downloaded as a program from a named site

The infrastructure adds pings from the monitoring server, the second domain controller
replicating from the first every 15 minutes (the same call as DCSync), an approved scanner
checking 400 ports on every server, an administrator working over SSH and running a
traceroute, and a colleague copying 150 files to the share at once. These lookalikes are
labelled, so any alert on them counts as false.

All packets are built with valid checksums, sequence numbers and acknowledgements. Wireshark
4.2 decodes a full day without a single malformed packet (`tshark -z expert`); the warnings
it gives are resets from the scans, the spoofed ARP replies and the overlapping segments,
which are the attacks themselves.

## Scoring

An attack is detected if an alert of an expected kind names the attacker and starts during
the attack or within 30 minutes after it. Any other alert is false, unless it is about an
attacker during its attack, in which case it is listed as "also reported". Recall is
detected attacks over planted attacks, precision is true alerts over all alerts.

## Results

Eight seeds, four-hour days, 60 workstations. About a million packets and a gigabyte per day;
the engine analyzes one in about 0.4 seconds on four cores.

| Set | Attacks | Recall | Precision |
|---|---|---|---|
| Standard (30 attacks and a 7-stage intrusion) | 296 | 100% | 100% (352 alerts) |
| Evasive (12 harder variants) | 96 | 83.3% | 100% (88 alerts) |
| Quiet day, 200 workstations, 8 hours, 6.5 million packets | 0 | | 0 false alerts |

The seven stages of the intrusion (disguised download, HTTPS beacon, Kerberoasting,
BloodHound-style session enumeration, PsExec, DCSync, ransomware) end up in one incident in
all eight runs. Most attacks are reported within seconds; the beacon needs 30 minutes of
check-ins by design.

### Standard attacks

port scan, SMB sweep of an empty subnet, HTTPS beacon, DNS tunnel, DGA lookups, Kerberos brute
force, password spray, SMB password guessed, SSH brute force, Kerberos user enumeration,
Kerberoasting, AS-REP roasting, PsExec, DCSync, Zerologon, PetitPotam, remote scheduled task,
remote registry dump, PrintNightmare, BloodHound session enumeration, ransomware on a share,
ARP spoofing, ICMP tunnel, 80 MB upload, a program served as a PNG, TLS to a self-signed
server on port 4444, SSH on port 443, sqlmap against the intranet (rule), contact with an
address on the threat list, and overlapping TCP segments.

### Evasive variants

| Variant | Found | Notes |
|---|---|---|
| Port scan, one probe every 15 s | 8/8 | Sequential hypothesis testing does not depend on rate |
| Beacon with 50% jitter | 8/8 | |
| Beacon every 5 minutes | 8/8 | |
| Beacon with exponential sleeps | 0/8 | No period to find. Known limit of interval-based detection |
| Brute force, one guess every 70 s | 8/8 | Found by the one-hour window added after the first lab run |
| Password spray, one account every 90 s | 8/8 | |
| 30 MB upload | 0/8 | Below the 50 MB threshold (`detect.exfil_min_mb`) |
| 75 MB in twelve uploads | 8/8 | Totals are kept per destination |
| Kerberoasting with AES tickets | 8/8 | Found by counting services, added after the first lab run |
| DNS tunnel, short names, one lookup every 4 to 8 s | 8/8 | |
| DGA, one name every 45 s | 8/8 | |
| ICMP tunnel in 56-byte pings | 8/8 | |

The first evasive run found 8 of 12. Slow brute force and AES Kerberoasting got through, so
the detectors were extended: failed logons are also counted over an hour, and a client asking
for tickets to eight or more services within ten minutes is reported whatever the encryption.
Neither change added a false alert on the standard or quiet days.

### Beacon detection curve

Six seeds each, `--only https_beacon`, two hours of check-ins.

| Jitter | 0% | 20% | 40% | 60% | 80% | 95% |
|---|---|---|---|---|---|---|
| Found | 6/6 | 6/6 | 6/6 | 6/6 | 3/6 | 3/6 |

| Interval | 10 s | 30 s | 60 s | 120 s | 300 s |
|---|---|---|---|---|---|
| Found | 6/6 | 6/6 | 6/6 | 6/6 | 6/6 |

## Limits

The lab is written by the same hand as the detectors, so passing it shows that each detector
works end to end on realistic packets and stays quiet on ordinary office traffic. It does not
show how the engine fares against an adversary who has read the code. That is what the
evasive set begins to measure, and what the misses above say plainly. The real captures in
the main README are the other check.
