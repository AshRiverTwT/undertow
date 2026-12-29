# Real attack captures

The lab is written by the same hand as the detectors, so it can't be the only test. This page
runs Undertow on captures of real attack tools that someone else recorded:
[PCAP-ATTACK](https://github.com/sbousseaden/PCAP-ATTACK), 26 captures of Mimikatz, Impacket,
Kerbrute, Metasploit and public exploits on a Windows domain. They are short, many start
partway through a connection, and none comes with a settings file, so Undertow runs with its
defaults: no known domain controllers and no rules.

```
undertow analyze capture.pcapng
```

## Result

12 of 26 are reported. The first run, before any changes, reported 5.

| Capture | Reported as |
|---|---|
| CVE-2020-0796 SMBGhost | `smbghost` |
| CVE-2020-1350 SIGRed | `sigred` |
| Zerologon, cleartext | `zerologon` |
| Zerologon, Mimikatz over a sealed channel | `zerologon` |
| PsExec | `admin_share_program`, `remote_execution` |
| smbexec | `remote_service` |
| WMI Win32_Process Create | `wmi_execution` |
| SpoolSample (PrinterBug) | `coerced_authentication` |
| Kerbrute password spray | `account_sweep` |
| Commands over DNS TXT records | `dns_payload` |
| Endpoint mapper scan | `rpc_enumeration` |
| Remote event log service crash | `log_cleared` |

### What the first run missed, and what was added

The changes came from looking at what each tool does on the wire. A detector was added only
for a signal that ordinary Windows traffic doesn't produce. After each change, the lab was run
again (standard, evasive and quiet days) along with bigFlows. Precision stayed at 100% and
bigFlows still gives 0 alerts.

- **Zerologon over a sealed channel.** Mimikatz signs and seals its Netlogon calls, so the
  all-zero credential can't be seen. The parser also read the signature trailer as if it were
  the end of the call, which is fixed now. The attack still needs about 256 tries, and a
  computer logs on once, so 20 `NetrServerAuthenticate2/3` calls between the same pair is
  reported.
- **SMBGhost.** An SMB 3 compression header whose original size and offset overflow when
  added. That overflow is the bug itself, so it can't be a false alarm.
- **SIGRed.** A DNS answer over 60 kB that carries a SIG record. Real signatures are a few
  hundred bytes.
- **Kerbrute.** It tried 11 accounts in 25 milliseconds, which is below the thresholds for user
  enumeration (8 unknown names) and password spraying (8 wrong passwords). Logon requests for 8
  or more accounts from one machine within 10 seconds are now reported. People don't log on
  that fast, even on a terminal server.
- **DNS TXT commands.** The answers held PowerShell, some of it base64 encoded. A TXT record
  with two or more script words, as sent or after base64 decoding, is reported. SPF records,
  DKIM keys and verification tokens contain none.
- **Endpoint mapper scan.** 349 `ept_lookup` calls. Windows asks for one endpoint at a time
  with `ept_map`; listing them all is what scanners do.
- **Event log.** `ElfrClearELFW` over the network.
- **LSA secrets.** `LsarRetrievePrivateData` is now named and reported. The capture that uses
  it starts after the RPC bind, so it still can't be seen there (see below).

### Not reported

| Capture | Why |
|---|---|
| DCSync | The capture starts after the RPC bind, so nothing says which interface the calls belong to. Wireshark can't tell either. With the bind, DCSync is reported (it is in the lab). |
| LSA RetrievePrivateData | Starts after the bind, as above. |
| DCOM MMC20.Application | Starts after the bind, as above. |
| DCShadow | The decisive step is an LDAP write that registers a fake domain controller. LDAP isn't parsed. |
| Mimikatz password reset after Zerologon | Only routine SAMR connect and lookup calls can be decoded. |
| DPAPI masterkey backup | `BackuprKey` is how every Windows client backs up its DPAPI keys, and the request is encrypted. |
| Skeleton key (RC4 downgrade) | Tickets in RC4 are also issued to old accounts without AES keys. Without knowing the accounts, this would be noise. |
| PsLoggedOn | Sessions on one host. Asking five hosts is reported (BloodHound-style mapping). |
| NetShareEnum | Explorer does this for every server it opens. |
| impacket rpcdump | One `ept_lookup` call returns the whole list. |
| SAMR lookup of "Domain Admins" | One lookup of a group name. Administration tools do the same. |
| Foudre backdoor | One HTTP session to a hash-like `.top` domain. A single session has nothing that a threat list wouldn't add. |
| Meterpreter port forward | One TCP connection to port 4444 with nothing the engine recognizes. |
| SharpRDP | An ordinary RDP session over TLS. |

Six of the 14 misses are deliberate. Reporting them would also catch routine administration.
Four come from captures that start mid-connection. The rest need a protocol that isn't parsed
(LDAP) or knowledge of the accounts.

## Benign traffic

| Capture | Packets | Alerts |
|---|---|---|
| [bigFlows](https://tcpreplay.appneta.com/wiki/captures.html) (real enterprise traffic, 355 MB) | 791,615 | 0 |
| smallFlows | 14,261 | 0 |
